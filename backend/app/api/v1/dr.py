import logging
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from sqlalchemy.exc import SQLAlchemyError
from typing import List, Dict, Any

from app.core.database import get_db
from app.core.auth import require_roles
from app.core.audit import record_audit_log
from app.models import (
    User,
    Host,
    BackupSnapshot,
    SnapshotType,
    RestoreOperation,
    RestoreStatus,
    AuditAction,
)
from app.schemas import BackupSnapshotResponse, RestoreOperationResponse
from app.services.dr_manager import create_real_mysql_snapshot, verify_and_restore_snapshot

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/dr", tags=["disaster-recovery"])


class CreateSnapshotRequest(BaseModel):
    host_id: int = Field(..., ge=1, description="ID máy chủ được sao lưu trong bảng hosts")
    snapshot_type: SnapshotType = Field(SnapshotType.full, description="Loại sao lưu: full | incremental")


@router.get("/snapshots", response_model=List[BackupSnapshotResponse])
async def list_snapshots(
    limit: int = Query(100, ge=1, le=1000, description="Số lượng bản sao lưu tối đa trả về"),
    offset: int = Query(0, ge=0, description="Vị trí bắt đầu phân trang (offset)"),
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Truy vấn danh sách các bản sao lưu hệ thống (`backup_snapshots`)."""
    try:
        result = await db.execute(
            select(BackupSnapshot)
            .order_by(desc(BackupSnapshot.created_at), desc(BackupSnapshot.id))
            .offset(offset)
            .limit(limit)
        )
        return result.scalars().all()
    except SQLAlchemyError as db_err:
        logger.error("Lỗi cơ sở dữ liệu khi truy vấn danh sách bản sao lưu: %s", db_err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể truy vấn danh sách bản sao lưu từ cơ sở dữ liệu.",
        )


@router.post("/snapshots", response_model=Dict[str, Any], status_code=status.HTTP_201_CREATED)
async def create_backup_snapshot(
    payload: CreateSnapshotRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """
    [ADMIN / ANALYST] Thực thi sao lưu nóng CSDL MySQL thật ra tệp `.sql` + kiểm tra SHA-256,
    sau đó ghi bản ghi thực tế vào bảng `backup_snapshots` và `audit_logs`.
    """
    host_res = await db.execute(select(Host).where(Host.id == payload.host_id))
    host = host_res.scalars().first()
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Không tìm thấy máy chủ có ID={payload.host_id}",
        )

    dump_meta = await create_real_mysql_snapshot(
        db=db,
        host_name=host.hostname,
        snapshot_type=payload.snapshot_type.value,
    )

    now_utc = datetime.now(timezone.utc)
    snap = BackupSnapshot(
        host_id=host.id,
        snapshot_name=dump_meta["snapshot_name"],
        snapshot_type=payload.snapshot_type,
        location=dump_meta["location"],
        size_bytes=dump_meta["size_bytes"],
        created_at=now_utc,
        verified_at=now_utc,
    )
    db.add(snap)
    await db.flush()
    await record_audit_log(
        db,
        action=AuditAction.create,
        table_name="backup_snapshots",
        record_id=snap.id,
        changes={
            "snapshot_name": snap.snapshot_name,
            "size_bytes": snap.size_bytes,
            "engine": dump_meta["engine"],
            "sha256": dump_meta["checksum"][:16],
        },
        user=current_user,
    )
    await db.commit()
    await db.refresh(snap)

    return {
        "id": snap.id,
        "host_id": snap.host_id,
        "snapshot_name": snap.snapshot_name,
        "snapshot_type": snap.snapshot_type.value,
        "location": snap.location,
        "size_bytes": snap.size_bytes,
        "checksum": dump_meta["checksum"],
        "engine": dump_meta["engine"],
        "verified_at": snap.verified_at.isoformat() if snap.verified_at else None,
        "created_at": snap.created_at.isoformat() if snap.created_at else None,
    }


@router.get("/restores", response_model=List[RestoreOperationResponse])
async def list_restore_operations(
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Truy vấn lịch sử các phiên khôi phục dữ liệu (`restore_operations`)."""
    res = await db.execute(
        select(RestoreOperation)
        .order_by(desc(RestoreOperation.start_time), desc(RestoreOperation.id))
        .limit(limit)
    )
    return res.scalars().all()


@router.post("/rollback", response_model=Dict[str, Any])
async def trigger_rollback(
    snapshot_id: int = Query(..., ge=1, description="ID của bản sao lưu cần khôi phục"),
    current_user: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    """
    [ADMIN ONLY] Kích hoạt khôi phục thảm họa (Rollback) thực tế từ tệp bản sao lưu đã xác thực SHA-256,
    lưu tiến trình vào bảng `restore_operations` và ghi nhận `audit_logs`.
    """
    result = await db.execute(select(BackupSnapshot).where(BackupSnapshot.id == snapshot_id))
    snapshot = result.scalars().first()
    if not snapshot:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Không tìm thấy bản sao lưu có ID={snapshot_id}",
        )

    restore_op = RestoreOperation(
        backup_snapshot_id=snapshot.id,
        host_id=snapshot.host_id,
        status=RestoreStatus.in_progress,
        start_time=datetime.now(timezone.utc),
    )
    db.add(restore_op)
    await db.flush()
    restore_id = restore_op.id
    await db.commit()

    returncode, stdout, stderr = await verify_and_restore_snapshot(
        snapshot_id=snapshot.id,
        snapshot_location=snapshot.location,
    )

    # Cập nhật trạng thái restore_operations và audit_logs sau khi khôi phục xong
    re_res = await db.execute(select(RestoreOperation).where(RestoreOperation.id == restore_id))
    restore_row = re_res.scalars().first()
    final_status = RestoreStatus.success if returncode == 0 else RestoreStatus.failed
    if restore_row:
        restore_row.status = final_status
        restore_row.end_time = datetime.now(timezone.utc)
    else:
        # Trường hợp tệp SQL vừa khôi phục lại trạng thái cũ trước khi tạo bản ghi restore_op -> ghi lại lịch sử khôi phục
        restore_row = RestoreOperation(
            backup_snapshot_id=snapshot.id,
            host_id=snapshot.host_id,
            status=final_status,
            start_time=datetime.now(timezone.utc),
            end_time=datetime.now(timezone.utc),
        )
        db.add(restore_row)
        await db.flush()

    await record_audit_log(
        db,
        action=AuditAction.update,
        table_name="restore_operations",
        record_id=restore_row.id,
        changes={
            "snapshot_id": snapshot.id,
            "snapshot_name": snapshot.snapshot_name,
            "status": final_status.value,
        },
        user=current_user,
    )
    await db.commit()

    if returncode != 0:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Khôi phục thất bại: {stderr or 'Tệp bản sao lưu không hợp lệ hoặc không tồn tại.'}",
        )

    return {
        "message": "Khôi phục dữ liệu (Rollback) hoàn tất thành công!",
        "restore_operation_id": restore_row.id,
        "snapshot_id": snapshot.id,
        "snapshot_name": snapshot.snapshot_name,
        "status": final_status.value,
        "output": stdout,
    }
