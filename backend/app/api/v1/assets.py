import logging
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError, IntegrityError
from sqlalchemy.orm import selectinload
from typing import List, Optional, Dict, Any

from app.core.database import get_db
from app.core.auth import require_roles
from app.core.audit import record_audit_log
from app.models import (
    User,
    Host,
    ServicePort,
    ApiEndpoint,
    HttpMethod,
    IpAllocation,
    ConfigFile,
    Domain,
    AuditAction,
)
from app.schemas import (
    HostCreate,
    HostUpdate,
    ServicePortCreate,
    ServicePortResponse,
    ApiEndpointCreate,
    ApiEndpointResponse,
    IpAllocationCreate,
    IpAllocationResponse,
    ConfigFileCreate,
    ConfigFileResponse,
    HostSummary,
)

# Khởi tạo trình ghi nhật ký và bộ định tuyến cho phân hệ Quản lý Tài sản (Assets / CMDB)
logger = logging.getLogger(__name__)
router = APIRouter(prefix="/assets", tags=["assets"])


@router.get("/hosts", response_model=List[HostSummary])
async def list_hosts(
    limit: int = Query(100, ge=1, le=1000, description="Số lượng máy chủ tối đa trả về trên mỗi trang"),
    offset: int = Query(0, ge=0, description="Vị trí bắt đầu phân trang (offset)"),
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """
    Lấy danh sách các máy chủ (Hosts) kèm theo cổng dịch vụ (Ports) và API Endpoint.
    """
    try:
        result = await db.execute(
            select(Host)
            .options(selectinload(Host.ports), selectinload(Host.endpoints))
            .order_by(Host.id.asc())
            .offset(offset)
            .limit(limit)
        )
        return result.scalars().unique().all()
    except SQLAlchemyError as db_err:
        logger.error("Lỗi truy vấn cơ sở dữ liệu khi lấy danh sách máy chủ: %s", db_err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể truy vấn danh sách máy chủ từ cơ sở dữ liệu.",
        )


@router.post("/hosts", response_model=HostSummary, status_code=status.HTTP_201_CREATED)
async def create_host(
    payload: HostCreate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """Thêm mới một máy chủ (Host) vào CMDB MySQL và ghi nhận Audit Log."""
    try:
        new_host = Host(
            hostname=payload.hostname.strip(),
            ip_address=payload.ip_address,
            mac_address=payload.mac_address,
        )
        db.add(new_host)
        await db.flush()
        await record_audit_log(
            db,
            action=AuditAction.create,
            table_name="hosts",
            record_id=new_host.id,
            changes={"hostname": new_host.hostname, "ip_address": new_host.ip_address, "mac_address": new_host.mac_address},
            user=current_user,
        )
        await db.commit()

        result = await db.execute(
            select(Host)
            .options(selectinload(Host.ports), selectinload(Host.endpoints))
            .where(Host.id == new_host.id)
        )
        return result.scalars().first()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Máy chủ với Hostname hoặc Địa chỉ IP này đã tồn tại trong hệ thống.",
        )
    except SQLAlchemyError as db_err:
        await db.rollback()
        logger.error("Lỗi cơ sở dữ liệu khi tạo máy chủ mới: %s", db_err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể lưu thông tin máy chủ mới vào cơ sở dữ liệu.",
        )


@router.put("/hosts/{host_id}", response_model=HostSummary)
async def update_host(
    host_id: int,
    payload: HostUpdate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """Cập nhật thông tin máy chủ (Host) và ghi Audit Log."""
    res = await db.execute(select(Host).where(Host.id == host_id))
    host = res.scalars().first()
    if not host:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Không tìm thấy máy chủ ID={host_id}")

    changes: Dict[str, Any] = {}
    if payload.hostname is not None:
        host.hostname = payload.hostname.strip()
        changes["hostname"] = host.hostname
    if payload.ip_address is not None:
        host.ip_address = payload.ip_address
        changes["ip_address"] = host.ip_address
    if payload.mac_address is not None:
        host.mac_address = payload.mac_address
        changes["mac_address"] = host.mac_address

    try:
        await record_audit_log(
            db,
            action=AuditAction.update,
            table_name="hosts",
            record_id=host.id,
            changes=changes,
            user=current_user,
        )
        await db.commit()
        result = await db.execute(
            select(Host)
            .options(selectinload(Host.ports), selectinload(Host.endpoints))
            .where(Host.id == host.id)
        )
        return result.scalars().first()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Hostname hoặc IP đã bị trùng lặp.")


@router.delete("/hosts/{host_id}")
async def delete_host(
    host_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """Xóa máy chủ (Host) khỏi CMDB cùng các tài nguyên liên kết (ON DELETE CASCADE) và ghi Audit Log."""
    res = await db.execute(select(Host).where(Host.id == host_id))
    host = res.scalars().first()
    if not host:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Không tìm thấy máy chủ ID={host_id}")

    snapshot_info = {"hostname": host.hostname, "ip_address": host.ip_address}
    await db.delete(host)
    await record_audit_log(
        db,
        action=AuditAction.delete,
        table_name="hosts",
        record_id=host_id,
        changes=snapshot_info,
        user=current_user,
    )
    await db.commit()
    return {"deleted": True, "id": host_id, "hostname": snapshot_info["hostname"]}


@router.post("/ports", response_model=ServicePortResponse, status_code=status.HTTP_201_CREATED)
async def create_service_port(
    payload: ServicePortCreate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """Khai báo cổng dịch vụ mở (TCP/UDP) gắn với một máy chủ."""
    host_check = await db.execute(select(Host).where(Host.id == payload.host_id))
    if not host_check.scalars().first():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Không tìm thấy máy chủ ID={payload.host_id}")
    try:
        new_port = ServicePort(
            port_number=payload.port_number,
            protocol=payload.protocol,
            service_name=(payload.service_name or "").strip() or None,
            host_id=payload.host_id,
        )
        db.add(new_port)
        await db.flush()
        await record_audit_log(
            db,
            action=AuditAction.create,
            table_name="service_ports",
            record_id=new_port.id,
            changes={"host_id": payload.host_id, "port": f"{payload.port_number}/{payload.protocol.value}", "service": new_port.service_name},
            user=current_user,
        )
        await db.commit()
        await db.refresh(new_port)
        return new_port
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Cổng dịch vụ này đã được khai báo trên máy chủ.")


@router.delete("/ports/{port_id}")
async def delete_service_port(
    port_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """Xóa một cổng dịch vụ khỏi máy chủ."""
    res = await db.execute(select(ServicePort).where(ServicePort.id == port_id))
    port = res.scalars().first()
    if not port:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy cổng dịch vụ.")
    info = {"host_id": port.host_id, "port_number": port.port_number}
    await db.delete(port)
    await record_audit_log(
        db,
        action=AuditAction.delete,
        table_name="service_ports",
        record_id=port_id,
        changes=info,
        user=current_user,
    )
    await db.commit()
    return {"deleted": True, "id": port_id}


@router.get("/endpoints", response_model=List[ApiEndpointResponse])
async def list_endpoints(
    limit: int = Query(100, ge=1, le=1000, description="Số lượng API endpoint tối đa trả về"),
    offset: int = Query(0, ge=0, description="Vị trí bắt đầu phân trang (offset)"),
    method: Optional[str] = Query(None, description="Lọc theo phương thức HTTP (GET, POST, PUT, DELETE...)"),
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách các API Endpoint trong hệ thống có phân trang và lọc theo phương thức HTTP."""
    try:
        query = select(ApiEndpoint).order_by(ApiEndpoint.id.asc()).offset(offset).limit(limit)
        if method:
            normalized_method = method.strip().upper()
            if normalized_method not in HttpMethod.__members__:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Phương thức HTTP không hợp lệ: {method}",
                )
            query = query.where(ApiEndpoint.method == HttpMethod[normalized_method])

        result = await db.execute(query)
        return result.scalars().all()
    except HTTPException:
        raise
    except SQLAlchemyError as db_err:
        logger.error("Lỗi cơ sở dữ liệu khi truy vấn danh sách API endpoint: %s", db_err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể truy vấn danh sách API endpoint từ cơ sở dữ liệu.",
        )


@router.post("/endpoints", response_model=ApiEndpointResponse, status_code=status.HTTP_201_CREATED)
async def create_endpoint(
    payload: ApiEndpointCreate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """Đăng ký mới một API Endpoint gắn với một máy chủ cụ thể và ghi Audit Log."""
    try:
        host_check = await db.execute(select(Host).where(Host.id == payload.host_id))
        if not host_check.scalars().first():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Không tìm thấy máy chủ có ID={payload.host_id}",
            )

        new_ep = ApiEndpoint(
            path=payload.path.strip(),
            method=payload.method,
            host_id=payload.host_id,
        )
        db.add(new_ep)
        await db.flush()
        await record_audit_log(
            db,
            action=AuditAction.create,
            table_name="api_endpoints",
            record_id=new_ep.id,
            changes={"host_id": payload.host_id, "method": payload.method.value, "path": new_ep.path},
            user=current_user,
        )
        await db.commit()
        await db.refresh(new_ep)
        return new_ep
    except HTTPException:
        raise
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="API Endpoint này đã được khai báo trên máy chủ được chọn.",
        )
    except SQLAlchemyError as db_err:
        await db.rollback()
        logger.error("Lỗi cơ sở dữ liệu khi tạo API endpoint: %s", db_err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể lưu API endpoint mới vào cơ sở dữ liệu.",
        )


@router.get("/ip-allocations", response_model=List[IpAllocationResponse])
async def list_ip_allocations(
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách cấp phát địa chỉ IP nội bộ (bảng `ip_allocations`)."""
    res = await db.execute(select(IpAllocation).order_by(IpAllocation.id.asc()))
    return res.scalars().all()


@router.post("/ip-allocations", response_model=IpAllocationResponse, status_code=status.HTTP_201_CREATED)
async def create_ip_allocation(
    payload: IpAllocationCreate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """Thêm mới bản ghi cấp phát IP (IPAM) xuống MySQL."""
    if not payload.ip_address:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Vui lòng nhập địa chỉ IP hợp lệ.")
    try:
        item = IpAllocation(
            ip_address=payload.ip_address,
            mac_address=payload.mac_address,
            hostname=(payload.hostname or "").strip() or None,
            is_assigned=bool(payload.is_assigned),
            leased_until=payload.leased_until,
        )
        db.add(item)
        await db.flush()
        await record_audit_log(
            db,
            action=AuditAction.create,
            table_name="ip_allocations",
            record_id=item.id,
            changes={"ip_address": item.ip_address, "hostname": item.hostname, "is_assigned": item.is_assigned},
            user=current_user,
        )
        await db.commit()
        await db.refresh(item)
        return item
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Địa chỉ IP này đã tồn tại trong bảng IPAM.")


@router.delete("/ip-allocations/{alloc_id}")
async def delete_ip_allocation(
    alloc_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """Xóa bản ghi cấp phát IP khỏi IPAM."""
    res = await db.execute(select(IpAllocation).where(IpAllocation.id == alloc_id))
    item = res.scalars().first()
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy bản ghi cấp phát IP.")
    ip_addr = item.ip_address
    await db.delete(item)
    await record_audit_log(
        db,
        action=AuditAction.delete,
        table_name="ip_allocations",
        record_id=alloc_id,
        changes={"ip_address": ip_addr},
        user=current_user,
    )
    await db.commit()
    return {"deleted": True, "id": alloc_id}


@router.get("/config-files", response_model=List[ConfigFileResponse])
async def list_config_files(
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách tệp cấu hình máy chủ được giám sát toàn vẹn (`config_files`)."""
    res = await db.execute(select(ConfigFile).order_by(ConfigFile.id.asc()))
    return res.scalars().all()


@router.post("/config-files", response_model=ConfigFileResponse, status_code=status.HTTP_201_CREATED)
async def create_config_file(
    payload: ConfigFileCreate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """Lưu mới tệp cấu hình quan trọng gắn với Host vào bảng `config_files`."""
    host_check = await db.execute(select(Host).where(Host.id == payload.host_id))
    if not host_check.scalars().first():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Không tìm thấy máy chủ ID={payload.host_id}")
    try:
        cfg = ConfigFile(
            host_id=payload.host_id,
            path=payload.path.strip(),
            content=payload.content,
        )
        db.add(cfg)
        await db.flush()
        await record_audit_log(
            db,
            action=AuditAction.create,
            table_name="config_files",
            record_id=cfg.id,
            changes={"host_id": cfg.host_id, "path": cfg.path},
            user=current_user,
        )
        await db.commit()
        await db.refresh(cfg)
        return cfg
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Tệp cấu hình tại đường dẫn này đã tồn tại trên Host.")


@router.get("/domains", response_model=List[Dict[str, Any]])
async def list_domains(
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách tên miền chính và tên miền phụ (Domains & Subdomains)."""
    res = await db.execute(select(Domain).options(selectinload(Domain.subdomains)).order_by(Domain.id.asc()))
    domains = res.scalars().unique().all()
    return [
        {
            "id": d.id,
            "name": d.name,
            "subdomains": [{"id": s.id, "name": s.name} for s in (d.subdomains or [])],
        }
        for d in domains
    ]
