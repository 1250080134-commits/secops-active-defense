import json
from datetime import datetime, timezone
from typing import Any, Optional
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditAction, AuditLog, User


async def record_audit_log(
    db: AsyncSession,
    action: AuditAction,
    table_name: str,
    record_id: int,
    changes: Any,
    user: Optional[User] = None,
    commit: bool = False,
) -> AuditLog:
    """
    Ghi nhận nhật ký kiểm toán (Audit Log) xuống bảng `audit_logs` trong MySQL
    để truy vết toàn bộ thao tác tạo, cập nhật, xóa và phản ứng sự cố của nhiều người dùng.
    """
    if isinstance(changes, (dict, list)):
        changes_text = json.dumps(changes, ensure_ascii=False, default=str)
    else:
        changes_text = str(changes)

    entry = AuditLog(
        user_id=user.id if user else None,
        action=action,
        table_name=table_name[:100],
        record_id=int(record_id or 0),
        changes=changes_text,
        timestamp=datetime.now(timezone.utc),
    )
    db.add(entry)
    if commit:
        await db.commit()
    return entry
