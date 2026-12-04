import logging
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select, desc, func, delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    require_roles,
    extract_client_ip,
    VALID_ROLES,
    PUBLIC_REGISTER_ROLES,
)
from app.core.audit import record_audit_log
from app.models import (
    User,
    UserStatus,
    AuditLog,
    AuditAction,
    LoginAttempt,
    SecurityAlert,
    AlertSeverity,
    FirewallBlacklist,
    AccessLog,
    ActionEnum,
)
from app.schemas import UserResponse
from app.services.security import async_isolate_compromised_asset

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])

LOGIN_MAX_ATTEMPTS = 5
LOGIN_LOCKOUT_WINDOW_SECONDS = 60


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=50)
    password: str = Field(..., min_length=3, max_length=100)


class PublicRegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: str = Field(..., max_length=255)
    password: str = Field(..., min_length=6, max_length=100)
    full_name: Optional[str] = Field(None, max_length=100)
    role: str = Field("customer", description="Tự đăng ký công khai chỉ cho phép: customer | viewer")


class AdminCreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: str = Field(..., max_length=255)
    password: str = Field(..., min_length=6, max_length=100)
    full_name: Optional[str] = Field(None, max_length=100)
    role: str = Field("analyst", description="admin | analyst | viewer | customer")


class AdminUpdateUserRequest(BaseModel):
    full_name: Optional[str] = Field(None, max_length=100)
    role: Optional[str] = Field(None, description="admin | analyst | viewer | customer")
    is_active: Optional[bool] = None
    password: Optional[str] = Field(None, min_length=6, max_length=100)


@router.post("/login", response_model=Dict[str, Any])
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Đăng nhập hệ thống đa người dùng (trả về JWT Access Token và thông tin phân quyền RBAC).
    Tích hợp bảo vệ chống Brute-Force bền vững trên MySQL (`login_attempts`):
    - Nếu IP nằm trong `firewall_blacklist` -> chặn ngay `403 Forbidden`.
    - Nếu nhập sai >= 5 lần trong 60 giây -> khóa tạm thời (`429 Too Many Requests`),
      phát cảnh báo Critical sang SOC, và tự động cô lập IP nếu là IP bên ngoài.
    """
    client_ip = extract_client_ip(request)
    username_clean = payload.username.strip()
    now_utc = datetime.now(timezone.utc)
    window_start = now_utc - timedelta(seconds=LOGIN_LOCKOUT_WINDOW_SECONDS)

    # 1. Chặn ngay nếu IP ngoài đang nằm trong danh sách cô lập tường lửa
    if client_ip not in ("127.0.0.1", "::1"):
        bl_res = await db.execute(
            select(FirewallBlacklist).where(FirewallBlacklist.ip_address == client_ip)
        )
        bl_row = bl_res.scalars().first()
        if bl_row:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Địa chỉ IP {client_ip} đang bị cô lập bởi hệ thống SOC! Lý do: {bl_row.reason}",
            )

    # 2. Kiểm tra ngưỡng đăng nhập sai liên tiếp trong 60 giây gần nhất (chống Brute Force / Spam)
    recent_fail_res = await db.execute(
        select(func.count(LoginAttempt.id)).where(
            LoginAttempt.ip_address == client_ip,
            LoginAttempt.endpoint == "/api/v1/auth/login",
            LoginAttempt.succeeded.is_(False),
            LoginAttempt.created_at >= window_start,
        )
    )
    recent_fails = int(recent_fail_res.scalar() or 0)
    if recent_fails >= LOGIN_MAX_ATTEMPTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Bạn đã nhập sai quá {LOGIN_MAX_ATTEMPTS} lần liên tiếp. "
                f"Hệ thống tạm khóa đăng nhập từ IP {client_ip} trong {LOGIN_LOCKOUT_WINDOW_SECONDS} giây để chống Brute Force."
            ),
        )

    res = await db.execute(select(User).where(User.username == username_clean))
    user = res.scalars().first()

    if not user or not verify_password(payload.password, user.hashed_password):
        db.add(
            LoginAttempt(
                ip_address=client_ip,
                username=username_clean,
                endpoint="/api/v1/auth/login",
                succeeded=False,
                created_at=now_utc,
            )
        )
        await db.flush()
        total_fails = recent_fails + 1
        remaining = max(0, LOGIN_MAX_ATTEMPTS - total_fails)

        if total_fails >= LOGIN_MAX_ATTEMPTS:
            # Phát cảnh báo Brute-Force sang SOC Dashboard
            alert = SecurityAlert(
                alert_type="Login Brute Force Attack",
                severity=AlertSeverity.critical,
                description=(
                    f"Phát hiện đăng nhập sai liên tiếp {total_fails} lần trong {LOGIN_LOCKOUT_WINDOW_SECONDS}s "
                    f"cho tài khoản '{username_clean}' từ IP {client_ip}."
                ),
                source_ip=client_ip,
                destination_ip="192.168.10.10",
                cvss_score="8.6",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                timestamp=now_utc,
                is_resolved=False,
            )
            db.add(alert)
            db.add(
                AccessLog(
                    source_ip=client_ip,
                    destination_ip="192.168.10.10",
                    port=8000,
                    protocol="HTTP",
                    action=ActionEnum.deny,
                    message=f"[AUTH] Brute-Force blocked after {total_fails} failed logins for '{username_clean}'",
                )
            )
            await db.flush()

            # Tự động cô lập IP nếu là IP bên ngoài (tránh tự khóa chết Admin tại 127.0.0.1)
            if client_ip not in ("127.0.0.1", "::1"):
                await async_isolate_compromised_asset(
                    target=client_ip,
                    reason=f"Auto-Blocked Login Brute Force ({total_fails} failed attempts)",
                )
                existing_bl = await db.execute(
                    select(FirewallBlacklist).where(FirewallBlacklist.ip_address == client_ip)
                )
                if not existing_bl.scalars().first():
                    db.add(
                        FirewallBlacklist(
                            ip_address=client_ip,
                            reason=f"Tự động khóa do đăng nhập sai {total_fails} lần liên tiếp (Cảnh báo #{alert.id})",
                            added_at=now_utc,
                        )
                    )

            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Đã nhập sai {total_fails}/{LOGIN_MAX_ATTEMPTS} lần! "
                    f"Cảnh báo Brute Force đã được gửi về SOC và tạm khóa đăng nhập từ IP {client_ip} trong {LOGIN_LOCKOUT_WINDOW_SECONDS} giây."
                ),
            )

        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Tên đăng nhập hoặc mật khẩu không chính xác (Còn {remaining} lần thử trước khi tạm khóa).",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tài khoản này đã bị vô hiệu hóa.",
        )

    # Xóa bộ đếm lần sai gần đây khi đăng nhập thành công
    await db.execute(
        delete(LoginAttempt).where(
            LoginAttempt.ip_address == client_ip,
            LoginAttempt.endpoint == "/api/v1/auth/login",
            LoginAttempt.succeeded.is_(False),
            LoginAttempt.created_at >= window_start,
        )
    )
    db.add(
        LoginAttempt(
            ip_address=client_ip,
            username=user.username,
            endpoint="/api/v1/auth/login",
            succeeded=True,
            created_at=now_utc,
        )
    )
    await db.commit()

    token = create_access_token(
        {
            "sub": user.username,
            "user_id": user.id,
            "role": user.role,
            "full_name": user.full_name or user.username,
        }
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
        },
    }


@router.post("/register", response_model=Dict[str, Any], status_code=status.HTTP_201_CREATED)
async def register_user(
    payload: PublicRegisterRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Đăng ký tài khoản công khai cho nhiều người dùng mới.
    BẢO MẬT RBAC: Chặn leo thang đặc quyền — tự đăng ký công khai chỉ chấp nhận vai trò `customer`
    (Khách hàng Cổng Web Client) hoặc `viewer` (Người xem báo cáo SOC). Vai trò `admin`/`analyst`
    chỉ được cấp bởi Quản trị viên qua API `POST /api/v1/auth/users`.
    """
    role_clean = (payload.role or "customer").strip().lower()
    if role_clean not in PUBLIC_REGISTER_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Không được phép tự đăng ký vai trò đặc quyền '{role_clean}'. "
                "Đăng ký công khai chỉ hỗ trợ 'customer' hoặc 'viewer'; liên hệ Admin để cấp quyền 'analyst'/'admin'."
            ),
        )

    new_user = User(
        username=payload.username.strip(),
        email=payload.email.strip().lower(),
        full_name=(payload.full_name or payload.username).strip(),
        role=role_clean,
        hashed_password=hash_password(payload.password),
        is_active=True,
        status=UserStatus.active,
    )
    try:
        db.add(new_user)
        await db.flush()
        await record_audit_log(
            db,
            action=AuditAction.create,
            table_name="users",
            record_id=new_user.id,
            changes={"event": "public_register", "username": new_user.username, "role": new_user.role},
            user=new_user,
        )
        await db.commit()
        await db.refresh(new_user)
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Tên đăng nhập hoặc địa chỉ Email này đã tồn tại trong hệ thống.",
        )

    token = create_access_token(
        {
            "sub": new_user.username,
            "user_id": new_user.id,
            "role": new_user.role,
            "full_name": new_user.full_name or new_user.username,
        }
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": new_user.id,
            "username": new_user.username,
            "email": new_user.email,
            "full_name": new_user.full_name,
            "role": new_user.role,
        },
    }


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    """Lấy thông tin tài khoản và vai trò của người dùng đang đăng nhập."""
    return current_user


@router.get("/users", response_model=List[UserResponse])
async def list_users(
    current_user: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    """[ADMIN ONLY] Lấy danh sách toàn bộ tài khoản người dùng đa vai trò trong MySQL."""
    res = await db.execute(select(User).order_by(User.id.asc()))
    return res.scalars().all()


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def admin_create_user(
    payload: AdminCreateUserRequest,
    current_user: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    """[ADMIN ONLY] Quản trị viên tạo mới tài khoản SOC/Khách hàng với vai trò chỉ định."""
    role_clean = payload.role.strip().lower()
    if role_clean not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Vai trò không hợp lệ. Chỉ chấp nhận: {', '.join(VALID_ROLES)}.",
        )

    new_user = User(
        username=payload.username.strip(),
        email=payload.email.strip().lower(),
        full_name=(payload.full_name or payload.username).strip(),
        role=role_clean,
        hashed_password=hash_password(payload.password),
        is_active=True,
        status=UserStatus.active,
    )
    try:
        db.add(new_user)
        await db.flush()
        await record_audit_log(
            db,
            action=AuditAction.create,
            table_name="users",
            record_id=new_user.id,
            changes={"event": "admin_create_user", "username": new_user.username, "role": new_user.role},
            user=current_user,
        )
        await db.commit()
        await db.refresh(new_user)
        return new_user
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Tên đăng nhập hoặc địa chỉ Email đã tồn tại trong hệ thống.",
        )


@router.patch("/users/{user_id}", response_model=UserResponse)
async def admin_update_user(
    user_id: int,
    payload: AdminUpdateUserRequest,
    current_user: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    """[ADMIN ONLY] Cập nhật vai trò RBAC, trạng thái khóa/mở hoặc mật khẩu của tài khoản."""
    res = await db.execute(select(User).where(User.id == user_id))
    target = res.scalars().first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy người dùng.")

    if target.id == current_user.id and payload.is_active is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Không thể tự vô hiệu hóa tài khoản Admin đang đăng nhập.",
        )
    if target.id == current_user.id and payload.role and payload.role.strip().lower() != "admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Không thể tự hạ quyền Admin của chính mình.",
        )

    changes: Dict[str, Any] = {"target_username": target.username}
    if payload.full_name is not None:
        target.full_name = payload.full_name.strip()
        changes["full_name"] = target.full_name
    if payload.role is not None:
        role_clean = payload.role.strip().lower()
        if role_clean not in VALID_ROLES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Vai trò không hợp lệ. Chỉ chấp nhận: {', '.join(VALID_ROLES)}.",
            )
        changes["role"] = f"{target.role} -> {role_clean}"
        target.role = role_clean
    if payload.is_active is not None:
        target.is_active = payload.is_active
        target.status = UserStatus.active if payload.is_active else UserStatus.inactive
        changes["is_active"] = payload.is_active
    if payload.password:
        target.hashed_password = hash_password(payload.password)
        changes["password_reset"] = True

    await record_audit_log(
        db,
        action=AuditAction.update,
        table_name="users",
        record_id=target.id,
        changes=changes,
        user=current_user,
    )
    await db.commit()
    await db.refresh(target)
    return target


@router.get("/audit-logs", response_model=List[Dict[str, Any]])
async def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách nhật ký kiểm toán (`audit_logs`) kèm tên người dùng thực hiện."""
    res = await db.execute(
        select(AuditLog, User.username, User.role)
        .outerjoin(User, AuditLog.user_id == User.id)
        .order_by(desc(AuditLog.timestamp), desc(AuditLog.id))
        .limit(limit)
    )
    rows = res.all()
    return [
        {
            "id": log.id,
            "user_id": log.user_id,
            "username": username or "system/sensor",
            "user_role": user_role or "system",
            "action": log.action.value if hasattr(log.action, "value") else str(log.action),
            "table_name": log.table_name,
            "record_id": log.record_id,
            "changes": log.changes,
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
        }
        for log, username, user_role in rows
    ]
