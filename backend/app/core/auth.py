import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import time
from typing import Optional, Dict, Any, Callable
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.models import User

JWT_SECRET_KEY = os.getenv(
    "JWT_SECRET_KEY", "secops-active-defense-jwt-secret-key-2026-hcmunre"
)
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "720"))
SENSOR_API_KEY = os.getenv(
    "SENSOR_API_KEY", "secops-ids-sensor-key-2026"
)

VALID_ROLES = ("admin", "analyst", "viewer", "customer")
PUBLIC_REGISTER_ROLES = ("viewer", "customer")

security_scheme = HTTPBearer(auto_error=False)


def extract_client_ip(request: Request, explicit_override: Optional[str] = None) -> str:
    """
    Trích xuất địa chỉ IP khách hàng theo thứ tự ưu tiên chuẩn Online/Reverse Proxy:
    1. Tham số mô phỏng (nếu bật trong chế độ kiểm thử Lab)
    2. Header CF-Connecting-IP (Cloudflare Tunnel / CDN)
    3. Header X-Forwarded-For (Nginx / Load Balancer)
    4. Header X-Real-IP
    5. request.client.host
    """
    candidates = [
        explicit_override,
        request.headers.get("X-Simulated-Client-IP"),
        request.headers.get("CF-Connecting-IP"),
        (request.headers.get("X-Forwarded-For") or "").split(",")[0],
        request.headers.get("X-Real-IP"),
        request.client.host if request.client else None,
    ]
    for raw in candidates:
        if raw and str(raw).strip():
            candidate = str(raw).strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
    return "127.0.0.1"


def hash_password(password: str, salt: Optional[str] = None) -> str:
    """
    Băm mật khẩu an toàn sử dụng thuật toán chuẩn PBKDF2-HMAC-SHA256 (100,000 vòng lặp).
    Không phụ thuộc thư viện C ngoài nên tương thích tuyệt đối với mọi phiên bản Python 3.11-3.15.
    """
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        100_000,
    )
    return f"pbkdf2_sha256${salt_hex}${dk.hex()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Xác thực mật khẩu người dùng nhập vào so với chuỗi băm lưu trong MySQL."""
    if not stored_hash or "$" not in stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    _, salt_hex, _ = parts
    expected = hash_password(plain_password, salt=salt_hex)
    return hmac.compare_digest(expected, stored_hash)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_access_token(payload: Dict[str, Any], expires_minutes: int = JWT_EXPIRE_MINUTES) -> str:
    """Tạo JWT Token chuẩn HS256 phục vụ xác thực và phân quyền RBAC nhiều người dùng."""
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    body = {
        **payload,
        "iat": now,
        "exp": now + expires_minutes * 60,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    body_b64 = _b64url_encode(json.dumps(body, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{body_b64}".encode("ascii")
    signature = hmac.new(JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(signature)
    return f"{header_b64}.{body_b64}.{sig_b64}"


def decode_access_token(token: str) -> Dict[str, Any]:
    """Giải mã và kiểm tra chữ ký + thời hạn của JWT Token."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Định dạng token không hợp lệ")
        header_b64, body_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{body_b64}".encode("ascii")
        expected_sig = hmac.new(JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(_b64url_encode(expected_sig), sig_b64):
            raise ValueError("Chữ ký JWT không hợp lệ")
        payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("Phiên đăng nhập đã hết hạn")
        return payload
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Không thể xác thực phiên đăng nhập: {str(exc)}",
        )


async def get_current_user_optional(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    db: AsyncSession = Depends(get_db),
) -> Optional[User]:
    """Lấy thông tin người dùng hiện tại nếu có gửi kèm Bearer Token hợp lệ."""
    if not credentials or not credentials.credentials:
        return None
    payload = decode_access_token(credentials.credentials)
    username = payload.get("sub")
    if not username:
        return None
    res = await db.execute(select(User).where(User.username == username))
    user = res.scalars().first()
    if user and not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tài khoản này đã bị vô hiệu hóa bởi quản trị viên.",
        )
    return user


async def get_current_user(
    user: Optional[User] = Depends(get_current_user_optional),
) -> User:
    """Bắt buộc phải đăng nhập bằng JWT hợp lệ."""
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Vui lòng đăng nhập để thực hiện chức năng này.",
        )
    return user


def require_roles(*allowed_roles: str) -> Callable:
    """
    Dependency kiểm soát truy cập theo vai trò (Server-side RBAC Enforcement).
    - Chưa đăng nhập -> 401 Unauthorized
    - Sai vai trò -> 403 Forbidden
    """
    normalized_allowed = {r.strip().lower() for r in allowed_roles}

    async def _role_checker(current_user: User = Depends(get_current_user)) -> User:
        user_role = (current_user.role or "").strip().lower()
        if user_role not in normalized_allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Từ chối truy cập (403 Forbidden): Vai trò '{user_role}' không có quyền "
                    f"thực hiện thao tác này (yêu cầu: {', '.join(sorted(normalized_allowed))})."
                ),
            )
        return current_user

    return _role_checker


async def require_soc_writer_or_sensor(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    db: AsyncSession = Depends(get_db),
) -> Optional[User]:
    """
    Cho phép ghi cảnh báo an ninh từ:
    1. Kỹ sư SOC đã đăng nhập (role: admin hoặc analyst), HOẶC
    2. Cảm biến IDS / kịch bản mô phỏng gửi kèm khóa X-Sensor-Key hợp lệ.
    """
    sensor_key = (request.headers.get("X-Sensor-Key") or "").strip()
    if sensor_key and SENSOR_API_KEY and hmac.compare_digest(sensor_key, SENSOR_API_KEY):
        return None

    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Yêu cầu JWT Token (admin/analyst) hoặc X-Sensor-Key hợp lệ để ghi nhận cảnh báo.",
        )

    user = await get_current_user_optional(credentials=credentials, db=db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Phiên đăng nhập không hợp lệ.",
        )
    if (user.role or "").lower() not in ("admin", "analyst"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Vai trò '{user.role}' không có quyền tạo cảnh báo hoặc kích hoạt cô lập.",
        )
    return user
