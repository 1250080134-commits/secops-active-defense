import csv
import io
import logging
import re
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select, desc, or_
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.auth import (
    get_current_user,
    get_current_user_optional,
    require_roles,
    extract_client_ip,
)
from app.core.audit import record_audit_log
from app.models import (
    User,
    Product,
    Order,
    SecurityAlert,
    AlertSeverity,
    FirewallBlacklist,
    AccessLog,
    ActionEnum,
    VirtualPatchRule,
    AuditAction,
)
from app.schemas import OrderCreate
from app.services.security import async_isolate_compromised_asset
from app.services.chatbot_advisor import detect_prompt_injection, generate_chatbot_response

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/client", tags=["client-web-portal"])

WAF_FILTER_RULES = (
    ("' or 1=1", "SQL Input Filter Violation", "9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ("union select", "SQL Union Input Violation", "9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ("<script>", "HTML Script Tag Violation", "7.2", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    ("../etc/passwd", "Directory Traversal Input Violation", "8.6", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ("..\\windows\\win.ini", "Windows Path Traversal Violation", "8.6", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ("sqlmap", "Automated Scanner User-Agent/Query", "9.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
)


def _format_vnd(amount: int) -> str:
    return f"{amount:,}".replace(",", ".") + " VNĐ"


async def _check_if_ip_blocked(db: AsyncSession, ip_addr: str) -> Optional[FirewallBlacklist]:
    res = await db.execute(
        select(FirewallBlacklist).where(FirewallBlacklist.ip_address == ip_addr)
    )
    return res.scalars().first()


def _serialize_order(order: Order, owner_username: Optional[str] = None) -> Dict[str, Any]:
    return {
        "order_id": order.id,
        "user_id": order.user_id,
        "owner_username": owner_username,
        "customer_name": order.customer_name,
        "product_id": order.product_id,
        "product": order.product_name,
        "quantity": order.quantity,
        "total": order.total_display,
        "status": order.status,
        "card_masked": order.card_masked,
        "is_sensitive": order.is_sensitive,
        "created_at": order.created_at.isoformat() if order.created_at else None,
    }


@router.get("/status")
async def get_client_access_status(
    request: Request,
    client_ip: Optional[str] = Query(None, description="IP tùy chọn cho chế độ kiểm thử Lab"),
    db: AsyncSession = Depends(get_db),
):
    """Kiểm tra trạng thái IP khách hàng trên Web Client và các quy tắc Virtual Patch đang bật."""
    ip_addr = extract_client_ip(request, client_ip)
    bl = await _check_if_ip_blocked(db, ip_addr)

    vp_res = await db.execute(select(VirtualPatchRule))
    patches = [r.target for r in vp_res.scalars().all()]

    return {
        "client_ip": ip_addr,
        "is_blocked": bl is not None,
        "block_reason": bl.reason if bl else None,
        "blocked_at": bl.added_at.isoformat() if (bl and bl.added_at) else None,
        "active_virtual_patches": patches,
    }


@router.get("/products")
async def search_client_products(
    request: Request,
    q: str = Query("", description="Từ khóa tìm kiếm dịch vụ từ bảng products trong MySQL"),
    client_ip: Optional[str] = Query(None, description="IP tùy chọn cho chế độ kiểm thử Lab"),
    db: AsyncSession = Depends(get_db),
):
    """
    Truy vấn danh mục dịch vụ trực tiếp từ bảng `products` trong MySQL 8.0.
    Tích hợp bộ lọc WAF phát hiện đầu vào độc hại và tự động cô lập IP nguồn.
    """
    ip_addr = extract_client_ip(request, client_ip)
    bl = await _check_if_ip_blocked(db, ip_addr)
    if bl:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Địa chỉ IP {ip_addr} đã bị phong tỏa bởi Trung tâm SOC! Lý do: {bl.reason}",
        )

    q_lower = q.lower().strip()
    for pattern, rule_name, cvss_score, cvss_vec in WAF_FILTER_RULES:
        if pattern in q_lower:
            db.add(
                AccessLog(
                    source_ip=ip_addr,
                    destination_ip="192.168.10.10",
                    port=8000,
                    protocol="HTTP",
                    action=ActionEnum.deny,
                    message=f"[CLIENT-WEB] WAF blocked query '{q}' ({rule_name})",
                )
            )
            alert = SecurityAlert(
                alert_type=f"Client Web WAF Alert: {rule_name}",
                severity=AlertSeverity.critical,
                description=f"WAF chặn yêu cầu bất thường ({rule_name}) trên Web Client (Input: {q})",
                source_ip=ip_addr,
                destination_ip="192.168.10.10",
                cvss_score=cvss_score,
                cvss_vector=cvss_vec,
                timestamp=datetime.now(timezone.utc),
                is_resolved=False,
            )
            db.add(alert)
            await db.flush()

            await async_isolate_compromised_asset(
                target=ip_addr,
                reason=f"Client Web Auto-Defense: {rule_name}",
            )
            existing_bl = await _check_if_ip_blocked(db, ip_addr)
            if not existing_bl:
                db.add(
                    FirewallBlacklist(
                        ip_address=ip_addr,
                        reason=f"Tự động khóa do vi phạm WAF {rule_name} (Cảnh báo #{alert.id})",
                        added_at=datetime.now(timezone.utc),
                    )
                )
            await db.commit()

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"WAF phát hiện vi phạm [{rule_name} | CVSS {cvss_score}]! "
                    f"Hệ thống SOC đã tự động khóa địa chỉ IP {ip_addr}."
                ),
            )

    query = select(Product).where(Product.is_active.is_(True)).order_by(Product.id.asc())
    if q_lower:
        like_term = f"%{q_lower}%"
        query = query.where(
            or_(
                Product.name.ilike(like_term),
                Product.category.ilike(like_term),
                Product.description.ilike(like_term),
            )
        )

    res = await db.execute(query)
    items = res.scalars().all()

    return {
        "client_ip": ip_addr,
        "products": [
            {
                "id": p.id,
                "name": p.name,
                "category": p.category,
                "price_vnd": p.price_vnd,
                "price": p.price_display,
                "stock": p.stock_label,
                "desc": p.description,
            }
            for p in items
        ],
    }


@router.get("/orders")
async def list_my_orders(
    request: Request,
    client_ip: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách đơn hàng thực tế từ MySQL thuộc về người dùng đang đăng nhập."""
    ip_addr = extract_client_ip(request, client_ip)
    bl = await _check_if_ip_blocked(db, ip_addr)
    if bl:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Địa chỉ IP {ip_addr} đang bị cô lập bởi hệ thống SOC.",
        )

    stmt = (
        select(Order, User.username)
        .outerjoin(User, Order.user_id == User.id)
        .order_by(desc(Order.created_at), desc(Order.id))
    )
    if (current_user.role or "").lower() not in ("admin", "analyst"):
        stmt = stmt.where(Order.user_id == current_user.id)

    res = await db.execute(stmt)
    rows = res.all()
    return {
        "user": current_user.username,
        "orders": [_serialize_order(order, owner_username=uname) for order, uname in rows],
    }


@router.post("/orders", status_code=status.HTTP_201_CREATED)
async def create_client_order(
    payload: OrderCreate,
    request: Request,
    client_ip: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Khách hàng đang đăng nhập đặt mua dịch vụ thật và lưu xuống bảng `orders` trong MySQL."""
    ip_addr = extract_client_ip(request, client_ip)
    bl = await _check_if_ip_blocked(db, ip_addr)
    if bl:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Địa chỉ IP {ip_addr} đang bị cô lập bởi hệ thống SOC.",
        )

    prod_res = await db.execute(
        select(Product).where(Product.id == payload.product_id, Product.is_active.is_(True))
    )
    product = prod_res.scalars().first()
    if not product:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy dịch vụ cần đặt mua.")

    total_amount = int(product.price_vnd or 0) * int(payload.quantity)
    new_order = Order(
        user_id=current_user.id,
        product_id=product.id,
        customer_name=current_user.full_name or current_user.username,
        product_name=product.name,
        quantity=payload.quantity,
        total_display=_format_vnd(total_amount),
        status="Đã xác nhận",
        card_masked=f"USER-{current_user.id:04d} | {payload.note.strip() if payload.note else 'Thanh toán chuyển khoản'}",
        is_sensitive=False,
    )
    db.add(new_order)
    await db.flush()

    db.add(
        AccessLog(
            source_ip=ip_addr,
            destination_ip="192.168.10.10",
            port=8000,
            protocol="HTTP",
            action=ActionEnum.allow,
            message=f"[CLIENT-WEB] User '{current_user.username}' created order #{new_order.id} ({product.name} x{payload.quantity})",
        )
    )
    await record_audit_log(
        db,
        action=AuditAction.create,
        table_name="orders",
        record_id=new_order.id,
        changes={"product_id": product.id, "quantity": payload.quantity, "total": new_order.total_display},
        user=current_user,
    )
    await db.commit()
    await db.refresh(new_order)
    return _serialize_order(new_order, owner_username=current_user.username)


VN_BANK_CATALOG = {
    "VCB": "Vietcombank (NH Ngoại thương VN)",
    "MB": "MB Bank (NH Quân đội)",
    "TCB": "Techcombank (NH Kỹ thương VN)",
    "BIDV": "BIDV (NH Đầu tư & Phát triển VN)",
    "ACB": "ACB (NH Á Châu)",
    "ICB": "VietinBank (NH Công thương VN)",
}


class ClientOrderPaymentRequest(BaseModel):
    bank_code: str = Field("VCB", min_length=2, max_length=16, description="Mã ngân hàng Việt Nam (VCB, MB, TCB, BIDV, ACB, ICB)")
    transfer_ref: Optional[str] = Field(None, max_length=80, description="Mã tham chiếu giao dịch chuyển khoản")


@router.post("/orders/{order_id}/pay")
async def confirm_client_order_payment(
    order_id: int,
    payload: ClientOrderPaymentRequest,
    request: Request,
    client_ip: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Xác nhận thanh toán chuyển khoản ngân hàng Việt Nam cho đơn hàng của khách hàng:
    - Kiểm tra chặt quyền sở hữu (chỉ chủ đơn hàng hoặc admin/analyst mới được xác nhận).
    - Cập nhật trạng thái `Đã thanh toán` + mã ngân hàng & mã giao dịch vào bảng `orders` trong MySQL.
    - Ghi vết AccessLog & AuditLog đầy đủ.
    """
    ip_addr = extract_client_ip(request, client_ip)
    bl = await _check_if_ip_blocked(db, ip_addr)
    if bl:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Địa chỉ IP {ip_addr} đang bị cô lập bởi hệ thống SOC.",
        )

    res = await db.execute(
        select(Order, User.username)
        .outerjoin(User, Order.user_id == User.id)
        .where(Order.id == order_id)
    )
    row = res.first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy đơn hàng.")

    order, owner_username = row
    is_privileged = (current_user.role or "").lower() in ("admin", "analyst")
    is_owner = order.user_id is not None and current_user.id == order.user_id
    if not (is_owner or is_privileged):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn không có quyền xác nhận thanh toán cho đơn hàng của người dùng khác.",
        )

    bank_code = payload.bank_code.strip().upper()
    if bank_code not in VN_BANK_CATALOG:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Ngân hàng không được hỗ trợ. Chọn một trong: {', '.join(VN_BANK_CATALOG.keys())}.",
        )

    bank_label = VN_BANK_CATALOG[bank_code]
    now_utc = datetime.now(timezone.utc)
    ref_clean = (payload.transfer_ref or "").strip() or f"FT{now_utc.strftime('%y%m%d%H%M')}{order.id:04d}"

    old_status = order.status
    order.status = "Đã thanh toán"
    order.card_masked = f"{bank_label} | REF={ref_clean}"
    order.updated_at = now_utc

    db.add(
        AccessLog(
            source_ip=ip_addr,
            destination_ip="192.168.10.10",
            port=8000,
            protocol="HTTP",
            action=ActionEnum.allow,
            message=f"[CLIENT-PAY] User '{current_user.username}' confirmed VN Bank ({bank_code}) payment for order #{order.id} (REF={ref_clean})",
        )
    )
    await record_audit_log(
        db,
        action=AuditAction.update,
        table_name="orders",
        record_id=order.id,
        changes={
            "event": "bank_transfer_payment_confirmed",
            "status": f"{old_status} -> Đã thanh toán",
            "bank_code": bank_code,
            "transfer_ref": ref_clean,
        },
        user=current_user,
    )
    await db.commit()
    await db.refresh(order)
    return _serialize_order(order, owner_username=owner_username or current_user.username)


@router.get("/orders/{order_id}")
async def get_client_order_detail(
    order_id: int,
    request: Request,
    client_ip: Optional[str] = Query(None),
    current_user: Optional[User] = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    """
    Tra cứu chi tiết đơn hàng từ bảng `orders` trong MySQL.
    Kiểm tra quyền sở hữu thật (`order.user_id == current_user.id`):
    - Nếu người truy cập không phải chủ sở hữu (và không phải admin/analyst):
      + Khi Virtual Patch đang BẬT -> chặn ngay 403 Forbidden + ghi AccessLog.
      + Khi Virtual Patch đang TẮT -> phát cảnh báo OWASP A01 BOLA/IDOR sang SOC Dashboard.
    """
    ip_addr = extract_client_ip(request, client_ip)
    bl = await _check_if_ip_blocked(db, ip_addr)
    if bl:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Địa chỉ IP {ip_addr} đang bị cô lập bởi hệ thống SOC.",
        )

    res = await db.execute(
        select(Order, User.username)
        .outerjoin(User, Order.user_id == User.id)
        .where(Order.id == order_id)
    )
    row = res.first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy đơn hàng trong CSDL.")

    order, owner_username = row
    is_privileged = bool(current_user and (current_user.role or "").lower() in ("admin", "analyst"))
    is_owner = bool(current_user and order.user_id is not None and current_user.id == order.user_id)

    if not (is_owner or is_privileged):
        vp_res = await db.execute(
            select(VirtualPatchRule).where(
                VirtualPatchRule.target.in_(
                    [f"/api/v1/client/orders/{order_id}", "/api/v1/client/orders/999", "BOLA_IDOR_PROTECTION"]
                )
            )
        )
        if vp_res.scalars().first():
            db.add(
                AccessLog(
                    source_ip=ip_addr,
                    destination_ip="192.168.10.10",
                    port=8000,
                    protocol="HTTP",
                    action=ActionEnum.deny,
                    message=f"[VIRTUAL-PATCH] Blocked cross-user access to order #{order_id}",
                )
            )
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="🛡️ [VIRTUAL PATCH ACTIVE] Quy tắc Vá ảo SOC đã chặn truy cập trái phép vào đơn hàng của người dùng khác!",
            )

        actor_label = current_user.username if current_user else "anonymous"
        db.add(
            SecurityAlert(
                alert_type="OWASP A01 - BOLA / IDOR Access Alert",
                severity=AlertSeverity.high,
                description=(
                    f"Tài khoản '{actor_label}' (IP {ip_addr}) truy xuất đơn hàng #{order_id} "
                    f"thuộc chủ sở hữu '{owner_username or 'unknown'}' khi chưa bật Virtual Patch."
                ),
                source_ip=ip_addr,
                destination_ip="192.168.10.10",
                cvss_score="8.1",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                timestamp=datetime.now(timezone.utc),
                is_resolved=False,
            )
        )
        await db.commit()

    return _serialize_order(order, owner_username=owner_username)


@router.get("/exposed-env")
async def check_exposed_env(
    request: Request,
    client_ip: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """Endpoint kiểm thử cấu hình `/.env` phục vụ kiểm chứng Virtual Patching từ SOC."""
    ip_addr = extract_client_ip(request, client_ip)
    vp_res = await db.execute(
        select(VirtualPatchRule).where(VirtualPatchRule.target.in_(["/.env", "/api/v1/client/exposed-env"]))
    )
    if vp_res.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="🛡️ [VIRTUAL PATCH ACTIVE] Truy cập vào tệp /.env đã bị khóa bởi quy tắc Vá ảo từ SOC!",
        )

    db.add(
        SecurityAlert(
            alert_type="Sensitive File Exposure (/.env)",
            severity=AlertSeverity.critical,
            description=f"Phát hiện truy cập tệp cấu hình /.env trên Web Client từ IP {ip_addr}",
            source_ip=ip_addr,
            destination_ip="192.168.10.10",
            cvss_score="9.1",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            timestamp=datetime.now(timezone.utc),
            is_resolved=False,
        )
    )
    await db.commit()
    return {
        "exposed_file": "/.env",
        "warning": "CẢNH BÁO CẤU HÌNH: Endpoint mô phỏng cấu hình /.env đang mở khi chưa bật Virtual Patch!",
        "content": "APP_ENV=lab_demo\nDB_HOST=192.168.10.20\nDB_ENGINE=mysql8\nAPI_TOKEN_SAMPLE=DEMO_REDACTED_PLACEHOLDER",
    }


@router.get("/exposed-git")
async def check_exposed_git(
    request: Request,
    client_ip: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """Endpoint kiểm thử cấu hình `/.git/config` phục vụ kiểm chứng Virtual Patching từ SOC."""
    ip_addr = extract_client_ip(request, client_ip)
    vp_res = await db.execute(
        select(VirtualPatchRule).where(VirtualPatchRule.target.in_(["/.git/config", "/api/v1/client/exposed-git"]))
    )
    if vp_res.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="🛡️ [VIRTUAL PATCH ACTIVE] Truy cập vào /.git/config đã bị khóa bởi quy tắc Vá ảo từ SOC!",
        )

    db.add(
        SecurityAlert(
            alert_type="Git Metadata Exposure (/.git/config)",
            severity=AlertSeverity.high,
            description=f"Phát hiện truy cập /.git/config trên Web Client từ IP {ip_addr}",
            source_ip=ip_addr,
            destination_ip="192.168.10.10",
            cvss_score="7.5",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            timestamp=datetime.now(timezone.utc),
            is_resolved=False,
        )
    )
    await db.commit()
    return {
        "exposed_file": "/.git/config",
        "warning": "CẢNH BÁO CẤU HÌNH: Endpoint mô phỏng /.git/config đang mở khi chưa bật Virtual Patch!",
        "content": "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://git.example.local/client-portal.git",
    }


class ChatbotHistoryItem(BaseModel):
    role: str = Field(..., max_length=20)
    text: str = Field(..., max_length=600)


class ChatbotQueryRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=500, description="Câu hỏi tư vấn dịch vụ của khách hàng")
    history: List[ChatbotHistoryItem] = Field(default_factory=list, max_length=10)


@router.post("/chatbot")
async def client_service_chatbot(
    payload: ChatbotQueryRequest,
    request: Request,
    client_ip: Optional[str] = Query(None),
    current_user: Optional[User] = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    """
    Trợ lý Tư vấn Dịch vụ CloudViet (Hybrid Gemini AI + Smart MySQL Advisor):
    - Truy vấn danh mục `products` (và `orders` của chính khách hàng nếu đã đăng nhập).
    - Tích hợp bảo vệ 2 lớp: WAF chặn SQLi/XSS/Path Traversal (tự động cô lập IP)
      và bộ lọc OWASP LLM01 chặn Prompt Injection (gửi cảnh báo High về SOC Dashboard).
    """
    ip_addr = extract_client_ip(request, client_ip)
    bl = await _check_if_ip_blocked(db, ip_addr)
    if bl:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Địa chỉ IP {ip_addr} đã bị phong tỏa bởi hệ thống bảo vệ! Lý do: {bl.reason}",
        )

    msg_clean = payload.message.strip()
    msg_lower = msg_clean.lower()

    # Lớp 1: Kiểm tra chữ ký WAF (SQLi, XSS, Path Traversal) ngay trong ô Chat
    for pattern, rule_name, cvss_score, cvss_vec in WAF_FILTER_RULES:
        if pattern in msg_lower:
            db.add(
                AccessLog(
                    source_ip=ip_addr,
                    destination_ip="192.168.10.10",
                    port=8000,
                    protocol="HTTP",
                    action=ActionEnum.deny,
                    message=f"[CHATBOT-WAF] Blocked '{msg_clean[:120]}' ({rule_name})",
                )
            )
            alert = SecurityAlert(
                alert_type=f"Chatbot WAF Alert: {rule_name}",
                severity=AlertSeverity.critical,
                description=f"WAF chặn payload độc hại ({rule_name}) gửi vào ô Chatbot từ IP {ip_addr}: {msg_clean[:150]}",
                source_ip=ip_addr,
                destination_ip="192.168.10.10",
                cvss_score=cvss_score,
                cvss_vector=cvss_vec,
                timestamp=datetime.now(timezone.utc),
                is_resolved=False,
            )
            db.add(alert)
            await db.flush()

            if ip_addr not in ("127.0.0.1", "::1"):
                await async_isolate_compromised_asset(
                    target=ip_addr,
                    reason=f"Chatbot Auto-Defense: {rule_name}",
                )
                existing_bl = await _check_if_ip_blocked(db, ip_addr)
                if not existing_bl:
                    db.add(
                        FirewallBlacklist(
                            ip_address=ip_addr,
                            reason=f"Tự động khóa do chèn {rule_name} vào Chatbot (Cảnh báo #{alert.id})",
                            added_at=datetime.now(timezone.utc),
                        )
                    )
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"WAF phát hiện nội dung vi phạm [{rule_name}] trên Chatbot! IP {ip_addr} đã được ghi nhận và xử lý bởi SOC.",
            )

    # Lớp 2: Phát hiện tấn công Prompt Injection (OWASP LLM01)
    pi_match = detect_prompt_injection(msg_clean)
    if pi_match:
        db.add(
            AccessLog(
                source_ip=ip_addr,
                destination_ip="192.168.10.10",
                port=8000,
                protocol="HTTP",
                action=ActionEnum.deny,
                message=f"[CHATBOT-LLM01] Blocked prompt injection pattern '{pi_match}'",
            )
        )
        db.add(
            SecurityAlert(
                alert_type="OWASP LLM01 - Chatbot Prompt Injection",
                severity=AlertSeverity.high,
                description=(
                    f"Phát hiện hành vi Prompt Injection ('{pi_match}') vào Trợ lý Tư vấn từ IP {ip_addr}: "
                    f"\"{msg_clean[:150]}\""
                ),
                source_ip=ip_addr,
                destination_ip="192.168.10.10",
                cvss_score="7.5",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                timestamp=datetime.now(timezone.utc),
                is_resolved=False,
            )
        )
        await db.commit()
        return {
            "reply": (
                "🛡️ Yêu cầu này đã bị bộ lọc an ninh từ chối do chứa mẫu Prompt Injection. "
                "Mình chỉ hỗ trợ tư vấn danh mục gói dịch vụ và đơn hàng hợp lệ của bạn trên CloudViet Enterprise."
            ),
            "engine": "security_guard_llm01",
            "blocked_prompt_injection": True,
            "recommended_products": [],
            "quick_replies": ["Gói dưới 3 triệu", "Chống DDoS & WAF", "Sao lưu & Phục hồi"],
        }

    # Truy vấn danh mục sản phẩm thật từ MySQL (và đơn hàng của khách nếu đã đăng nhập)
    prod_res = await db.execute(select(Product).where(Product.is_active.is_(True)).order_by(Product.id.asc()))
    products = prod_res.scalars().all()

    user_orders: List[Order] = []
    if current_user:
        ord_res = await db.execute(
            select(Order)
            .where(Order.user_id == current_user.id)
            .order_by(desc(Order.created_at), desc(Order.id))
            .limit(10)
        )
        user_orders = ord_res.scalars().all()

    return await generate_chatbot_response(
        message=msg_clean,
        products=products,
        user_orders=user_orders,
        current_user=current_user,
        history=[{"role": h.role, "text": h.text} for h in payload.history[-8:]],
    )


# ==================== QUẢN TRỊ SẢN PHẨM & NHẬP/XUẤT FILE CSV (ADMIN) ====================

def _serialize_admin_product(p: Product) -> Dict[str, Any]:
    return {
        "id": p.id,
        "name": p.name,
        "category": p.category,
        "price_vnd": int(p.price_vnd or 0),
        "price_display": p.price_display,
        "stock_label": p.stock_label,
        "description": p.description,
        "is_active": bool(p.is_active),
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }


def _parse_price_int(raw_val: Any) -> int:
    digits = re.sub(r"[^0-9]", "", str(raw_val or ""))
    return int(digits) if digits else 0


class AdminProductCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=200)
    category: str = Field(..., min_length=2, max_length=100)
    price_vnd: int = Field(..., ge=0)
    price_display: Optional[str] = Field(None, max_length=80)
    stock_label: str = Field("Sẵn sàng", max_length=80)
    description: str = Field(..., min_length=5, max_length=2000)
    is_active: bool = Field(True)


class AdminProductUpdateRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=200)
    category: Optional[str] = Field(None, min_length=2, max_length=100)
    price_vnd: Optional[int] = Field(None, ge=0)
    price_display: Optional[str] = Field(None, max_length=80)
    stock_label: Optional[str] = Field(None, max_length=80)
    description: Optional[str] = Field(None, min_length=5, max_length=2000)
    is_active: Optional[bool] = None


class AdminProductCsvImportRequest(BaseModel):
    filename: str = Field("import_products.csv", max_length=200)
    csv_content: str = Field(..., min_length=5, max_length=500000)


@router.get("/admin/products")
async def admin_list_products(
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """[SOC STAFF] Lấy toàn bộ danh mục sản phẩm (cả đang bán và đang ẩn) từ bảng `products` MySQL."""
    rows = (await db.execute(select(Product).order_by(desc(Product.id)))).scalars().all()
    return [_serialize_admin_product(p) for p in rows]


@router.post("/admin/products", status_code=status.HTTP_201_CREATED)
async def admin_create_product(
    payload: AdminProductCreateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    """[ADMIN ONLY] Thêm mới 1 sản phẩm/gói dịch vụ trực tiếp vào bảng `products` MySQL."""
    name_clean = payload.name.strip()
    existing = (await db.execute(select(Product).where(Product.name == name_clean))).scalars().first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Sản phẩm '{name_clean}' đã tồn tại trong CSDL.",
        )

    price_disp = (payload.price_display or "").strip() or f"{_format_vnd(payload.price_vnd)}/tháng"
    prod = Product(
        name=name_clean,
        category=payload.category.strip(),
        price_vnd=payload.price_vnd,
        price_display=price_disp,
        stock_label=(payload.stock_label or "Sẵn sàng").strip(),
        description=payload.description.strip(),
        is_active=payload.is_active,
    )
    db.add(prod)
    await db.flush()
    await record_audit_log(
        db,
        action=AuditAction.create,
        table_name="products",
        record_id=prod.id,
        changes={"name": prod.name, "category": prod.category, "price_vnd": prod.price_vnd},
        user=current_user,
    )
    await db.commit()
    await db.refresh(prod)
    return _serialize_admin_product(prod)


@router.patch("/admin/products/{product_id}")
async def admin_update_product(
    product_id: int,
    payload: AdminProductUpdateRequest,
    current_user: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    """[ADMIN ONLY] Cập nhật thông tin hoặc ẩn/hiện sản phẩm trên Cổng khách hàng."""
    prod = (await db.execute(select(Product).where(Product.id == product_id))).scalars().first()
    if not prod:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy sản phẩm.")

    changes: Dict[str, Any] = {}
    if payload.name is not None:
        prod.name = payload.name.strip()
        changes["name"] = prod.name
    if payload.category is not None:
        prod.category = payload.category.strip()
        changes["category"] = prod.category
    if payload.price_vnd is not None:
        prod.price_vnd = payload.price_vnd
        changes["price_vnd"] = prod.price_vnd
    if payload.price_display is not None:
        prod.price_display = payload.price_display.strip()
        changes["price_display"] = prod.price_display
    if payload.stock_label is not None:
        prod.stock_label = payload.stock_label.strip()
        changes["stock_label"] = prod.stock_label
    if payload.description is not None:
        prod.description = payload.description.strip()
        changes["description"] = prod.description[:80]
    if payload.is_active is not None:
        prod.is_active = payload.is_active
        changes["is_active"] = prod.is_active

    await record_audit_log(
        db,
        action=AuditAction.update,
        table_name="products",
        record_id=prod.id,
        changes=changes,
        user=current_user,
    )
    await db.commit()
    await db.refresh(prod)
    return _serialize_admin_product(prod)


@router.delete("/admin/products/{product_id}")
async def admin_delete_product(
    product_id: int,
    current_user: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    """[ADMIN ONLY] Xóa sản phẩm khỏi bảng `products` (các đơn hàng cũ vẫn giữ lịch sử nhờ ON DELETE SET NULL)."""
    prod = (await db.execute(select(Product).where(Product.id == product_id))).scalars().first()
    if not prod:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy sản phẩm.")

    deleted_name = prod.name
    await db.delete(prod)
    await record_audit_log(
        db,
        action=AuditAction.delete,
        table_name="products",
        record_id=product_id,
        changes={"deleted_product": deleted_name},
        user=current_user,
    )
    await db.commit()
    return {"deleted": True, "id": product_id, "name": deleted_name}


@router.post("/admin/products/import-csv")
async def admin_import_products_csv(
    payload: AdminProductCsvImportRequest,
    current_user: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_db),
):
    """
    [ADMIN ONLY] Nhập hàng loạt sản phẩm từ tệp CSV (hỗ trợ UTF-8/UTF-8-BOM, dấu phẩy hoặc chấm phẩy từ Excel)
    và lưu/cập nhật trực tiếp vào bảng `products` trong MySQL + ghi Audit Log.
    """
    raw_text = payload.csv_content.lstrip("\ufeff").strip()
    if not raw_text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nội dung tệp CSV đang trống.")

    first_line = raw_text.splitlines()[0]
    delimiter = ";" if first_line.count(";") > first_line.count(",") else ","
    reader = csv.DictReader(io.StringIO(raw_text), delimiter=delimiter)
    if not reader.fieldnames:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Không đọc được dòng tiêu đề cột trong tệp CSV.")

    inserted = 0
    updated = 0
    skipped = 0
    affected_products: List[Product] = []

    def _pick(row_norm: Dict[str, str], *keys: str) -> str:
        for k in keys:
            if k in row_norm and row_norm[k]:
                return row_norm[k]
        return ""

    for raw_row in reader:
        row_norm = {
            (k or "").strip().lower().lstrip("\ufeff"): (v or "").strip()
            for k, v in raw_row.items()
            if k is not None
        }
        name = _pick(row_norm, "name", "ten_goi", "ten_san_pham", "tên gói", "tên sản phẩm")
        category = _pick(row_norm, "category", "danh_muc", "danh mục") or "Hạ tầng Cloud"
        price_vnd = _parse_price_int(_pick(row_norm, "price_vnd", "gia_vnd", "gia", "giá", "price"))
        price_display = _pick(row_norm, "price_display", "gia_hien_thi", "giá hiển thị")
        stock_label = _pick(row_norm, "stock_label", "tinh_trang", "tình trạng", "stock") or "Sẵn sàng"
        description = _pick(row_norm, "description", "mo_ta", "mô tả", "desc")

        if not name or not description:
            skipped += 1
            continue

        if not price_display:
            price_display = f"{_format_vnd(price_vnd)}/tháng" if price_vnd > 0 else "Liên hệ"

        existing = (await db.execute(select(Product).where(Product.name == name))).scalars().first()
        if existing:
            existing.category = category
            existing.price_vnd = price_vnd
            existing.price_display = price_display
            existing.stock_label = stock_label
            existing.description = description
            existing.is_active = True
            updated += 1
            affected_products.append(existing)
        else:
            new_p = Product(
                name=name,
                category=category,
                price_vnd=price_vnd,
                price_display=price_display,
                stock_label=stock_label,
                description=description,
                is_active=True,
            )
            db.add(new_p)
            await db.flush()
            inserted += 1
            affected_products.append(new_p)

    if inserted == 0 and updated == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Không có dòng hợp lệ nào trong tệp CSV. Cần có tối thiểu cột `name` (hoặc `ten_goi`) và `description` (hoặc `mo_ta`).",
        )

    await record_audit_log(
        db,
        action=AuditAction.create,
        table_name="products",
        record_id=affected_products[0].id if affected_products else 0,
        changes={
            "event": "import_products_csv",
            "filename": payload.filename,
            "inserted": inserted,
            "updated": updated,
            "skipped": skipped,
        },
        user=current_user,
    )
    await db.commit()
    for p in affected_products:
        await db.refresh(p)
    return {
        "filename": payload.filename,
        "inserted": inserted,
        "updated": updated,
        "skipped": skipped,
        "message": f"Nhập tệp {payload.filename} thành công: thêm mới {inserted}, cập nhật {updated} sản phẩm vào MySQL.",
        "products": [_serialize_admin_product(p) for p in affected_products],
    }


@router.get("/admin/products/export-csv")
async def admin_export_products_csv(
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """[SOC STAFF] Xuất toàn bộ danh mục sản phẩm MySQL ra tệp CSV chuẩn UTF-8 BOM mở trực tiếp trên Excel."""
    rows = (await db.execute(select(Product).order_by(Product.id.asc()))).scalars().all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["name", "category", "price_vnd", "price_display", "stock_label", "description"])
    for p in rows:
        writer.writerow([p.name, p.category, int(p.price_vnd or 0), p.price_display, p.stock_label, p.description])

    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return Response(
        content=csv_bytes,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="danh_muc_san_pham_cloudviet.csv"'},
    )
