import csv
import html
import io
import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from enum import Enum
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, validator
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, update, delete, func
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload
from typing import List, Optional, Dict, Any

from app.core.database import get_db
from app.core.auth import (
    require_roles,
    require_soc_writer_or_sensor,
    extract_client_ip,
)
from app.core.audit import record_audit_log
from app.models import (
    User,
    Host,
    SecurityAlert,
    AccessLog,
    FirewallBlacklist,
    Incident,
    IncidentSeverity,
    IncidentStatus,
    RemediationTicket,
    VirtualPatchRule,
    BackupSnapshot,
    LoginAttempt,
    AuditAction,
)
from app.services.soc_copilot import generate_soc_copilot_response
from app.schemas import (
    SecurityAlertCreate,
    SecurityAlertResponse,
    FirewallBlacklistResponse,
)
from app.services.security import (
    async_isolate_compromised_asset,
    async_unisolate_compromised_asset,
    read_recent_isolation_logs,
    validate_target_identifier,
)
from app.services.threat_intel import get_ip_risk_score

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/security", tags=["security"])

BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_SECONDS = 60


class IsolationRequest(BaseModel):
    """Schema Pydantic kiểm tra dữ liệu đầu vào khi yêu cầu cô lập hoặc gỡ cô lập (IP hoặc MAC)."""
    target: str = Field(..., min_length=4, max_length=64, description="Địa chỉ IP hoặc địa chỉ MAC mục tiêu")
    reason: str = Field(
        "Automated Incident Isolation",
        min_length=3,
        max_length=255,
        description="Lý do thực hiện cô lập hoặc gỡ cô lập sự cố",
    )

    @validator("target")
    def validate_target_format(cls, value: str) -> str:
        return validate_target_identifier(value)


class HoneypotLoginRequest(BaseModel):
    """Schema dữ liệu đầu vào cho cổng đăng nhập giám sát phát hiện tấn công dò mật khẩu (Brute Force)."""
    username: str = Field(..., min_length=1, max_length=100)
    password: str = Field(..., min_length=1, max_length=100)


@router.get("/alerts", response_model=List[SecurityAlertResponse])
async def get_recent_alerts(
    limit: int = Query(50, ge=1, le=100, description="Số lượng cảnh báo tối đa trả về trên mỗi trang"),
    offset: int = Query(0, ge=0, description="Vị trí bắt đầu phân trang (offset)"),
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách các cảnh báo bảo mật (Security Alerts) mới nhất theo thứ tự thời gian giảm dần."""
    try:
        result = await db.execute(
            select(SecurityAlert)
            .order_by(desc(SecurityAlert.created_at), desc(SecurityAlert.id))
            .offset(offset)
            .limit(limit)
        )
        return result.scalars().all()
    except SQLAlchemyError as db_err:
        logger.error("Lỗi cơ sở dữ liệu khi truy vấn danh sách cảnh báo bảo mật: %s", db_err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể truy vấn danh sách cảnh báo bảo mật từ cơ sở dữ liệu.",
        )


@router.post("/alerts", response_model=Dict[str, Any], status_code=status.HTTP_201_CREATED)
async def create_security_alert(
    payload: SecurityAlertCreate,
    request: Request,
    actor: Optional[User] = Depends(require_soc_writer_or_sensor),
    db: AsyncSession = Depends(get_db),
):
    """
    Tạo mới một cảnh báo an ninh (Security Alert) từ SOC (admin/analyst) hoặc Webhook IDS (X-Sensor-Key).
    Nếu `auto_isolate=True` và mức độ cảnh báo là `high`/`critical` (hoặc điểm rủi ro IP >= 85),
    hệ thống tự động thực thi kịch bản cô lập, lưu vào `firewall_blacklist` và ghi Audit Log.
    """
    try:
        alert_time = payload.timestamp or datetime.now(timezone.utc)
        detected_source_ip = payload.source_ip
        if not detected_source_ip:
            client_ip = extract_client_ip(request)
            if client_ip not in ("127.0.0.1", "::1"):
                detected_source_ip = client_ip

        detected_dest_ip = payload.destination_ip
        if not detected_dest_ip and request.url.hostname:
            try:
                detected_dest_ip = str(ipaddress.ip_address(request.url.hostname))
            except ValueError:
                detected_dest_ip = "192.168.10.10"

        default_cvss_map = {
            "critical": ("9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            "high": ("8.1", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"),
            "medium": ("5.3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
            "low": ("3.1", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"),
        }
        def_score, def_vec = default_cvss_map.get(
            payload.severity.value, ("5.3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
        )

        new_alert = SecurityAlert(
            alert_type=payload.alert_type.strip(),
            severity=payload.severity.value,
            description=payload.description.strip(),
            source_ip=detected_source_ip,
            destination_ip=detected_dest_ip,
            cvss_score=payload.cvss_score or def_score,
            cvss_vector=payload.cvss_vector or def_vec,
            timestamp=alert_time,
            is_resolved=False,
        )
        db.add(new_alert)
        await db.flush()
        await record_audit_log(
            db,
            action=AuditAction.create,
            table_name="security_alerts",
            record_id=new_alert.id,
            changes={"alert_type": new_alert.alert_type, "severity": payload.severity.value, "source_ip": detected_source_ip},
            user=actor,
        )
        await db.commit()
        await db.refresh(new_alert)

        isolation_result = None
        risk_score = 0

        if detected_source_ip:
            risk_score = await get_ip_risk_score(detected_source_ip, db=db)
            should_isolate = payload.auto_isolate and (
                payload.severity.value in ("high", "critical") or risk_score >= 85
            )
            if should_isolate:
                isolation_result = await async_isolate_compromised_asset(
                    target=detected_source_ip,
                    reason=f"Auto-isolation triggered by {payload.alert_type} ({payload.severity.value})",
                )
                if isolation_result.get("success"):
                    new_alert.is_resolved = False
                    existing_bl = await db.execute(
                        select(FirewallBlacklist).where(FirewallBlacklist.ip_address == detected_source_ip)
                    )
                    if not existing_bl.scalars().first():
                        blacklist_entry = FirewallBlacklist(
                            ip_address=detected_source_ip,
                            reason=f"Tự động chặn do cảnh báo #{new_alert.id}: {payload.alert_type}",
                            added_at=datetime.now(timezone.utc),
                        )
                        db.add(blacklist_entry)
                        await db.flush()
                        await record_audit_log(
                            db,
                            action=AuditAction.create,
                            table_name="firewall_blacklist",
                            record_id=blacklist_entry.id,
                            changes={"ip_address": detected_source_ip, "trigger_alert_id": new_alert.id},
                            user=actor,
                        )
                    await db.commit()
                    await db.refresh(new_alert)

        return {
            "alert": SecurityAlertResponse.model_validate(new_alert)
            if hasattr(SecurityAlertResponse, "model_validate")
            else SecurityAlertResponse.from_orm(new_alert),
            "risk_score": risk_score,
            "isolation": isolation_result,
        }
    except ValueError as val_err:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))
    except SQLAlchemyError as db_err:
        await db.rollback()
        logger.error("Lỗi cơ sở dữ liệu khi tạo cảnh báo bảo mật: %s", db_err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể lưu cảnh báo bảo mật vào cơ sở dữ liệu.",
        )
    except Exception as exc:
        await db.rollback()
        logger.error("Lỗi hệ thống khi xử lý cảnh báo bảo mật: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Lỗi xử lý cảnh báo: {str(exc)}",
        )


@router.get("/blacklist", response_model=List[FirewallBlacklistResponse])
async def get_blacklist(
    limit: int = Query(100, ge=1, le=1000, description="Số lượng địa chỉ IP bị chặn tối đa trả về"),
    offset: int = Query(0, ge=0, description="Vị trí bắt đầu phân trang (offset)"),
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách các địa chỉ IP hiện đang bị cô lập trong bảng `firewall_blacklist`."""
    try:
        result = await db.execute(
            select(FirewallBlacklist)
            .order_by(desc(FirewallBlacklist.added_at), desc(FirewallBlacklist.id))
            .offset(offset)
            .limit(limit)
        )
        return result.scalars().all()
    except SQLAlchemyError as db_err:
        logger.error("Lỗi cơ sở dữ liệu khi lấy danh sách đen tường lửa: %s", db_err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể truy vấn danh sách đen tường lửa từ cơ sở dữ liệu.",
        )


@router.post("/isolate")
async def isolate_incident_endpoint(
    payload: IsolationRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """
    [ADMIN / ANALYST] Kích hoạt kịch bản cô lập IP hoặc MAC qua Python subprocess,
    lưu vào `firewall_blacklist` và ghi nhận Audit Log trong MySQL.
    """
    try:
        result = await async_isolate_compromised_asset(payload.target, payload.reason)
        if not result["success"]:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Thực thi kịch bản cô lập thất bại: {result['stderr'] or result['stdout']}",
            )

        is_ip_target = False
        try:
            ipaddress.ip_address(result["target"])
            is_ip_target = True
        except ValueError:
            is_ip_target = False

        record_id = 0
        if is_ip_target:
            try:
                existing_bl = await db.execute(
                    select(FirewallBlacklist).where(FirewallBlacklist.ip_address == result["target"])
                )
                bl_row = existing_bl.scalars().first()
                if not bl_row:
                    bl_row = FirewallBlacklist(
                        ip_address=result["target"],
                        reason=payload.reason,
                        added_at=datetime.now(timezone.utc),
                    )
                    db.add(bl_row)
                    await db.flush()
                record_id = bl_row.id
                await db.execute(
                    update(SecurityAlert)
                    .where(SecurityAlert.source_ip == result["target"])
                    .values(is_resolved=False)
                )
                await record_audit_log(
                    db,
                    action=AuditAction.create,
                    table_name="firewall_blacklist",
                    record_id=record_id,
                    changes={"action": "isolate", "target": result["target"], "reason": payload.reason},
                    user=current_user,
                )
                await db.commit()
            except SQLAlchemyError as db_err:
                await db.rollback()
                logger.warning("Đã chạy kịch bản cô lập nhưng không thể cập nhật DB: %s", db_err)
        else:
            await record_audit_log(
                db,
                action=AuditAction.create,
                table_name="firewall_blacklist",
                record_id=0,
                changes={"action": "isolate_mac", "target": result["target"], "reason": payload.reason},
                user=current_user,
                commit=True,
            )

        return result
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc))
    except Exception as exc:
        logger.error("Lỗi không xác định khi thực thi cô lập sự cố: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Lỗi hệ thống khi cô lập sự cố: {str(exc)}",
        )


@router.post("/unisolate")
async def unisolate_incident_endpoint(
    payload: IsolationRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """
    [ADMIN / ANALYST] Gỡ cô lập (Un-isolate / Remediation) trên tường lửa,
    xóa IP khỏi `firewall_blacklist`, chuyển cảnh báo sang RESOLVED và ghi Audit Log.
    """
    try:
        result = await async_unisolate_compromised_asset(payload.target, payload.reason)
        if not result["success"]:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Thực thi gỡ cô lập thất bại: {result['stderr'] or result['stdout']}",
            )

        is_ip_target = False
        try:
            ipaddress.ip_address(result["target"])
            is_ip_target = True
        except ValueError:
            is_ip_target = False

        if is_ip_target:
            try:
                existing_bl = await db.execute(
                    select(FirewallBlacklist).where(FirewallBlacklist.ip_address == result["target"])
                )
                bl_row = existing_bl.scalars().first()
                bl_id = bl_row.id if bl_row else 0
                await db.execute(
                    delete(FirewallBlacklist).where(FirewallBlacklist.ip_address == result["target"])
                )
                await db.execute(
                    update(SecurityAlert)
                    .where(SecurityAlert.source_ip == result["target"])
                    .values(is_resolved=True, updated_at=datetime.now(timezone.utc))
                )
                await record_audit_log(
                    db,
                    action=AuditAction.delete,
                    table_name="firewall_blacklist",
                    record_id=bl_id,
                    changes={"action": "unisolate", "target": result["target"], "reason": payload.reason},
                    user=current_user,
                )
                await db.commit()
            except SQLAlchemyError as db_err:
                await db.rollback()
                logger.warning("Đã gỡ quy tắc tường lửa nhưng không thể cập nhật DB: %s", db_err)

        return result
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except Exception as exc:
        logger.error("Lỗi hệ thống khi gỡ cô lập sự cố: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Lỗi hệ thống khi gỡ cô lập: {str(exc)}",
        )


@router.post("/honeypot-login")
async def honeypot_login_detector(
    payload: HoneypotLoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Endpoint bẫy giám sát đăng nhập (Honeypot / Brute Force Detector) lưu trạng thái bền vững
    trong bảng `login_attempts` của MySQL (hỗ trợ đa worker/đa máy khách đồng thời).
    """
    attacker_ip = extract_client_ip(request)
    now_utc = datetime.now(timezone.utc)
    window_start = now_utc - timedelta(seconds=BRUTE_FORCE_WINDOW_SECONDS)

    db.add(
        LoginAttempt(
            ip_address=attacker_ip,
            username=payload.username.strip()[:100],
            endpoint="/api/v1/security/honeypot-login",
            succeeded=False,
            created_at=now_utc,
        )
    )
    await db.flush()

    count_res = await db.execute(
        select(func.count(LoginAttempt.id)).where(
            LoginAttempt.ip_address == attacker_ip,
            LoginAttempt.endpoint == "/api/v1/security/honeypot-login",
            LoginAttempt.succeeded.is_(False),
            LoginAttempt.created_at >= window_start,
        )
    )
    attempt_count = int(count_res.scalar() or 0)

    if attempt_count >= BRUTE_FORCE_THRESHOLD:
        alert_desc = (
            f"Phát hiện tấn công Brute Force ({attempt_count} lần thử mật khẩu trong {BRUTE_FORCE_WINDOW_SECONDS}s "
            f"cho tài khoản '{payload.username}') từ IP {attacker_ip}"
        )
        new_alert = SecurityAlert(
            alert_type="HTTP Brute Force Attack",
            severity="critical",
            description=alert_desc,
            source_ip=attacker_ip,
            destination_ip=request.url.hostname
            if request.url.hostname not in ("localhost", "127.0.0.1")
            else "192.168.10.10",
            cvss_score="8.6",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            timestamp=now_utc,
            is_resolved=False,
        )
        db.add(new_alert)
        await db.flush()

        iso_res = None
        if attacker_ip not in ("127.0.0.1", "::1"):
            iso_res = await async_isolate_compromised_asset(
                target=attacker_ip,
                reason=f"Auto-Blocked Brute Force ({attempt_count} failed logins)",
            )
            if iso_res.get("success"):
                existing_bl = await db.execute(
                    select(FirewallBlacklist).where(FirewallBlacklist.ip_address == attacker_ip)
                )
                if not existing_bl.scalars().first():
                    db.add(
                        FirewallBlacklist(
                            ip_address=attacker_ip,
                            reason=f"Tự động chặn Brute Force (Cảnh báo #{new_alert.id})",
                            added_at=now_utc,
                        )
                    )

        # Dọn các lượt thử cũ trong cửa sổ sau khi đã kích hoạt cô lập
        await db.execute(
            delete(LoginAttempt).where(
                LoginAttempt.ip_address == attacker_ip,
                LoginAttempt.endpoint == "/api/v1/security/honeypot-login",
                LoginAttempt.created_at >= window_start,
            )
        )
        await db.commit()

        return {
            "authenticated": False,
            "auto_isolated": True,
            "attacker_ip": attacker_ip,
            "attempts": attempt_count,
            "message": f"Đã vượt ngưỡng {BRUTE_FORCE_THRESHOLD} lần thử! IP {attacker_ip} đã bị cô lập tự động.",
            "isolation": iso_res,
        }

    await db.commit()
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=f"Sai thông tin đăng nhập (Lần thử {attempt_count}/{BRUTE_FORCE_THRESHOLD} trước khi khóa IP).",
    )


@router.get("/logs")
async def get_isolation_logs(
    lines: int = Query(25, ge=1, le=200, description="Số dòng nhật ký mới nhất từ isolation.log"),
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
):
    """Trả về các dòng nhật ký thực thi tường lửa có cấu trúc mới nhất từ `automation/logs/isolation.log`."""
    return {"logs": read_recent_isolation_logs(max_lines=lines)}


class ExportReportFormat(str, Enum):
    """Định dạng tệp báo cáo an ninh xuất ra từ hệ thống."""
    csv = "csv"
    html = "html"
    json = "json"


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _resolve_alert_status_label(alert: SecurityAlert, blocked_ips: set[str]) -> str:
    src_ip = str(alert.source_ip) if alert.source_ip else ""
    if src_ip and src_ip in blocked_ips:
        return "ISOLATED (Đang cô lập)"
    if alert.is_resolved:
        return "RESOLVED (Đã xử lý)"
    return "OPEN (Chưa xử lý)"


def _build_csv_report(
    generated_at: str,
    hosts: List[Host],
    alerts: List[SecurityAlert],
    blacklist: List[FirewallBlacklist],
) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    blocked_ips = {str(item.ip_address) for item in blacklist}

    writer.writerow(["BÁO CÁO GIÁM SÁT AN NINH & TÀI SẢN SỐ (SECOPS DASHBOARD)"])
    writer.writerow(["Thời điểm xuất báo cáo", generated_at])
    writer.writerow(["Tổng số máy chủ", len(hosts)])
    writer.writerow(["Tổng số cảnh báo", len(alerts)])
    writer.writerow(["IP đang bị cô lập", len(blacklist)])
    writer.writerow([])

    writer.writerow(["1. DANH SÁCH TÀI SẢN MÁY CHỦ"])
    writer.writerow(["ID", "Hostname", "Địa chỉ IP", "Địa chỉ MAC", "Cổng dịch vụ", "Số API Endpoint", "Trạng thái"])
    for h in hosts:
        ip_str = str(h.ip_address) if h.ip_address else "N/A"
        ports_str = ", ".join(f"{p.port_number}/{p.protocol.value}" for p in (h.ports or [])) or "Không có"
        ep_count = len(h.endpoints or [])
        status_label = "Đang cô lập" if ip_str in blocked_ips else "Hoạt động bình thường"
        writer.writerow([
            h.id,
            _csv_safe(h.hostname),
            _csv_safe(ip_str),
            _csv_safe(h.mac_address or "N/A"),
            _csv_safe(ports_str),
            ep_count,
            status_label,
        ])
    writer.writerow([])

    writer.writerow(["2. DANH SÁCH IP ĐANG BỊ CÔ LẬP TRÊN TƯỜNG LỬA"])
    writer.writerow(["ID", "Địa chỉ IP bị chặn", "Lý do cô lập", "Thời điểm chặn"])
    for bl in blacklist:
        writer.writerow([
            bl.id,
            _csv_safe(str(bl.ip_address)),
            _csv_safe(bl.reason),
            bl.added_at.isoformat() if bl.added_at else "",
        ])
    writer.writerow([])

    writer.writerow(["3. DANH SÁCH CẢNH BÁO AN NINH (CHUẨN CVSS v3.1)"])
    writer.writerow(["ID", "Loại cảnh báo", "Mức độ", "Điểm CVSS v3.1", "Vector CVSS v3.1", "IP Nguồn", "IP Đích", "Mô tả chi tiết", "Trạng thái", "Thời điểm ghi nhận"])
    for a in alerts:
        writer.writerow([
            a.id,
            _csv_safe(a.alert_type),
            _csv_safe(a.severity.value if hasattr(a.severity, "value") else a.severity),
            _csv_safe(a.cvss_score or "7.5"),
            _csv_safe(a.cvss_vector or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            _csv_safe(str(a.source_ip) if a.source_ip else "N/A"),
            _csv_safe(str(a.destination_ip) if a.destination_ip else "N/A"),
            _csv_safe(a.description),
            _resolve_alert_status_label(a, blocked_ips),
            a.created_at.isoformat() if a.created_at else "",
        ])

    return buf.getvalue().encode("utf-8-sig")


def _build_html_report(
    generated_at: str,
    hosts: List[Host],
    alerts: List[SecurityAlert],
    blacklist: List[FirewallBlacklist],
    logs: List[str],
) -> str:
    blocked_ips = {str(item.ip_address) for item in blacklist}
    esc = html.escape

    host_rows = "".join(
        f"<tr><td>#{h.id}</td><td><b>{esc(h.hostname)}</b></td>"
        f"<td><code>{esc(str(h.ip_address) if h.ip_address else 'N/A')}</code></td>"
        f"<td><code>{esc(h.mac_address or 'N/A')}</code></td>"
        f"<td>{esc(', '.join(f'{p.port_number}/{p.protocol.value}' for p in (h.ports or [])) or 'Không có')}</td>"
        f"<td>{len(h.endpoints or [])}</td>"
        f"<td>{'<span class=\"badge red\">Đang cô lập</span>' if (h.ip_address and str(h.ip_address) in blocked_ips) else '<span class=\"badge green\">Bình thường</span>'}</td></tr>"
        for h in hosts
    ) or "<tr><td colspan='7' class='empty'>Không có dữ liệu máy chủ.</td></tr>"

    bl_rows = "".join(
        f"<tr><td>#{bl.id}</td><td><code>{esc(str(bl.ip_address))}</code></td>"
        f"<td>{esc(bl.reason)}</td>"
        f"<td>{esc(bl.added_at.strftime('%Y-%m-%d %H:%M:%S UTC') if bl.added_at else 'N/A')}</td></tr>"
        for bl in blacklist
    ) or "<tr><td colspan='4' class='empty'>Hiện không có IP nào trong danh sách cô lập tường lửa.</td></tr>"

    alert_rows = ""
    for a in alerts:
        sev = a.severity.value if hasattr(a.severity, "value") else str(a.severity)
        status_label = _resolve_alert_status_label(a, blocked_ips)
        badge_cls = "red" if "ISOLATED" in status_label else ("green" if "RESOLVED" in status_label else "amber")
        cvss_str = a.cvss_score or ("9.8" if sev == "critical" else ("8.1" if sev == "high" else "5.3"))
        alert_rows += (
            f"<tr><td>#{a.id}</td><td><b>{esc(a.alert_type)}</b></td>"
            f"<td>{esc(sev.upper())}</td>"
            f"<td><b>{esc(cvss_str)}</b></td>"
            f"<td><code>{esc(str(a.source_ip) if a.source_ip else 'N/A')}</code></td>"
            f"<td><code>{esc(str(a.destination_ip) if a.destination_ip else 'N/A')}</code></td>"
            f"<td>{esc(a.description)}</td>"
            f"<td><span class='badge {badge_cls}'>{esc(status_label)}</span></td></tr>"
        )
    if not alert_rows:
        alert_rows = "<tr><td colspan='8' class='empty'>Chưa có cảnh báo bảo mật nào.</td></tr>"

    log_block = esc("\n".join(logs)) if logs else "Chưa có nhật ký thực thi tường lửa."

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <title>Báo cáo An ninh Hệ thống SecOps - {esc(generated_at)}</title>
  <style>
    body {{ font-family: "Times New Roman", Arial, sans-serif; color: #111827; margin: 28px 36px; line-height: 1.45; }}
    .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #1e293b; padding-bottom: 12px; margin-bottom: 20px; }}
    h1 {{ font-size: 20px; margin: 0 0 6px 0; text-transform: uppercase; color: #0f172a; }}
    h2 {{ font-size: 15px; margin: 22px 0 8px 0; color: #0f172a; border-left: 4px solid #2563eb; padding-left: 8px; }}
    .meta {{ font-size: 13px; color: #475569; }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 18px; }}
    .kpi {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 14px; background: #f8fafc; }}
    .kpi-label {{ font-size: 12px; color: #475569; text-transform: uppercase; }}
    .kpi-val {{ font-size: 22px; font-weight: bold; color: #0f172a; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 14px; font-size: 12.5px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; font-weight: bold; }}
    .empty {{ text-align: center; color: #64748b; font-style: italic; }}
    code {{ font-family: Consolas, monospace; font-size: 12px; }}
    .badge {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: bold; white-space: nowrap; }}
    .badge.red {{ background: #fee2e2; color: #991b1b; }}
    .badge.green {{ background: #dcfce7; color: #166534; }}
    .badge.amber {{ background: #fef3c7; color: #92400e; }}
    pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; font-size: 11.5px; white-space: pre-wrap; }}
    .print-btn {{ background: #2563eb; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; cursor: pointer; font-size: 13px; }}
    @media print {{ .no-print {{ display: none; }} body {{ margin: 12mm; }} }}
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>Báo cáo Giám sát An ninh &amp; Quản lý Tài sản số</h1>
      <div class="meta">Thời điểm xuất báo cáo: <b>{esc(generated_at)}</b></div>
    </div>
    <button class="print-btn no-print" onclick="window.print()">In / Lưu PDF</button>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Tổng Tài sản Máy chủ</div><div class="kpi-val">{len(hosts)}</div></div>
    <div class="kpi"><div class="kpi-label">Tổng Cảnh báo Ghi nhận</div><div class="kpi-val">{len(alerts)}</div></div>
    <div class="kpi"><div class="kpi-label">IP Đang Bị Cô Lập</div><div class="kpi-val">{len(blacklist)}</div></div>
  </div>

  <h2>1. Danh mục Tài sản Máy chủ</h2>
  <table>
    <thead><tr><th>ID</th><th>Hostname</th><th>IP</th><th>MAC</th><th>Cổng dịch vụ</th><th>Endpoints</th><th>Trạng thái</th></tr></thead>
    <tbody>{host_rows}</tbody>
  </table>

  <h2>2. Danh sách IP Đang Bị Cô Lập Trên Tường Lửa</h2>
  <table>
    <thead><tr><th>ID</th><th>Địa chỉ IP</th><th>Lý do cô lập</th><th>Thời điểm chặn</th></tr></thead>
    <tbody>{bl_rows}</tbody>
  </table>

  <h2>3. Danh sách Cảnh báo An ninh (Theo chuẩn CVSS v3.1)</h2>
  <table>
    <thead><tr><th>ID</th><th>Loại cảnh báo</th><th>Mức độ</th><th>CVSS v3.1</th><th>IP Nguồn</th><th>IP Đích</th><th>Mô tả chi tiết</th><th>Trạng thái</th></tr></thead>
    <tbody>{alert_rows}</tbody>
  </table>

  <h2>4. Nhật ký Thực thi Tường lửa Gần đây</h2>
  <pre>{log_block}</pre>
</body>
</html>"""


@router.get("/export-report")
async def export_security_report(
    format: ExportReportFormat = Query(
        ExportReportFormat.csv,
        description="Định dạng tệp báo cáo muốn xuất (csv, html hoặc json)",
    ),
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Xuất báo cáo tổng hợp tình trạng Tài sản số, Cảnh báo an ninh, Danh sách đen và Nhật ký."""
    try:
        hosts_res = await db.execute(
            select(Host)
            .options(selectinload(Host.ports), selectinload(Host.endpoints))
            .order_by(Host.id.asc())
        )
        hosts = hosts_res.scalars().unique().all()

        alerts_res = await db.execute(
            select(SecurityAlert).order_by(desc(SecurityAlert.created_at), desc(SecurityAlert.id))
        )
        alerts = alerts_res.scalars().all()

        bl_res = await db.execute(
            select(FirewallBlacklist).order_by(desc(FirewallBlacklist.added_at), desc(FirewallBlacklist.id))
        )
        blacklist = bl_res.scalars().all()

        logs = read_recent_isolation_logs(max_lines=30)
        now_utc = datetime.now(timezone.utc)
        stamp = now_utc.strftime("%Y%m%d_%H%M%S")
        generated_at = now_utc.strftime("%Y-%m-%d %H:%M:%S UTC")

        if format == ExportReportFormat.csv:
            csv_bytes = _build_csv_report(generated_at, hosts, alerts, blacklist)
            return Response(
                content=csv_bytes,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="secops_report_{stamp}.csv"'},
            )

        if format == ExportReportFormat.html:
            html_content = _build_html_report(generated_at, hosts, alerts, blacklist, logs)
            return Response(
                content=html_content.encode("utf-8"),
                media_type="text/html; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="secops_report_{stamp}.html"'},
            )

        blocked_ips = {str(item.ip_address) for item in blacklist}
        payload = {
            "generated_at": generated_at,
            "exported_by": current_user.username,
            "summary": {
                "total_hosts": len(hosts),
                "total_alerts": len(alerts),
                "isolated_ips": len(blacklist),
            },
            "hosts": [
                {
                    "id": h.id,
                    "hostname": h.hostname,
                    "ip_address": str(h.ip_address) if h.ip_address else None,
                    "mac_address": h.mac_address,
                    "ports": [f"{p.port_number}/{p.protocol.value}" for p in (h.ports or [])],
                    "endpoints_count": len(h.endpoints or []),
                }
                for h in hosts
            ],
            "blacklist": [
                {
                    "id": bl.id,
                    "ip_address": str(bl.ip_address),
                    "reason": bl.reason,
                    "added_at": bl.added_at.isoformat() if bl.added_at else None,
                }
                for bl in blacklist
            ],
            "alerts": [
                {
                    "id": a.id,
                    "alert_type": a.alert_type,
                    "severity": a.severity.value if hasattr(a.severity, "value") else str(a.severity),
                    "source_ip": str(a.source_ip) if a.source_ip else None,
                    "destination_ip": str(a.destination_ip) if a.destination_ip else None,
                    "description": a.description,
                    "status": _resolve_alert_status_label(a, blocked_ips),
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                }
                for a in alerts
            ],
            "recent_isolation_logs": logs,
        }
        return JSONResponse(
            content=payload,
            headers={"Content-Disposition": f'attachment; filename="secops_report_{stamp}.json"'},
        )
    except SQLAlchemyError as db_err:
        logger.error("Lỗi cơ sở dữ liệu khi xuất báo cáo an ninh: %s", db_err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không thể truy vấn dữ liệu để xuất báo cáo an ninh.",
        )


@router.get("/tickets")
async def list_remediation_tickets(
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách phiếu yêu cầu khắc phục lỗ hổng (Remediation Tickets) và quy tắc Vá ảo (Virtual Patch)."""
    t_res = await db.execute(select(RemediationTicket).order_by(desc(RemediationTicket.id)))
    tickets = t_res.scalars().all()

    vp_res = await db.execute(select(VirtualPatchRule).order_by(desc(VirtualPatchRule.id)))
    patches = vp_res.scalars().all()

    return {
        "tickets": [
            {
                "id": t.id,
                "incident_id": t.incident_id,
                "ticket_id": t.ticket_id,
                "description": t.description,
                "status": t.status,
                "assigned_to": t.assigned_to,
                "created_at": t.created_at.isoformat() if t.created_at else None,
            }
            for t in tickets
        ],
        "virtual_patches": [
            {
                "id": p.id,
                "target": p.target,
                "applies_to": p.applies_to,
                "rule_description": p.rule_description,
                "created_at": p.created_at.isoformat() if p.created_at else None,
            }
            for p in patches
        ],
    }


class VirtualPatchToggleRequest(BaseModel):
    target: str = Field(..., description="Đường dẫn mục tiêu cần bật/tắt Vá ảo (/.env, /.git/config, /api/v1/client/orders/999)")
    rule_description: str = Field("Chặn truy cập trái phép qua SecOps Virtual Patching")


@router.post("/virtual-patch")
async def toggle_virtual_patch(
    payload: VirtualPatchToggleRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """[ADMIN / ANALYST] Bật hoặc tắt quy tắc Vá lỗ hổng ảo (Virtual Patching) bảo vệ Trang Web Client."""
    t_clean = payload.target.strip()
    existing = await db.execute(select(VirtualPatchRule).where(VirtualPatchRule.target == t_clean))
    rule = existing.scalars().first()
    if rule:
        rule_id = rule.id
        await db.delete(rule)
        await record_audit_log(
            db,
            action=AuditAction.delete,
            table_name="virtual_patch_rules",
            record_id=rule_id,
            changes={"action": "disable_virtual_patch", "target": t_clean},
            user=current_user,
        )
        await db.commit()
        return {"active": False, "target": t_clean, "message": f"Đã gỡ quy tắc Vá ảo trên {t_clean}"}

    inc_res = await db.execute(select(Incident).order_by(desc(Incident.id)))
    inc = inc_res.scalars().first()
    if not inc:
        inc = Incident(
            title="Hồ sơ bảo vệ Virtual Patching",
            description="Tự động khởi tạo cho quy tắc Vá lỗ hổng ảo",
            severity=IncidentSeverity.high,
            status=IncidentStatus.open,
            reported_at=datetime.now(timezone.utc),
        )
        db.add(inc)
        await db.flush()

    new_rule = VirtualPatchRule(
        incident_id=inc.id,
        target=t_clean,
        applies_to="WAF_VIRTUAL_PATCH",
        rule_description=payload.rule_description,
    )
    db.add(new_rule)
    await db.flush()
    await record_audit_log(
        db,
        action=AuditAction.create,
        table_name="virtual_patch_rules",
        record_id=new_rule.id,
        changes={"action": "enable_virtual_patch", "target": t_clean},
        user=current_user,
    )
    await db.commit()
    return {"active": True, "target": t_clean, "message": f"Đã kích hoạt Vá ảo (Virtual Patch) bảo vệ {t_clean}!"}


@router.post("/tickets/{ticket_db_id}/resolve")
async def resolve_remediation_ticket(
    ticket_db_id: int,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """[ADMIN / ANALYST] Đánh dấu hoàn tất xử lý một phiếu khắc phục lỗ hổng (Remediation Ticket)."""
    res = await db.execute(select(RemediationTicket).where(RemediationTicket.id == ticket_db_id))
    ticket = res.scalars().first()
    if not ticket:
        raise HTTPException(status_code=404, detail="Không tìm thấy phiếu khắc phục.")
    old_status = ticket.status
    ticket.status = "resolved" if ticket.status != "resolved" else "open"
    await record_audit_log(
        db,
        action=AuditAction.update,
        table_name="remediation_tickets",
        record_id=ticket.id,
        changes={"ticket_id": ticket.ticket_id, "status": f"{old_status} -> {ticket.status}"},
        user=current_user,
    )
    await db.commit()
    return {"id": ticket.id, "ticket_id": ticket.ticket_id, "status": ticket.status}


class SocCopilotQueryRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=600, description="Câu hỏi phân tích hoặc yêu cầu tóm tắt log SOC")


@router.post("/copilot")
async def soc_ai_copilot(
    payload: SocCopilotQueryRequest,
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """
    [ADMIN / ANALYST / VIEWER] Trợ lý Phân tích & Tóm tắt Log SOC (SOC Copilot).
    Truy vấn dữ liệu thời gian thực từ MySQL (cảnh báo, access_logs, blacklist, virtual_patches, tickets, DR snapshots)
    để tóm tắt tình hình an ninh, điều tra IP nguồn và đề xuất Playbook xử lý sự cố.
    Tài khoản `customer` bị chặn 403 tuyệt đối.
    """
    alerts = (
        await db.execute(select(SecurityAlert).order_by(desc(SecurityAlert.timestamp), desc(SecurityAlert.id)).limit(50))
    ).scalars().all()
    access_logs = (
        await db.execute(select(AccessLog).order_by(desc(AccessLog.timestamp), desc(AccessLog.id)).limit(50))
    ).scalars().all()
    blacklist = (
        await db.execute(select(FirewallBlacklist).order_by(desc(FirewallBlacklist.added_at)).limit(50))
    ).scalars().all()
    virtual_patches = (
        await db.execute(select(VirtualPatchRule).order_by(desc(VirtualPatchRule.created_at)).limit(30))
    ).scalars().all()
    tickets = (
        await db.execute(select(RemediationTicket).order_by(desc(RemediationTicket.created_at)).limit(30))
    ).scalars().all()
    snapshots = (
        await db.execute(select(BackupSnapshot).order_by(desc(BackupSnapshot.created_at)).limit(15))
    ).scalars().all()

    return await generate_soc_copilot_response(
        message=payload.message,
        alerts=alerts,
        access_logs=access_logs,
        blacklist=blacklist,
        virtual_patches=virtual_patches,
        tickets=tickets,
        snapshots=snapshots,
        current_user=current_user,
    )
