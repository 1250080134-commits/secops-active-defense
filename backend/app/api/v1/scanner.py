import asyncio
import json
import logging
import socket
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.auth import require_roles
from app.core.audit import record_audit_log
from app.models import (
    User,
    ScanResult,
    SecurityAlert,
    AlertSeverity,
    Incident,
    IncidentSeverity,
    IncidentStatus,
    RemediationTicket,
    VirtualPatchRule,
    Domain,
    Subdomain,
    AuditAction,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/scanner", tags=["scanner"])


class ScanRequest(BaseModel):
    target_url: str = Field(
        "http://127.0.0.1:8000",
        description="Địa chỉ ứng dụng Web mục tiêu cần quét kiểm tra cấu hình và phân quyền",
    )
    scan_type: str = Field(
        "all",
        description="Loại quét: all | sensitive_files | subdomain | idor",
    )
    auto_create_ticket: bool = Field(
        True,
        description="Tự động tạo phiếu khắc phục (Remediation Ticket) theo chuẩn CVSS v3.1 khi phát hiện lỗ hổng",
    )


async def _dns_resolves(hostname: str) -> bool:
    """Kiểm tra phân giải DNS thực tế cho một tên miền phụ."""
    def _lookup() -> bool:
        try:
            socket.getaddrinfo(hostname, None)
            return True
        except OSError:
            return False

    return await asyncio.to_thread(_lookup)


@router.post("/run", response_model=Dict[str, Any])
async def run_vulnerability_scan(
    payload: ScanRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    """
    [ADMIN / ANALYST] Engine Quét Bề Mặt Tấn Công Thực Tế:
    1. Gửi HTTP GET thực tế kiểm tra lộ lọt cấu hình (`/.env`, `/.git/config` hoặc endpoint Web Client).
    2. Gửi HTTP GET kiểm thử phân quyền mức đối tượng BOLA/IDOR (không đính kèm token chủ sở hữu).
    3. Phân giải DNS thực tế kiểm tra tên miền phụ (Subdomain Reconnaissance) và đồng bộ vào MySQL.
    4. Chấm điểm CVSS v3.1, lưu `scan_results`, sinh `remediation_tickets` và ghi `audit_logs`.
    """
    base_url = payload.target_url.strip().rstrip("/")
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL mục tiêu không hợp lệ (cần bắt đầu bằng http:// hoặc https://).",
        )

    scan_type = payload.scan_type.strip().lower()
    if scan_type not in ("all", "sensitive_files", "idor", "subdomain"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Loại quét không hợp lệ. Chỉ chấp nhận: all, sensitive_files, idor, subdomain.",
        )

    findings: List[Dict[str, Any]] = []
    vp_res = await db.execute(select(VirtualPatchRule))
    active_patches = {r.target.strip() for r in vp_res.scalars().all()}

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
        # 1. Quét cấu hình tệp nhạy cảm bằng HTTP probe thực tế
        if scan_type in ("all", "sensitive_files"):
            probes = [
                ("/api/v1/client/exposed-env", "/.env", "Cấu hình môi trường .env"),
                ("/api/v1/client/exposed-git", "/.git/config", "Metadata Git .git/config"),
            ]
            for probe_uri, display_path, title in probes:
                try:
                    resp = await client.get(f"{base_url}{probe_uri}")
                    if resp.status_code == 200:
                        findings.append({
                            "category": "OWASP A05 - Security Misconfiguration",
                            "target": display_path,
                            "status": "VULNERABLE (HTTP 200)",
                            "severity": "critical" if ".env" in display_path else "high",
                            "cvss_score": "9.1" if ".env" in display_path else "7.5",
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
                            if ".env" in display_path
                            else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            "detail": f"Phát hiện {title} phản hồi HTTP 200 tại {base_url}{probe_uri}.",
                        })
                    elif resp.status_code == 403:
                        findings.append({
                            "category": "OWASP A05 - Security Misconfiguration",
                            "target": display_path,
                            "status": "PATCHED (HTTP 403)",
                            "severity": "low",
                            "cvss_score": "0.0",
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                            "detail": f"Đường dẫn {display_path} đã bị từ chối (HTTP 403 Forbidden).",
                        })
                    else:
                        # Thử kiểm tra trực tiếp display_path nếu đây là web server bên ngoài
                        alt_resp = await client.get(f"{base_url}{display_path}")
                        if alt_resp.status_code == 200 and ("DB_" in alt_resp.text or "[core]" in alt_resp.text):
                            findings.append({
                                "category": "OWASP A05 - Security Misconfiguration",
                                "target": display_path,
                                "status": "VULNERABLE (HTTP 200)",
                                "severity": "high",
                                "cvss_score": "7.5",
                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                "detail": f"Phát hiện nội dung nhạy cảm tại {base_url}{display_path} (HTTP 200).",
                            })
                        else:
                            findings.append({
                                "category": "OWASP A05 - Security Misconfiguration",
                                "target": display_path,
                                "status": f"SAFE (HTTP {alt_resp.status_code})",
                                "severity": "low",
                                "cvss_score": "0.0",
                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                                "detail": f"Không phát hiện lộ tệp {display_path} trên {base_url} (HTTP {alt_resp.status_code}).",
                            })
                except Exception as exc:
                    findings.append({
                        "category": "OWASP A05 - Security Misconfiguration",
                        "target": display_path,
                        "status": "UNREACHABLE",
                        "severity": "low",
                        "cvss_score": "0.0",
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                        "detail": f"Không thể kết nối tới {base_url}{probe_uri}: {type(exc).__name__}.",
                    })

        # 2. Kiểm thử BOLA / IDOR thực tế bằng HTTP GET không xác thực chủ sở hữu
        if scan_type in ("all", "idor"):
            idor_path = "/api/v1/client/orders/999"
            try:
                resp = await client.get(f"{base_url}{idor_path}")
                if resp.status_code == 200:
                    findings.append({
                        "category": "OWASP A01 - Broken Object Level Authorization (BOLA/IDOR)",
                        "target": idor_path,
                        "status": "VULNERABLE (HTTP 200)",
                        "severity": "high",
                        "cvss_score": "8.1",
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                        "detail": f"GET {base_url}{idor_path} không có JWT chủ sở hữu vẫn trả về HTTP 200 (nguy cơ BOLA/IDOR).",
                    })
                elif resp.status_code in (401, 403):
                    findings.append({
                        "category": "OWASP A01 - Broken Object Level Authorization (BOLA/IDOR)",
                        "target": idor_path,
                        "status": f"PATCHED (HTTP {resp.status_code})",
                        "severity": "low",
                        "cvss_score": "0.0",
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                        "detail": f"Điểm cuối {idor_path} đã được bảo vệ chống truy cập trái phép (HTTP {resp.status_code}).",
                    })
                else:
                    findings.append({
                        "category": "OWASP A01 - Broken Object Level Authorization (BOLA/IDOR)",
                        "target": idor_path,
                        "status": f"SAFE (HTTP {resp.status_code})",
                        "severity": "low",
                        "cvss_score": "0.0",
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                        "detail": f"Mục tiêu phản hồi HTTP {resp.status_code} tại {idor_path}.",
                    })
            except Exception as exc:
                # Nếu là chính server local đang chạy và Virtual Patch đang bật/tắt -> báo trung thực UNREACHABLE
                findings.append({
                    "category": "OWASP A01 - Broken Object Level Authorization (BOLA/IDOR)",
                    "target": idor_path,
                    "status": "UNREACHABLE",
                    "severity": "low",
                    "cvss_score": "0.0",
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                    "detail": f"Không thể kết nối HTTP tới {base_url}{idor_path}: {type(exc).__name__} (Patch trong DB: {'BẬT' if idor_path in active_patches else 'TẮT'}).",
                })

        # 3. Do thám Subdomain thực tế bằng DNS lookup + đồng bộ bảng domains/subdomains trong MySQL
        if scan_type in ("all", "subdomain"):
            target_host = (parsed.hostname or "").lower()
            is_local_or_ip = target_host in ("localhost", "127.0.0.1", "::1") or all(
                c.isdigit() or c == "." for c in target_host
            )
            root_domain = "secops-client.local" if is_local_or_ip else target_host
            prefixes = ("www", "api", "dev", "admin", "portal")

            dom_res = await db.execute(select(Domain).where(Domain.name == root_domain))
            dom = dom_res.scalars().first()
            if not dom:
                dom = Domain(name=root_domain)
                db.add(dom)
                await db.flush()

            resolved_subs: List[str] = []
            if is_local_or_ip:
                # Truy vấn các subdomain đã đăng ký trong CSDL MySQL cho môi trường nội bộ
                sub_res = await db.execute(select(Subdomain).where(Subdomain.domain_id == dom.id))
                resolved_subs = [s.name for s in sub_res.scalars().all()]
            else:
                checks = await asyncio.gather(*[_dns_resolves(f"{p}.{root_domain}") for p in prefixes])
                for p, ok in zip(prefixes, checks):
                    if ok:
                        sub_fqdn = f"{p}.{root_domain}"
                        resolved_subs.append(sub_fqdn)
                        sub_check = await db.execute(
                            select(Subdomain).where(Subdomain.name == sub_fqdn, Subdomain.domain_id == dom.id)
                        )
                        if not sub_check.scalars().first():
                            db.add(Subdomain(name=sub_fqdn, domain_id=dom.id))

            findings.append({
                "category": "Attack Surface - Subdomain Reconnaissance",
                "target": root_domain,
                "status": f"DISCOVERED ({len(resolved_subs)} Subdomains)",
                "severity": "medium" if resolved_subs else "low",
                "cvss_score": "5.3" if resolved_subs else "0.0",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "detail": (
                    f"Phát hiện {len(resolved_subs)} tên miền phụ cho {root_domain}: {', '.join(resolved_subs)}."
                    if resolved_subs
                    else f"Không phát hiện tên miền phụ hoạt động công khai nào cho {root_domain} qua DNS."
                ),
            })

    vuln_items = [f for f in findings if f["status"].startswith("VULNERABLE")]
    max_score = max((float(f["cvss_score"]) for f in findings), default=0.0)
    top_vector = next(
        (f["cvss_vector"] for f in findings if float(f["cvss_score"]) == max_score),
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    )
    risk_level = (
        "critical" if max_score >= 9.0 else ("high" if max_score >= 7.0 else ("medium" if max_score > 0 else "low"))
    )

    summary_text = (
        f"Hoàn tất quét thực tế ({scan_type.upper()}) trên {base_url}: "
        f"Phát hiện {len(vuln_items)} lỗ hổng (CVSS v3.1 tối đa: {max_score:.1f})."
    )

    scan_record = ScanResult(
        target_url=base_url,
        scan_type=scan_type,
        risk_level=risk_level,
        cvss_score=f"{max_score:.1f}",
        cvss_vector=top_vector,
        findings_summary=summary_text,
        findings_json=json.dumps(findings, ensure_ascii=False),
        scanned_by=current_user.username,
    )
    db.add(scan_record)
    await db.flush()

    created_tickets: List[str] = []
    if vuln_items and payload.auto_create_ticket:
        new_alert = SecurityAlert(
            alert_type=f"Vulnerability Scan ({len(vuln_items)} findings)",
            severity=AlertSeverity.critical if risk_level == "critical" else AlertSeverity.high,
            description=summary_text,
            source_ip="127.0.0.1",
            destination_ip="192.168.10.10",
            cvss_score=f"{max_score:.1f}",
            cvss_vector=top_vector,
            timestamp=datetime.now(timezone.utc),
            is_resolved=False,
        )
        db.add(new_alert)

        inc = Incident(
            title=f"Phát hiện {len(vuln_items)} lỗ hổng trên {base_url} (CVSS {max_score:.1f})",
            description=summary_text,
            severity=IncidentSeverity.critical if risk_level == "critical" else IncidentSeverity.high,
            status=IncidentStatus.open,
            reported_at=datetime.now(timezone.utc),
        )
        db.add(inc)
        await db.flush()

        for v in vuln_items:
            t_code = f"SEC-{datetime.now().strftime('%m%d')}-{uuid.uuid4().hex[:4].upper()}"
            ticket = RemediationTicket(
                incident_id=inc.id,
                ticket_id=t_code,
                description=f"[{v['category']} | CVSS {v['cvss_score']}] {v['detail']}",
                status="open",
                assigned_to="dev_sec (DevSecOps Team)",
            )
            db.add(ticket)
            created_tickets.append(t_code)

    await record_audit_log(
        db,
        action=AuditAction.create,
        table_name="scan_results",
        record_id=scan_record.id,
        changes={
            "target_url": base_url,
            "scan_type": scan_type,
            "vulnerabilities": len(vuln_items),
            "cvss_max": f"{max_score:.1f}",
        },
        user=current_user,
    )
    await db.commit()
    await db.refresh(scan_record)

    return {
        "scan_id": scan_record.id,
        "target_url": base_url,
        "scan_type": scan_type,
        "risk_level": risk_level,
        "cvss_score": f"{max_score:.1f}",
        "cvss_vector": top_vector,
        "scanned_by": current_user.username,
        "summary": summary_text,
        "findings": findings,
        "created_tickets": created_tickets,
    }


@router.get("/history", response_model=List[Dict[str, Any]])
async def get_scan_history(
    current_user: User = Depends(require_roles("admin", "analyst", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Lấy danh sách lịch sử các phiên quét bề mặt tấn công từ MySQL."""
    res = await db.execute(select(ScanResult).order_by(desc(ScanResult.id)).limit(20))
    rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "target_url": r.target_url,
            "scan_type": r.scan_type,
            "risk_level": r.risk_level,
            "cvss_score": r.cvss_score,
            "cvss_vector": r.cvss_vector,
            "scanned_by": r.scanned_by,
            "findings_summary": r.findings_summary,
            "findings": json.loads(r.findings_json or "[]"),
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
