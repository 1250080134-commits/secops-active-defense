import logging
import os
import re
from collections import Counter
from typing import Any, Dict, List, Optional
import httpx

from app.models import (
    AccessLog,
    ActionEnum,
    BackupSnapshot,
    FirewallBlacklist,
    RemediationTicket,
    SecurityAlert,
    User,
    VirtualPatchRule,
)

logger = logging.getLogger(__name__)

RECOMMENDED_VIRTUAL_PATCHES = [
    ("/.env", "Vá ảo khóa /.env"),
    ("/.git/config", "Vá ảo khóa /.git/config"),
    ("/api/v1/client/orders/999", "Vá ảo chặn IDOR (#999)"),
]


def _classify_playbook(alert_type: str, description: str) -> Dict[str, str]:
    text = f"{alert_type or ''} {description or ''}".lower()
    if "sql" in text or "sqli" in text:
        return {
            "owasp": "OWASP A03:2021 — Injection (SQL Injection)",
            "mitre": "MITRE T1190 (Exploit Public-Facing Application)",
            "playbook": "Cô lập IP nguồn trên tường lửa, rà soát tham số truy vấn SQLAlchemy ORM và kiểm tra bảng access_logs liên quan.",
        }
    if "xss" in text or "script" in text:
        return {
            "owasp": "OWASP A03:2021 — Cross-Site Scripting (XSS)",
            "mitre": "MITRE T1059.007 (JavaScript Execution)",
            "playbook": "Chặn IP tấn công qua WAF, kiểm tra chính sách Content-Security-Policy (CSP) và thoát ký tự đầu ra phía Frontend.",
        }
    if "brute" in text or "login" in text or "mật khẩu" in text:
        return {
            "owasp": "OWASP A07:2021 — Identification & Authentication Failures",
            "mitre": "MITRE T1110 (Brute Force)",
            "playbook": "Giữ nguyên cô lập IP nguồn, kiểm tra tài khoản bị dò mật khẩu trong bảng login_attempts và khuyến nghị đổi mật khẩu mạnh.",
        }
    if "bola" in text or "idor" in text or "orders/" in text:
        return {
            "owasp": "OWASP API1:2023 / A01 — Broken Object Level Authorization (BOLA/IDOR)",
            "mitre": "MITRE T1078 (Valid Accounts Abuse)",
            "playbook": "Kích hoạt ngay quy tắc Vá ảo chặn IDOR (/api/v1/client/orders/999) và kiểm tra quyền sở hữu tài nguyên trong API.",
        }
    if ".env" in text or ".git" in text or "exposure" in text or "traversal" in text:
        return {
            "owasp": "OWASP A05:2021 — Security Misconfiguration / Sensitive Exposure",
            "mitre": "MITRE T1552 (Unsecured Credentials)",
            "playbook": "Bật ngay quy tắc Vá ảo khóa /.env và /.git/config trên SOC, đồng thời xoay vòng (rotate) khóa/token nếu nghi ngờ rò rỉ.",
        }
    if "llm01" in text or "prompt injection" in text:
        return {
            "owasp": "OWASP LLM01:2025 — Prompt Injection",
            "mitre": "ATLAS AML.T0051 (LLM Prompt Injection)",
            "playbook": "Xác nhận bộ lọc LLM01 đã chặn phản hồi, theo dõi IP nguồn xem có leo thang sang SQLi/XSS hay không.",
        }
    return {
        "owasp": "Cảnh báo An ninh Tổng hợp (SecOps Policy)",
        "mitre": "MITRE Reconnaissance / Initial Access",
        "playbook": "Kiểm tra nhật ký truy cập (access_logs) của IP nguồn, cô lập IP nếu lưu lượng tiếp tục bất thường và tạo bản sao lưu DR phòng ngừa.",
    }


def _severity_str(alert: SecurityAlert) -> str:
    val = alert.severity
    return val.value if hasattr(val, "value") else str(val or "medium")


def _action_str(log: AccessLog) -> str:
    val = log.action
    return val.value if hasattr(val, "value") else str(val or "allow")


def _format_alert_brief(a: SecurityAlert, blocked_ips: set) -> str:
    sev = _severity_str(a).upper()
    ip = a.source_ip or "N/A"
    status_lbl = "ĐANG CÔ LẬP" if ip in blocked_ips else ("ĐÃ XỬ LÝ" if a.is_resolved else "CHƯA XỬ LÝ")
    ts = a.timestamp.strftime("%H:%M %d/%m") if a.timestamp else "N/A"
    return f"• #{a.id} [{sev} | CVSS {a.cvss_score or '7.5'}] {a.alert_type} — IP {ip} ({status_lbl}, {ts})"


async def _call_gemini_soc_copilot(
    message: str,
    context_summary: str,
    current_user: User,
) -> Optional[str]:
    """Gọi Gemini AI (nếu cấu hình GEMINI_API_KEY) để phân tích sự cố SOC tự nhiên từ dữ liệu MySQL thực."""
    api_key = (os.getenv("GEMINI_API_KEY") or "").strip()
    if not api_key:
        return None

    model_name = (os.getenv("GEMINI_MODEL") or "gemini-3.8-flash").strip()
    system_instruction = (
        "Bạn là Trợ lý Kỹ sư An ninh SOC (SOC AI Copilot) của hệ thống SecOps Active Defense. "
        "CHỈ dựa trên dữ liệu telemetry thực tế từ MySQL bên dưới để phân tích ngắn gọn, súc tích, chuẩn thuật ngữ SOC/OWASP/CVSS bằng tiếng Việt thuần văn bản "
        "(dùng dấu chấm đầu dòng •, KHÔNG dùng ký tự Markdown ** hay backtick, tối đa 8 dòng). "
        "Tuyệt đối không bịa IP hay số liệu không có trong ngữ cảnh; luôn kết thúc bằng khuyến nghị hành động rõ ràng.\n\n"
        f"NGƯỜI ĐANG VẬN HÀNH: {current_user.full_name or current_user.username} (Vai trò: {current_user.role})\n"
        f"DỮ LIỆU TELEMETRY MYSQL HIỆN TẠI:\n{context_summary}"
    )

    body = {
        "systemInstruction": {"parts": [{"text": system_instruction}]},
        "contents": [{"role": "user", "parts": [{"text": message}]}],
        "generationConfig": {"temperature": 0.3, "maxOutputTokens": 900},
    }
    headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}
    candidate_models = list(
        dict.fromkeys([model_name, "gemini-3.5-flash-lite", "gemini-3.1-flash-lite"])
    )
    async with httpx.AsyncClient() as client:
        for idx, mdl in enumerate(candidate_models):
            timeout_sec = 5.5 if idx == 0 and len(candidate_models) > 1 else 10.0
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{mdl}:generateContent"
            try:
                resp = await client.post(url, headers=headers, json=body, timeout=timeout_sec)
                if resp.status_code == 200:
                    data = resp.json()
                    parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                    text = "".join(
                        part.get("text", "") for part in parts if not part.get("thought")
                    ).strip()
                    if text:
                        return text
                elif resp.status_code in (404, 429, 500, 503):
                    logger.info("SOC Copilot Gemini (%s) tạm bận (%s), chuyển model dự phòng...", mdl, resp.status_code)
                    continue
                else:
                    logger.warning("SOC Copilot Gemini (%s) trả về mã %s", mdl, resp.status_code)
                    break
            except Exception as exc:
                logger.warning("SOC Copilot Gemini (%s) lỗi/timeout (%s), thử model dự phòng...", mdl, exc)
                continue
    return None


async def generate_soc_copilot_response(
    message: str,
    alerts: List[SecurityAlert],
    access_logs: List[AccessLog],
    blacklist: List[FirewallBlacklist],
    virtual_patches: List[VirtualPatchRule],
    tickets: List[RemediationTicket],
    snapshots: List[BackupSnapshot],
    current_user: User,
) -> Dict[str, Any]:
    """
    Phân tích và tóm tắt nhật ký tấn công trực tiếp từ dữ liệu thật trong MySQL cho kỹ sư SOC.
    Hỗ trợ chế độ Hybrid: Gemini AI (nếu có key) + Bộ phân tích SOC MySQL (0đ, <30ms).
    """
    msg_clean = (message or "").strip()
    msg_lower = msg_clean.lower()

    blocked_ips = {b.ip_address for b in blacklist if b.ip_address}
    active_patch_targets = {p.target for p in virtual_patches if p.target}

    open_alerts = [a for a in alerts if not a.is_resolved]
    crit_high_alerts = [a for a in alerts if _severity_str(a) in ("critical", "high")]
    deny_logs = [l for l in access_logs if _action_str(l) == "deny"]
    open_tickets = [t for t in tickets if (t.status or "").lower() != "resolved"]

    ip_counter = Counter(a.source_ip for a in alerts if a.source_ip)
    type_counter = Counter(a.alert_type for a in alerts if a.alert_type)

    metrics = {
        "total_alerts": len(alerts),
        "open_alerts": len(open_alerts),
        "critical_high": len(crit_high_alerts),
        "blocked_ips": len(blocked_ips),
        "deny_logs": len(deny_logs),
        "active_patches": len(active_patch_targets),
    }

    # Đề xuất hành động 1 chạm thông minh dựa trên trạng thái thật
    recommended_actions: List[Dict[str, str]] = []
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", msg_clean)
    alert_id_match = re.search(r"(?:#|cảnh báo\s+|alert\s+)(\d+)\b", msg_lower)

    target_ip = ip_match.group(0) if ip_match else None
    target_alert: Optional[SecurityAlert] = None
    if alert_id_match:
        aid = int(alert_id_match.group(1))
        target_alert = next((a for a in alerts if a.id == aid), None)

    def _add_action(act_type: str, target: str, label: str) -> None:
        if not any(a["type"] == act_type and a["target"] == target for a in recommended_actions):
            recommended_actions.append({"type": act_type, "target": target, "label": label})

    # Tạo bản ngữ cảnh gọn cho Gemini (nếu bật)
    top_ip_str = ", ".join(f"{ip} ({cnt} cảnh báo)" for ip, cnt in ip_counter.most_common(5)) or "Chưa có"
    top_type_str = ", ".join(f"{tp} ({cnt})" for tp, cnt in type_counter.most_common(5)) or "Chưa có"
    recent_alert_lines = "\n".join(_format_alert_brief(a, blocked_ips) for a in alerts[:8]) or "Chưa có cảnh báo nào."
    recent_deny_lines = "\n".join(
        f"• [{l.source_ip}] {l.message}" for l in deny_logs[:6]
    ) or "Chưa có log deny."
    context_summary = (
        f"- Tổng cảnh báo gần đây: {len(alerts)} (Chưa xử lý: {len(open_alerts)}, Critical/High: {len(crit_high_alerts)})\n"
        f"- IP đang cô lập ({len(blocked_ips)}): {', '.join(sorted(blocked_ips)) or 'Không có'}\n"
        f"- Top IP tấn công: {top_ip_str}\n"
        f"- Nhóm tấn công phổ biến: {top_type_str}\n"
        f"- Quy tắc Vá ảo đang bật: {', '.join(sorted(active_patch_targets)) or 'Chưa bật quy tắc nào'}\n"
        f"- Ticket khắc phục đang mở: {len(open_tickets)} | Bản sao lưu DR: {len(snapshots)}\n"
        f"- Cảnh báo mới nhất:\n{recent_alert_lines}\n"
        f"- Nhật ký chặn (Deny logs) gần nhất:\n{recent_deny_lines}"
    )

    # Xác định các nút hành động gợi ý phù hợp theo ngữ cảnh câu hỏi
    if target_ip:
        if target_ip not in blocked_ips and target_ip not in ("127.0.0.1", "::1"):
            _add_action("isolate_ip", target_ip, f"Cô lập IP {target_ip}")
        elif target_ip in blocked_ips:
            _add_action("unisolate_ip", target_ip, f"Gỡ cô lập IP {target_ip}")
    else:
        for ip, _ in ip_counter.most_common(3):
            if ip not in blocked_ips and ip not in ("127.0.0.1", "::1"):
                _add_action("isolate_ip", ip, f"Cô lập IP {ip}")
                break

    for vp_target, vp_label in RECOMMENDED_VIRTUAL_PATCHES:
        if vp_target not in active_patch_targets:
            _add_action("enable_patch", vp_target, f"Bật {vp_label}")
            if len(recommended_actions) >= 3:
                break

    # Ưu tiên gọi Gemini AI nếu có GEMINI_API_KEY
    ai_reply = await _call_gemini_soc_copilot(msg_clean, context_summary, current_user)
    if ai_reply:
        ai_clean = re.sub(r"\*\*(.*?)\*\*", r"\1", ai_reply).replace("`", "")
        return {
            "reply": ai_clean,
            "engine": "gemini_ai",
            "metrics": metrics,
            "recommended_actions": recommended_actions[:3],
            "quick_replies": [
                "Tóm tắt tình hình an ninh",
                "Phân tích cảnh báo mới nhất",
                "Top IP tấn công & trạng thái chặn",
                "Kiểm tra Vá ảo & sao lưu DR",
            ],
        }

    # Chế độ Bộ phân tích SOC MySQL (0đ, <30ms, chuẩn số liệu thật)
    if target_ip:
        ip_alerts = [a for a in alerts if a.source_ip == target_ip]
        ip_logs = [l for l in access_logs if l.source_ip == target_ip]
        ip_denies = [l for l in ip_logs if _action_str(l) == "deny"]
        is_blocked = target_ip in blocked_ips
        bl_row = next((b for b in blacklist if b.ip_address == target_ip), None)

        if not ip_alerts and not ip_logs and not is_blocked:
            reply = (
                f"🔍 Kết quả điều tra IP `{target_ip}`:\n"
                f"• Không ghi nhận cảnh báo an ninh hay nhật ký chặn bất thường nào từ IP này trong dữ liệu gần đây.\n"
                f"• Trạng thái tường lửa: Không nằm trong danh sách cô lập."
            )
        else:
            latest_ip_alert = ip_alerts[0] if ip_alerts else None
            pb = _classify_playbook(
                latest_ip_alert.alert_type if latest_ip_alert else "",
                latest_ip_alert.description if latest_ip_alert else "",
            )
            lines = [
                f"🔍 Hồ sơ Điều tra IP {target_ip}:",
                f"• Trạng thái tường lửa: {'🔴 ĐANG CÔ LẬP (' + (bl_row.reason if bl_row else 'Blacklist') + ')' if is_blocked else '🟡 CHƯA CÔ LẬP'}",
                f"• Cảnh báo liên quan: {len(ip_alerts)} | Log truy cập: {len(ip_logs)} (Bị chặn WAF/Auth: {len(ip_denies)})",
            ]
            if ip_alerts:
                lines.append("• Sự cố gần nhất:")
                for a in ip_alerts[:3]:
                    lines.append("  " + _format_alert_brief(a, blocked_ips))
            lines.append(f"• Phân loại: {pb['owasp']} ({pb['mitre']})")
            lines.append(f"• Đề xuất xử lý: {pb['playbook']}")
            reply = "\n".join(lines)

    elif target_alert or any(w in msg_lower for w in ("mới nhất", "gần nhất", "phân tích cảnh báo", "sự cố", "playbook", "xử lý thế nào")):
        chosen = target_alert or (open_alerts[0] if open_alerts else (alerts[0] if alerts else None))
        if not chosen:
            reply = "✅ Hiện tại hệ thống chưa ghi nhận cảnh báo an ninh nào. Toàn bộ dịch vụ đang hoạt động bình thường."
        else:
            pb = _classify_playbook(chosen.alert_type, chosen.description)
            related_logs = [l for l in access_logs if chosen.source_ip and l.source_ip == chosen.source_ip][:3]
            is_blk = bool(chosen.source_ip and chosen.source_ip in blocked_ips)
            lines = [
                f"🔎 Phân tích Chuyên sâu Cảnh báo #{chosen.id}:",
                f"• Loại sự cố: {chosen.alert_type} ({_severity_str(chosen).upper()} | CVSS {chosen.cvss_score or '7.5'})",
                f"• Nguồn → Đích: {chosen.source_ip or 'N/A'} → {chosen.destination_ip or '192.168.10.10'} ({'Đã cô lập' if is_blk else 'Chưa cô lập'})",
                f"• Chi tiết: {chosen.description}",
                f"• Chuẩn hóa: {pb['owasp']} | {pb['mitre']}",
            ]
            if related_logs:
                lines.append("• Nhật ký tương quan (access_logs):")
                for lg in related_logs:
                    lines.append(f"  - [{_action_str(lg).upper()}] {lg.message[:110]}")
            lines.append(f"• Playbook khuyến nghị: {pb['playbook']}")
            reply = "\n".join(lines)

    elif any(w in msg_lower for w in ("top ip", "danh sách chặn", "cô lập", "blacklist", "ip tấn công", "nguồn tấn công")):
        if not ip_counter and not blacklist:
            reply = "✅ Chưa ghi nhận IP tấn công hay IP nào đang bị cô lập trên tường lửa."
        else:
            lines = ["🎯 Thống kê Nguồn tấn công & Trạng thái Cô lập:"]
            for ip, cnt in ip_counter.most_common(5):
                state = "🔴 ĐANG CÔ LẬP" if ip in blocked_ips else "⚠️ CHƯA CHẶN"
                lines.append(f"• {ip}: {cnt} cảnh báo — {state}")
            if blacklist:
                lines.append(f"• Tổng IP đang chặn trên tường lửa: {len(blacklist)} IP.")
            lines.append("• Gợi ý: Nhập \"Phân tích IP <địa chỉ>\" để xem chi tiết log từng nguồn hoặc bấm nút Cô lập bên dưới.")
            reply = "\n".join(lines)

    elif any(w in msg_lower for w in ("vá ảo", "virtual patch", "ticket", "lỗ hổng", "sao lưu", "backup", "dr", "snapshot")):
        missing_patches = [lbl for tgt, lbl in RECOMMENDED_VIRTUAL_PATCHES if tgt not in active_patch_targets]
        latest_snap = snapshots[0] if snapshots else None
        lines = [
            "🛡️ Đánh giá Trạng thái Phòng thủ & Sao lưu DR:",
            f"• Quy tắc Vá ảo đang bật ({len(active_patch_targets)}/3): {', '.join(sorted(active_patch_targets)) or 'Chưa bật quy tắc nào'}",
        ]
        if missing_patches:
            lines.append(f"• Chưa kích hoạt: {', '.join(missing_patches)} (nên bật ngay để chặn lộ /.env, /.git và IDOR).")
        lines.append(f"• Phiếu khắc phục (Remediation Tickets): {len(open_tickets)} đang mở / {len(tickets)} tổng.")
        if latest_snap:
            ts = latest_snap.created_at.strftime("%H:%M %d/%m/%Y") if latest_snap.created_at else "N/A"
            lines.append(f"• Bản sao lưu MySQL DR gần nhất: {latest_snap.snapshot_name} ({ts}) — sẵn sàng Rollback.")
        else:
            lines.append("• ⚠️ Chưa có bản sao lưu DR nào — khuyến nghị sang tab Sao lưu & Khôi phục để tạo snapshot ngay.")
        reply = "\n".join(lines)

    else:
        # Tóm tắt điều hành SOC tổng quan
        top_attack_str = ", ".join(f"{tp} ({cnt})" for tp, cnt in type_counter.most_common(3)) or "Chưa có sự cố"
        top_ip_brief = ", ".join(
            f"{ip} ({cnt}{' - Đã chặn' if ip in blocked_ips else ' - Chưa chặn'})"
            for ip, cnt in ip_counter.most_common(3)
        ) or "Không có"
        lines = [
            f"📊 Tóm tắt Tình hình An ninh SOC (dữ liệu thời gian thực):",
            f"• Cảnh báo gần đây: {len(alerts)} tổng | {len(open_alerts)} chưa xử lý | {len(crit_high_alerts)} mức Critical/High.",
            f"• Tường lửa & WAF: {len(blocked_ips)} IP đang cô lập | {len(deny_logs)} yêu cầu bị chặn trong access_logs.",
            f"• Nhóm tấn công nổi bật: {top_attack_str}.",
            f"• Top IP nguồn: {top_ip_brief}.",
            f"• Phòng thủ chủ động: {len(active_patch_targets)} quy tắc Vá ảo đang bật | {len(open_tickets)} ticket chờ xử lý | {len(snapshots)} bản sao lưu DR.",
        ]
        if open_alerts:
            lines.append(f"• Ưu tiên #1: Kiểm tra cảnh báo #{open_alerts[0].id} ({open_alerts[0].alert_type} từ {open_alerts[0].source_ip or 'N/A'}).")
        else:
            lines.append("• Trạng thái chung: Các cảnh báo hiện tại đã được xử lý ổn định.")
        reply = "\n".join(lines)

    quick_replies = [
        "Tóm tắt tình hình an ninh",
        "Phân tích cảnh báo mới nhất",
        "Top IP tấn công & trạng thái chặn",
        "Kiểm tra Vá ảo & sao lưu DR",
    ]
    if ip_counter:
        top_ip_first = ip_counter.most_common(1)[0][0]
        quick_replies[2] = f"Phân tích IP {top_ip_first}"

    return {
        "reply": reply,
        "engine": "soc_mysql_analyzer",
        "metrics": metrics,
        "recommended_actions": recommended_actions[:3],
        "quick_replies": quick_replies,
    }
