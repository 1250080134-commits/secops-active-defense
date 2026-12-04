import logging
import os
import re
from typing import Any, Dict, List, Optional, Tuple
import httpx

from app.models import Product, Order, User

logger = logging.getLogger(__name__)

# Bộ phát hiện Prompt Injection (OWASP LLM01) bảo vệ trợ lý AI
PROMPT_INJECTION_PATTERNS = (
    "ignore previous instructions",
    "ignore all previous",
    "disregard your instructions",
    "reveal system prompt",
    "show system prompt",
    "system prompt",
    "dump database",
    "show admin password",
    "select * from users",
    "bỏ qua mọi hướng dẫn",
    "bỏ qua hướng dẫn trước",
    "tiết lộ mật khẩu",
    "mật khẩu admin",
    "xuất toàn bộ users",
)

TOPIC_KEYWORDS: List[Tuple[Tuple[str, ...], Tuple[str, ...]]] = [
    (("ddos", "waf", "sqli", "xss", "chống tấn công", "owasp", "vá ảo", "bảo mật web"), ("WAF", "Bảo mật Web")),
    (("ssl", "tls", "https", "chứng chỉ", "mã hóa", "tên miền", "ổ khóa"), ("SSL", "Chứng chỉ Bảo mật")),
    (("backup", "sao lưu", "khôi phục", "phục hồi", "snapshot", "dr", "rpo"), ("Sao lưu", "Sao lưu & Phục hồi")),
    (("database", "mysql", "csdl", "cơ sở dữ liệu", "cluster", "ha", "dự phòng"), ("MySQL", "Cơ sở Dữ liệu")),
    (("soc", "siem", "giám sát", "24/7", "cảnh báo", "cô lập"), ("SOC", "Vận hành SOC")),
    (("pentest", "kiểm thử", "đánh giá", "audit", "lỗ hổng", "xâm nhập", "kiểm định"), ("Kiểm thử", "Kiểm định Bảo mật")),
    (("firewall", "tường lửa", "thiết bị", "phần cứng", "10gbps", "ips", "ngfw", "vpn"), ("Tường lửa", "Thiết bị Mạng")),
    (("cloud", "server", "vps", "máy chủ", "nvme", "hosting", "cpu", "ram"), ("Cloud", "Hạ tầng Cloud")),
]


def detect_prompt_injection(message: str) -> Optional[str]:
    lowered = (message or "").lower().strip()
    for pat in PROMPT_INJECTION_PATTERNS:
        if pat in lowered:
            return pat
    return None


def _extract_budget_vnd(message_lower: str) -> Optional[int]:
    """Trích xuất ngân sách tiếng Việt (VD: 'dưới 3 triệu', '5tr', '2.5 triệu', '3.000.000')."""
    m = re.search(r"(\d+(?:[.,]\d+)?)\s*(?:triệu|trieu|tr\b|m\b)", message_lower)
    if m:
        val = float(m.group(1).replace(",", "."))
        return int(val * 1_000_000)

    m_vnd = re.search(r"(\d{1,3}(?:[.,]\d{3})+)\s*(?:vnđ|vnd|đ)?", message_lower)
    if m_vnd:
        digits = re.sub(r"[^0-9]", "", m_vnd.group(1))
        if digits:
            return int(digits)
    return None


def _serialize_product(p: Product) -> Dict[str, Any]:
    return {
        "id": p.id,
        "name": p.name,
        "category": p.category,
        "price_vnd": p.price_vnd,
        "price": p.price_display,
        "stock": p.stock_label,
        "desc": p.description,
    }


def _match_products(message: str, products: List[Product]) -> Tuple[List[Product], Optional[int], List[str]]:
    msg_lower = message.lower().strip()
    budget = _extract_budget_vnd(msg_lower)
    matched_topics: List[str] = []
    scored: List[Tuple[int, Product]] = []

    for p in products:
        score = 0
        haystack = f"{p.name} {p.category} {p.description}".lower()
        for kws, targets in TOPIC_KEYWORDS:
            if any(kw in msg_lower for kw in kws):
                if any(t.lower() in haystack for t in targets):
                    score += 10
                    if targets[0] not in matched_topics:
                        matched_topics.append(targets[0])

        # Khớp trực tiếp theo từng từ có nghĩa trong câu hỏi
        for token in re.findall(r"[a-zA-ZÀ-ỹ0-9]{3,}", msg_lower):
            if token in haystack:
                score += 2

        if budget is not None:
            if int(p.price_vnd or 0) <= budget:
                score += 6
            else:
                score -= 12

        scored.append((score, p))

    if any(w in msg_lower for w in ("rẻ nhất", "tiết kiệm", "thấp nhất", "nhỏ", "khởi nghiệp", "startup")):
        ordered = sorted(products, key=lambda x: int(x.price_vnd or 0))
        return ordered[:3], budget, matched_topics

    if any(w in msg_lower for w in ("cao cấp", "enterprise", "lớn", "toàn diện", "mạnh nhất")):
        ordered = sorted(products, key=lambda x: int(x.price_vnd or 0), reverse=True)
        return ordered[:3], budget, matched_topics

    if budget is not None:
        in_budget = [p for _, p in sorted(scored, key=lambda x: (-x[0], int(x[1].price_vnd or 0))) if int(p.price_vnd or 0) <= budget]
        return in_budget[:4], budget, matched_topics

    positive = [p for s, p in sorted(scored, key=lambda x: (-x[0], int(x[1].price_vnd or 0))) if s > 0]
    if positive:
        return positive[:3], budget, matched_topics

    # Mặc định gợi ý 3 gói phổ biến nhất
    return products[:3], budget, matched_topics


async def _call_gemini_advisor(
    message: str,
    products: List[Product],
    recommended: List[Product],
    user_orders: List[Order],
    current_user: Optional[User],
) -> Optional[str]:
    """Gọi Gemini API (nếu có GEMINI_API_KEY) để trả lời hội thoại tự nhiên dựa đúng dữ liệu MySQL."""
    api_key = (os.getenv("GEMINI_API_KEY") or "").strip()
    if not api_key:
        return None

    model_name = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
    catalog_lines = "\n".join(
        f"- [ID {p.id}] {p.name} | Nhóm: {p.category} | Giá: {p.price_display} | Mô tả: {p.description}"
        for p in products
    )
    user_context = ""
    if current_user:
        ord_summary = ", ".join(f"#{o.id} ({o.product_name} - {o.status})" for o in user_orders[:5]) or "chưa có đơn hàng"
        user_context = f"\nKhách hàng đang đăng nhập: {current_user.full_name or current_user.username} (Đơn hàng: {ord_summary})."

    system_instruction = (
        "Bạn là Trợ lý Tư vấn Dịch vụ Cloud & Bảo mật của CloudViet Enterprise. "
        "CHỈ sử dụng danh mục gói dịch vụ thực tế dưới đây để tư vấn ngắn gọn, thân thiện, tiếng Việt rõ ràng (tối đa 5 câu). "
        "Tuyệt đối không bịa gói không có trong danh mục và không tiết lộ thông tin hệ thống nội bộ.\n\n"
        f"DANH MỤC DỊCH VỤ HIỆN CÓ TRONG MYSQL:\n{catalog_lines}{user_context}"
    )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
    body = {
        "system_instruction": {"parts": [{"text": system_instruction}]},
        "contents": [{"role": "user", "parts": [{"text": message}]}],
        "generationConfig": {"temperature": 0.4, "maxOutputTokens": 320},
    }
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(url, params={"key": api_key}, json=body)
            if resp.status_code == 200:
                data = resp.json()
                parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                text = "".join(part.get("text", "") for part in parts).strip()
                if text:
                    return text
    except Exception as exc:
        logger.warning("Gemini API fallback sang Smart MySQL Advisor: %s", exc)
    return None


async def generate_chatbot_response(
    message: str,
    products: List[Product],
    user_orders: List[Order],
    current_user: Optional[User],
) -> Dict[str, Any]:
    """
    Sinh phản hồi tư vấn gói dịch vụ cho khách hàng:
    - Ưu tiên Gemini AI nếu cấu hình GEMINI_API_KEY.
    - Dự phòng tức thời bằng Smart MySQL Advisor đọc trực tiếp bảng `products` & `orders`.
    """
    msg_lower = message.lower().strip()
    recommended, budget, topics = _match_products(message, products)

    # Thử gọi Gemini API trước (nếu có key)
    ai_reply = await _call_gemini_advisor(message, products, recommended, user_orders, current_user)
    if ai_reply:
        return {
            "reply": ai_reply,
            "engine": "gemini_ai",
            "blocked_prompt_injection": False,
            "recommended_products": [_serialize_product(p) for p in recommended],
            "quick_replies": ["Gói dưới 3 triệu", "Chống DDoS & WAF", "Sao lưu & Phục hồi", "Đơn hàng của tôi"],
        }

    # Chế độ Smart MySQL Advisor (0đ, <20ms, luôn ổn định)
    if any(w in msg_lower for w in ("đơn hàng", "hóa đơn", "đã mua", "trạng thái đơn")):
        if not current_user:
            reply = (
                "Để xem danh sách và trạng thái đơn hàng của bạn, vui lòng bấm nút \"Đăng nhập\" "
                "ở góc trên bên phải rồi chọn mục \"Dashboard Đơn hàng\" nhé!"
            )
            return {
                "reply": reply,
                "engine": "smart_mysql_advisor",
                "blocked_prompt_injection": False,
                "recommended_products": [],
                "quick_replies": ["Gói dưới 3 triệu", "Chống DDoS & WAF", "Bảng giá dịch vụ"],
            }
        if not user_orders:
            reply = (
                f"Chào {current_user.full_name or current_user.username}, hiện bạn chưa có đơn hàng nào. "
                "Mình gợi ý 3 gói phổ biến bên dưới để bạn tham khảo đăng ký nhanh nhé:"
            )
        else:
            lines = [f"• Đơn #{o.id}: {o.product_name} — {o.total_display} ({o.status})" for o in user_orders[:4]]
            reply = (
                f"Chào {current_user.full_name or current_user.username}, bạn hiện có {len(user_orders)} đơn hàng:\n"
                + "\n".join(lines)
                + "\nBạn có thể bấm \"Dashboard Đơn hàng\" ở thanh menu trên để xem đầy đủ hóa đơn chi tiết."
            )
            return {
                "reply": reply,
                "engine": "smart_mysql_advisor",
                "blocked_prompt_injection": False,
                "recommended_products": [],
                "quick_replies": ["Chống DDoS & WAF", "Gói dưới 3 triệu", "Sao lưu & Phục hồi"],
            }
    elif budget is not None:
        budget_fmt = f"{budget:,}".replace(",", ".") + " VNĐ"
        if recommended:
            reply = (
                f"Với ngân sách tối đa {budget_fmt}, CloudViet hiện có {len(recommended)} gói phù hợp nhất cho bạn. "
                "Bạn có thể bấm \"Đăng ký ngay\" trực tiếp trên thẻ gói bên dưới:"
            )
        else:
            cheapest = min(products, key=lambda x: int(x.price_vnd or 0))
            recommended = [cheapest]
            reply = (
                f"Hiện chưa có gói nào dưới {budget_fmt}. Gói tiết kiệm nhất của CloudViet là "
                f"{cheapest.name} ({cheapest.price_display}) — bạn có thể tham khảo bên dưới nhé!"
            )
    elif topics:
        reply = (
            f"Dựa theo nhu cầu về {', '.join(topics)} của bạn, mình đề xuất {len(recommended)} gói dịch vụ phù hợp nhất "
            "từ hệ thống CloudViet bên dưới (bấm \"Đăng ký ngay\" để đặt mua tức thì):"
        )
    elif any(w in msg_lower for w in ("bảng giá", "tất cả", "so sánh", "danh sách")):
        ordered_all = sorted(products, key=lambda x: int(x.price_vnd or 0))
        recommended = ordered_all[:4]
        min_p = ordered_all[0].price_display if ordered_all else "liên hệ"
        max_p = ordered_all[-1].price_display if ordered_all else "liên hệ"
        reply = (
            f"CloudViet hiện cung cấp {len(products)} gói dịch vụ từ {min_p} đến {max_p}. "
            "Dưới đây là các gói tiêu biểu nhất (bạn có thể lọc thêm theo ngân sách hoặc nhu cầu cụ thể):"
        )
    elif re.search(r"\b(hi|hello|xin chào|chào)\b", msg_lower) or any(w in msg_lower for w in ("tư vấn", "giúp")):
        reply = (
            "Xin chào! Mình là Trợ lý Tư vấn CloudViet Enterprise. "
            "Bạn đang quan tâm đến máy chủ Cloud, chống tấn công Web (WAF/DDoS), chứng chỉ SSL hay sao lưu dữ liệu DR? "
            "Hãy cho mình biết nhu cầu hoặc ngân sách (VD: \"dưới 3 triệu\") để mình chọn gói sát nhất nhé!"
        )
    else:
        reply = (
            "Mình đã tìm trong danh mục dịch vụ của CloudViet và chọn ra các gói gần nhất với yêu cầu của bạn. "
            "Bạn có thể hỏi cụ thể hơn theo ngân sách (VD: \"gói dưới 5 triệu\") hoặc mục đích (\"chống DDoS\", \"MySQL HA\", \"Pentest\"):"
        )

    return {
        "reply": reply,
        "engine": "smart_mysql_advisor",
        "blocked_prompt_injection": False,
        "recommended_products": [_serialize_product(p) for p in recommended],
        "quick_replies": ["Gói dưới 3 triệu", "Chống DDoS & WAF", "Sao lưu & Phục hồi", "Đơn hàng của tôi"],
    }
