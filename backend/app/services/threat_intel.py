import ipaddress
import logging
import os
import subprocess
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.security import (
    evaluate_ip_threat_via_subprocess,
    resolve_bash_executable,
)

logger = logging.getLogger(__name__)

# Danh sách các nút thoát ẩn danh Tor Exit Nodes tiêu biểu và dải mạng nguy cơ cao
KNOWN_TOR_EXIT_NODES = {
    "185.220.101.1",
    "185.220.101.7",
    "104.244.76.13",
    "104.244.76.26",
    "198.96.155.3",
    "45.154.255.147",
}


async def query_abuseipdb_score(ip_address: str) -> int | None:
    """
    Truy vấn trực tiếp nguồn dữ liệu tình báo đe dọa toàn cầu AbuseIPDB API v2
    (nếu đã cấu hình ABUSEIPDB_API_KEY trong tệp .env).
    """
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return None

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip_address, "maxAgeInDays": 90},
                headers={"Key": api_key, "Accept": "application/json"},
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                return int(data.get("abuseConfidenceScore", 0))
    except Exception as exc:
        logger.debug("Không thể kết nối AbuseIPDB API cho IP %s: %s", ip_address, exc)
    return None


async def get_ip_risk_score(ip_address: str, db: AsyncSession | None = None) -> int:
    """
    Tính toán điểm rủi ro (Threat Intelligence Risk Score từ 0 đến 100) cho một địa chỉ IP:
    1. Kiểm tra bộ nhớ đệm trong bảng `threat_ip_reputation` của MySQL.
    2. Tích hợp API AbuseIPDB v2 và danh sách các nút mạng ẩn danh Tor Exit Nodes.
    3. Kết hợp kiểm tra quy tắc tường lửa hệ thống qua Python subprocess.
    """
    try:
        ip = ipaddress.ip_address(ip_address)
    except ValueError:
        return 0

    ip_str = str(ip)

    # 1. Tra cứu trong bảng threat_ip_reputation nếu có truyền phiên DB
    if db is not None:
        try:
            from app.models import ThreatIpReputation
            res = await db.execute(
                select(ThreatIpReputation).where(ThreatIpReputation.ip_address == ip_str)
            )
            cached = res.scalars().first()
            if cached and cached.reputation_score >= 80:
                return int(cached.reputation_score)
        except Exception as db_exc:
            logger.debug("Bỏ qua tra cứu cache threat_ip_reputation: %s", db_exc)

    # 2. Gọi API AbuseIPDB v2 nếu có cấu hình khóa API
    abuse_score = await query_abuseipdb_score(ip_str)
    if abuse_score is not None and abuse_score > 0:
        return abuse_score

    # 3. Kiểm tra danh sách Tor Exit Nodes và dải IP nguy cơ cao
    if ip_str in KNOWN_TOR_EXIT_NODES:
        return 88

    if ip.version == 4:
        if ipaddress.IPv4Address("1.2.3.0") <= ip <= ipaddress.IPv4Address("1.2.3.255"):
            return 92  # Dải IP có nguy cơ tấn công mức Nghiêm trọng (AbuseIPDB High Confidence)
        if ipaddress.IPv4Address("104.244.76.0") <= ip <= ipaddress.IPv4Address("104.244.76.255"):
            return 88  # Cụm máy chủ ẩn danh Tor Exit Nodes
        if ipaddress.IPv4Address("185.220.101.0") <= ip <= ipaddress.IPv4Address("185.220.101.255"):
            return 86  # Dải Tor Exit Nodes châu Âu

    # 4. Các dải IP nội bộ (Private) hoặc Loopback có mức độ rủi ro nền thấp
    if ip.is_private or ip.is_loopback:
        return 10

    # 5. Kiểm tra qua subprocess xem địa chỉ IP đã nằm trong danh sách chặn của tường lửa chưa
    try:
        bash_bin = resolve_bash_executable()
        check_fw = subprocess.run(
            [bash_bin, "-c", 'iptables -L INPUT -n 2>/dev/null | grep -F "$1"', "--", ip_str],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if check_fw.returncode == 0 and check_fw.stdout.strip():
            return 95
    except Exception as exc:
        logger.debug("Không thể truy vấn trực tiếp bảng iptables: %s", exc)

    return await evaluate_ip_threat_via_subprocess(ip_str)
