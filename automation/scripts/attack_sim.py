#!/usr/bin/env python3
"""
Tên kịch bản: attack_sim.py
Mô tả: Công cụ mô phỏng tấn công mạng và bơm sự kiện vi phạm an ninh (Security Violation Injector)
       phục vụ kiểm thử thực nghiệm Báo cáo Tiến độ #3 (Progress Report #3).
       Sử dụng thư viện chuẩn của Python (urllib) nên chạy được ngay trên Kali Linux, Ubuntu VM
       hoặc Windows mà không cần cài đặt thêm thư viện bên ngoài.

Cách sử dụng:
  1. Chạy toàn bộ kịch bản mô phỏng vào máy chủ đích:
     python attack_sim.py --host-url http://localhost:8000 --attacker-ip 192.168.56.105

  2. Chạy riêng một kịch bản cụ thể (sqli | brute_force | port_security):
     python attack_sim.py --host-url http://192.168.56.1:8000 --attacker-ip 192.168.56.105 --scenario brute_force
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone


def print_banner(host_url: str, attacker_ip: str, attacker_mac: str, scenario: str) -> None:
    """In tiêu đề thông tin phiên kiểm thử tấn công ra màn hình Terminal."""
    print("=" * 78)
    print("  BỘ CÔNG CỤ MÔ PHỎNG TẤN CÔNG & KIỂM THỬ CÔ LẬP TỰ ĐỘNG (SECOPS LAB)")
    print("=" * 78)
    print(f"  [+] Thời gian bắt đầu : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  [+] Máy chủ mục tiêu  : {host_url}")
    print(f"  [+] IP Kẻ tấn công    : {attacker_ip}")
    print(f"  [+] MAC Kẻ tấn công   : {attacker_mac}")
    print(f"  [+] Kịch bản thực thi : {scenario.upper()}")
    print("=" * 78)


def send_json_post(url: str, payload: dict, extra_headers: dict | None = None) -> tuple[int, dict | str]:
    """Hàm phụ trợ gửi HTTP POST định dạng JSON bằng urllib chuẩn của Python."""
    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)

    req = urllib.request.Request(url=url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw_body)
            except json.JSONDecodeError:
                return resp.status, raw_body
    except urllib.error.HTTPError as http_err:
        err_body = http_err.read().decode("utf-8", errors="replace")
        return http_err.code, err_body
    except urllib.error.URLError as url_err:
        return 0, f"Kết nối bị từ chối hoặc đã bị tường lửa chặn (Connection Refused/Dropped): {url_err.reason}"
    except TimeoutError:
        return 0, "Quá thời gian chờ (Timeout) - Gói tin có thể đã bị tường lửa DROP!"


def simulate_brute_force_requests(host_url: str, attacker_ip: str, attempts: int = 8) -> None:
    """
    Kịch bản 1: Gửi liên tiếp các yêu cầu đăng nhập sai mật khẩu (HTTP Brute Force)
    vào endpoint giám sát /api/v1/security/honeypot-login để kích hoạt bộ phát hiện tự động.
    """
    print("\n[1] ĐANG PHÁT ĐỘNG TẤN CÔNG DÒ MẬT KHẨU LIÊN TỤC (HTTP BRUTE FORCE)...")
    target_endpoint = f"{host_url.rstrip('/')}/api/v1/security/honeypot-login"
    passwords = ["123456", "admin123", "password", "root@2026", "letmein", "qwerty", "secops", "toor"]

    for idx in range(1, attempts + 1):
        pwd = passwords[(idx - 1) % len(passwords)]
        status_code, response = send_json_post(
            target_endpoint,
            payload={"username": "admin", "password": pwd},
            extra_headers={"X-Forwarded-For": attacker_ip},
        )
        print(f"    -> Lần thử #{idx:02d} (user='admin', pass='{pwd}') | Mã phản hồi HTTP: {status_code}")
        if isinstance(response, dict) and response.get("auto_isolated"):
            print(f"    [!] PHÁT HIỆN PHẢN ỨNG TỰ ĐỘNG TỪ HỆ THỐNG PHÒNG THỦ:")
            print(f"        Thông điệp : {response.get('message')}")
            iso_out = response.get("isolation", {}).get("stdout", "")
            if iso_out:
                for line in iso_out.splitlines():
                    print(f"        [FIREWALL] {line}")
            break
        if status_code == 0:
            print(f"    [X] KẾT NỐI ĐÃ BỊ CHẶN HOÀN TOÀN: {response}")
            break
        time.sleep(0.25)


def inject_security_alert(
    host_url: str,
    attacker_ip: str,
    dest_ip: str,
    alert_type: str,
    severity: str,
    description: str,
) -> None:
    """
    Kịch bản 2/3: Bơm trực tiếp sự kiện cảnh báo vi phạm an ninh vào REST API
    POST /api/v1/security/alerts để kích hoạt luồng phân tích rủi ro & cô lập tự động.
    """
    print(f"\n[*] ĐANG GỬI SỰ KIỆN VI PHẠM AN NINH: [{severity.upper()}] {alert_type}...")
    alerts_url = f"{host_url.rstrip('/')}/api/v1/security/alerts"
    payload = {
        "alert_type": alert_type,
        "severity": severity,
        "source_ip": attacker_ip,
        "destination_ip": dest_ip,
        "description": description,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "auto_isolate": True,
    }

    status_code, response = send_json_post(
        alerts_url,
        payload,
        extra_headers={"X-Sensor-Key": "secops-ids-sensor-key-2026"},
    )
    if status_code in (200, 201) and isinstance(response, dict):
        print(f"    [+] Đã ghi nhận cảnh báo vào MySQL 8.0! Điểm rủi ro IP: {response.get('risk_score')}/100")
        iso = response.get("isolation")
        if iso:
            print(f"    [+] Trạng thái thực thi isolate_incident.sh: {'THÀNH CÔNG' if iso.get('success') else 'THẤT BẠI'}")
            for line in (iso.get("stdout") or "").splitlines():
                print(f"        {line}")
    else:
        print(f"    [!] Phản hồi từ máy chủ (HTTP {status_code}): {response}")


def verify_connectivity(host_url: str) -> None:
    """Kiểm tra xem máy tấn công còn kết nối được tới máy chủ mục tiêu sau khi bị cô lập hay không."""
    print("\n[*] KIỂM TRA LẠI KẾT NỐI TỚI MÁY CHỦ MỤC TIÊU SAU KHI CÔ LẬP...")
    req = urllib.request.Request(url=f"{host_url.rstrip('/')}/", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            print(f"    [i] Máy chủ vẫn phản hồi HTTP {resp.status} (Đang chạy chế độ mô phỏng tường lửa hoặc gọi từ localhost).")
    except Exception as exc:
        print(f"    [SUCCESS] GÓI TIN ĐÃ BỊ TƯỜNG LỬA CHẶN THẬT SỰ (Traffic Dropped): {exc}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Kịch bản mô phỏng tấn công & bơm sự kiện vi phạm an ninh cho Báo cáo #3"
    )
    parser.add_argument(
        "--host-url",
        default="http://localhost:8000",
        help="Địa chỉ URL của FastAPI Backend (ví dụ: http://192.168.56.1:8000)",
    )
    parser.add_argument(
        "--attacker-ip",
        default="192.168.56.105",
        help="Địa chỉ IP của máy ảo tấn công (Kali/Ubuntu VM)",
    )
    parser.add_argument(
        "--attacker-mac",
        default="08:00:27:ab:cd:ef",
        help="Địa chỉ MAC của máy ảo tấn công phục vụ mô phỏng Port Security",
    )
    parser.add_argument(
        "--dest-ip",
        default="192.168.10.10",
        help="Địa chỉ IP tài sản máy chủ đích trong hệ thống",
    )
    parser.add_argument(
        "--scenario",
        choices=["all", "brute_force", "sqli", "port_security"],
        default="all",
        help="Chọn kịch bản tấn công cần mô phỏng",
    )
    args = parser.parse_args()

    print_banner(args.host_url, args.attacker_ip, args.attacker_mac, args.scenario)

    if args.scenario in ("all", "brute_force"):
        simulate_brute_force_requests(args.host_url, args.attacker_ip, attempts=6)

    if args.scenario in ("all", "sqli"):
        inject_security_alert(
            host_url=args.host_url,
            attacker_ip=args.attacker_ip,
            dest_ip=args.dest_ip,
            alert_type="SQL Injection & Nmap SYN Scan",
            severity="critical",
            description=(
                f"Phát hiện quét cổng Nmap SYN Stealth Scan kèm payload SQLi (' OR 1=1--) "
                f"từ máy trạm ngoại vi {args.attacker_ip} (MAC: {args.attacker_mac})"
            ),
        )

    if args.scenario in ("all", "port_security"):
        print(f"\n[*] ĐANG KÍCH HOẠT VI PHẠM PORT SECURITY TẦNG 2 CHO MAC: {args.attacker_mac}...")
        isolate_url = f"{args.host_url.rstrip('/')}/api/v1/security/isolate"
        status_code, res = send_json_post(
            isolate_url,
            {
                "target": args.attacker_mac,
                "reason": f"Port Security Violation - Unauthorized MAC {args.attacker_mac} on Switch Port Gi0/1",
            },
        )
        print(f"    [+] Phản hồi cô lập MAC (HTTP {status_code}): {res}")

    verify_connectivity(args.host_url)
    print("\n" + "=" * 78)
    print("  HOÀN TẤT MÔ PHỎNG! HÃY KIỂM TRA REACT DASHBOARD TẠI http://localhost:5173")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    sys.exit(main())
