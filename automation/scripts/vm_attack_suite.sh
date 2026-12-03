#!/usr/bin/env bash
# ==============================================================================
# Tên kịch bản: vm_attack_suite.sh
# Mô tả: Bộ kịch bản thực thi trên máy ảo tấn công (Kali Linux / Ubuntu trong VMware)
#        phục vụ Đề tài 13: Quản lý Tài sản An ninh CNTT & Cô lập Sự cố Tự động.
# Cách dùng trên Kali/Ubuntu VM:
#   chmod +x vm_attack_suite.sh
#   ./vm_attack_suite.sh 192.168.14.1
# ==============================================================================

set -u

HOST_IP="${1:-192.168.14.1}"
VM_IP="$(hostname -I | awk '{print $1}')"
VM_MAC="$(ip link | awk '/ether/ {print $2; exit}')"

echo "=============================================================================="
echo "  ĐỀ TÀI 13 - BỘ KIỂM THỬ TẤN CÔNG TỪ MÁY ẢO VMWARE (KALI / UBUNTU)"
echo "  [+] IP Máy ảo Attacker : ${VM_IP} (MAC: ${VM_MAC})"
echo "  [+] IP Máy chủ Windows : ${HOST_IP} (FastAPI :8000 / PostgreSQL :5432)"
echo "=============================================================================="

echo -e "\n[BƯỚC 1] Kiểm tra kết nối nền (Baseline Connectivity)..."
ping -c 3 "${HOST_IP}"
curl -s -i "http://${HOST_IP}:8000/" | head -n 8

echo -e "\n[BƯỚC 2 - COMMAND A] Do thám mạng & Quét cổng dịch vụ (Nmap Reconnaissance)..."
if command -v nmap >/dev/null 2>&1; then
    sudo nmap -sS -sV -T4 -p 8000,5432 "${HOST_IP}"
else
    echo "[!] Chưa cài nmap. Chạy: sudo apt update && sudo apt install -y nmap"
fi

echo -e "\n[BƯỚC 3 - COMMAND B] Gửi payload vi phạm Port Security / Rogue Asset tới POST /api/v1/security/alerts..."
curl -i -X POST "http://${HOST_IP}:8000/api/v1/security/alerts" \
  -H "Content-Type: application/json" \
  -H "X-Sensor-Key: secops-ids-sensor-key-2026" \
  -d "{
    \"alert_type\": \"Port Security Violation - Rogue Asset\",
    \"severity\": \"critical\",
    \"source_ip\": \"${VM_IP}\",
    \"destination_ip\": \"${HOST_IP}\",
    \"description\": \"Phát hiện thiết bị lạ (IP: ${VM_IP}, MAC: ${VM_MAC}) quét cổng 8000/5432 và vi phạm chính sách Port Security\",
    \"auto_isolate\": true
  }"

echo -e "\n\n[BƯỚC 4] Kiểm chứng cắt đứt lưu lượng sau khi bị cô lập (Traffic Drop Verification)..."
sleep 2
ping -c 4 -W 2 "${HOST_IP}"
curl --connect-timeout 4 -i "http://${HOST_IP}:8000/"
