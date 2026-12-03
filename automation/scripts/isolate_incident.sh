#!/usr/bin/env bash
# ==============================================================================
# Tên kịch bản: isolate_incident.sh
# Mô tả: Kịch bản tự động cô lập (block) và gỡ cô lập (unblock) sự cố an ninh mạng
#        hỗ trợ đa nền tảng:
#        - Linux: Sử dụng tường lửa nhân Linux (iptables / ip6tables / ebtables)
#        - Windows (Git Bash): Sử dụng Windows Defender Firewall (netsh advfirewall)
#        - Chế độ dự phòng an toàn (SIMULATION) khi chạy không có quyền Root/Admin.
# Cú pháp: ./isolate_incident.sh <IP_HOẶC_MAC> [LÝ_DO] [block|unblock]
# ==============================================================================

set -euo pipefail

# Cấu hình đường dẫn thư mục và tệp ghi nhật ký có cấu trúc (Structured Log)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${SCRIPT_DIR}/../logs"
LOG_FILE="${LOG_DIR}/isolation.log"

mkdir -p "${LOG_DIR}"

# Hàm ghi nhật ký chuẩn hóa với dấu thời gian ISO-8601 vào tệp automation/logs/isolation.log
log_structured() {
    local level="$1"
    local action="$2"
    local target="$3"
    local mode="$4"
    local message="$5"
    local timestamp
    timestamp="$(date '+%Y-%m-%dT%H:%M:%S%z')"
    echo "${timestamp} | LEVEL=${level} | ACTION=${action} | TARGET=${target} | MODE=${mode} | MSG=\"${message}\"" | tee -a "${LOG_FILE}"
}

# Hàm xử lý ngoại lệ tập trung khi kịch bản gặp lỗi
error_handler() {
    local line_no="$1"
    local error_code="$2"
    log_structured "ERROR" "${ACTION:-UNKNOWN}" "${TARGET:-NONE}" "SYSTEM" "Kịch bản dừng đột ngột tại dòng ${line_no} (mã lỗi ${error_code})"
    exit "${error_code}"
}

trap 'error_handler ${LINENO} $?' ERR

# Kiểm tra tham số đầu vào
if [[ $# -lt 1 ]]; then
    log_structured "ERROR" "VALIDATE" "NONE" "SYSTEM" "Thiếu tham số đầu vào. Cú pháp: $0 <IP_HOẶC_MAC> [LÝ_DO] [block|unblock]"
    exit 1
fi

TARGET="$1"
REASON="${2:-Automated Incident Isolation}"
ACTION="$(echo "${3:-block}" | tr '[:upper:]' '[:lower:]')"

if [[ "${ACTION}" != "block" && "${ACTION}" != "unblock" ]]; then
    log_structured "ERROR" "${ACTION}" "${TARGET}" "VALIDATE" "Hành động không hợp lệ (chỉ chấp nhận 'block' hoặc 'unblock')"
    exit 1
fi

# Biểu thức chính quy kiểm tra định dạng IPv4, IPv6 và MAC
IPV4_REGEX='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
IPV6_REGEX='^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$'
MAC_REGEX='^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$'

validate_ipv4() {
    local ip="$1"
    IFS='.' read -r -a octets <<< "${ip}"
    for octet in "${octets[@]}"; do
        if [[ "${octet}" -lt 0 || "${octet}" -gt 255 ]]; then
            return 1
        fi
    done
    return 0
}

# Xác định loại mục tiêu (IPV4, IPV6, MAC)
TARGET_TYPE=""
if [[ "${TARGET}" =~ ${IPV4_REGEX} ]]; then
    if ! validate_ipv4 "${TARGET}"; then
        log_structured "ERROR" "${ACTION}" "${TARGET}" "VALIDATE" "Địa chỉ IPv4 có octet vượt quá phạm vi 0-255"
        exit 2
    fi
    TARGET_TYPE="IPV4"
elif [[ "${TARGET}" =~ ${MAC_REGEX} ]]; then
    TARGET_TYPE="MAC"
elif [[ "${TARGET}" =~ ${IPV6_REGEX} ]]; then
    TARGET_TYPE="IPV6"
else
    log_structured "ERROR" "${ACTION}" "${TARGET}" "VALIDATE" "Định dạng mục tiêu không phải IPv4, IPv6 hoặc MAC hợp lệ"
    exit 3
fi

# Chuẩn hóa tên quy tắc tường lửa (thay thế ký tự đặc biệt bằng dấu gạch dưới)
SAFE_TARGET="$(echo "${TARGET}" | tr '.:-' '_')"
RULE_NAME="SecOps_Block_${SAFE_TARGET}"
OS_KERNEL="$(uname -s)"

log_structured "INFO" "${ACTION}" "${TARGET}" "START" "Khởi chạy quy trình ${ACTION} cho ${TARGET_TYPE} trên nền tảng ${OS_KERNEL} (Lý do: ${REASON})"

# ==============================================================================
# NHÁNH 1: XỬ LÝ TRÊN HỆ ĐIỀU HÀNH WINDOWS 11 (GỌI POWERSHELL New-NetFirewallRule)
# ==============================================================================
if [[ "${OS_KERNEL}" == MINGW* || "${OS_KERNEL}" == MSYS* || "${OS_KERNEL}" == CYGWIN* ]]; then
    PS_SCRIPT="${SCRIPT_DIR}/isolate_incident.ps1"
    if command -v powershell.exe >/dev/null 2>&1 && [[ -f "${PS_SCRIPT}" ]]; then
        WIN_PS_PATH="$(cygpath -w "${PS_SCRIPT}")"
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File "${WIN_PS_PATH}" -Target "${TARGET}" -Reason "${REASON}" -Action "${ACTION}"
        exit $?
    fi

    # Kiểm tra quyền Administrator trên Windows bằng lệnh net session
    IS_WINDOWS_ADMIN=0
    if net.exe session >/dev/null 2>&1; then
        IS_WINDOWS_ADMIN=1
    fi

    if [[ "${TARGET_TYPE}" == "IPV4" || "${TARGET_TYPE}" == "IPV6" ]]; then
        if [[ "${ACTION}" == "block" ]]; then
            if [[ "${IS_WINDOWS_ADMIN}" -eq 1 ]]; then
                # Xóa quy tắc trùng lặp cũ (nếu có) trước khi thêm quy tắc chặn mới vào Windows Firewall
                netsh.exe advfirewall firewall delete rule name="${RULE_NAME}_IN" >/dev/null 2>&1 || true
                netsh.exe advfirewall firewall delete rule name="${RULE_NAME}_OUT" >/dev/null 2>&1 || true
                netsh.exe advfirewall firewall add rule name="${RULE_NAME}_IN" dir=in action=block remoteip="${TARGET}" profile=any description="${REASON}" >/dev/null
                netsh.exe advfirewall firewall add rule name="${RULE_NAME}_OUT" dir=out action=block remoteip="${TARGET}" profile=any description="${REASON}" >/dev/null
                log_structured "SUCCESS" "BLOCK" "${TARGET}" "NETSH_ENFORCED" "Đã thêm quy tắc Windows Defender Firewall (${RULE_NAME}_IN/OUT) chặn toàn bộ kết nối từ/đến ${TARGET}"
            else
                echo "[SIMULATION-WIN] New-NetFirewallRule -DisplayName \"${RULE_NAME}_IN\" -Direction Inbound -Action Block -RemoteAddress ${TARGET} -Profile Any"
                echo "[SIMULATION-LINUX] iptables -I INPUT -s ${TARGET} -j DROP -m comment --comment \"${REASON}\""
                log_structured "SUCCESS" "BLOCK" "${TARGET}" "SIMULATION" "Đã tạo quy tắc mô phỏng chặn ${TARGET} (Chạy Terminal quyền Administrator để áp dụng thật vào Windows Firewall)"
            fi
        else
            if [[ "${IS_WINDOWS_ADMIN}" -eq 1 ]]; then
                netsh.exe advfirewall firewall delete rule name="${RULE_NAME}_IN" >/dev/null 2>&1 || true
                netsh.exe advfirewall firewall delete rule name="${RULE_NAME}_OUT" >/dev/null 2>&1 || true
                log_structured "SUCCESS" "UNBLOCK" "${TARGET}" "NETSH_ENFORCED" "Đã gỡ bỏ quy tắc chặn Windows Defender Firewall cho ${TARGET}"
            else
                echo "[SIMULATION-WIN] Remove-NetFirewallRule -DisplayName \"${RULE_NAME}_IN\""
                echo "[SIMULATION-LINUX] iptables -D INPUT -s ${TARGET} -j DROP"
                log_structured "SUCCESS" "UNBLOCK" "${TARGET}" "SIMULATION" "Đã gỡ bỏ quy tắc mô phỏng cho ${TARGET}"
            fi
        fi
    else
        # Cô lập địa chỉ MAC ở tầng liên kết dữ liệu (Port Security / ARP)
        if [[ "${ACTION}" == "block" ]]; then
            echo "[SIMULATION-L2] ebtables -A INPUT -s ${TARGET} -j DROP && switchport port-security mac-address sticky-deny ${TARGET}"
            log_structured "SUCCESS" "BLOCK" "${TARGET}" "SIMULATION_L2" "Đã kích hoạt quy tắc cô lập tầng 2 (MAC Isolation) cho ${TARGET}"
        else
            echo "[SIMULATION-L2] ebtables -D INPUT -s ${TARGET} -j DROP"
            log_structured "SUCCESS" "UNBLOCK" "${TARGET}" "SIMULATION_L2" "Đã gỡ quy tắc cô lập tầng 2 (MAC Isolation) cho ${TARGET}"
        fi
    fi

# ==============================================================================
# NHÁNH 2: XỬ LÝ TRÊN HỆ ĐIỀU HÀNH LINUX (IPTABLES / IP6TABLES)
# ==============================================================================
else
    IS_ROOT=0
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        IS_ROOT=1
    fi

    if [[ "${TARGET_TYPE}" == "IPV4" ]]; then
        if [[ "${ACTION}" == "block" ]]; then
            if command -v iptables >/dev/null 2>&1 && [[ "${IS_ROOT}" -eq 1 ]]; then
                iptables -C INPUT -s "${TARGET}" -j DROP 2>/dev/null || iptables -I INPUT -s "${TARGET}" -j DROP
                iptables -C OUTPUT -d "${TARGET}" -j DROP 2>/dev/null || iptables -I OUTPUT -d "${TARGET}" -j DROP
                log_structured "SUCCESS" "BLOCK" "${TARGET}" "IPTABLES_ENFORCED" "Đã thêm quy tắc iptables DROP toàn bộ gói tin từ/đến ${TARGET}"
            else
                echo "[SIMULATION] iptables -I INPUT -s ${TARGET} -j DROP -m comment --comment \"${REASON}\""
                echo "[SIMULATION] iptables -I OUTPUT -d ${TARGET} -j DROP -m comment --comment \"${REASON}\""
                log_structured "SUCCESS" "BLOCK" "${TARGET}" "SIMULATION" "Đã mô phỏng quy tắc iptables chặn IPv4 ${TARGET}"
            fi
        else
            if command -v iptables >/dev/null 2>&1 && [[ "${IS_ROOT}" -eq 1 ]]; then
                while iptables -D INPUT -s "${TARGET}" -j DROP 2>/dev/null; do :; done
                while iptables -D OUTPUT -d "${TARGET}" -j DROP 2>/dev/null; do :; done
                log_structured "SUCCESS" "UNBLOCK" "${TARGET}" "IPTABLES_ENFORCED" "Đã xóa quy tắc iptables DROP đối với IPv4 ${TARGET}"
            else
                echo "[SIMULATION] iptables -D INPUT -s ${TARGET} -j DROP"
                echo "[SIMULATION] iptables -D OUTPUT -d ${TARGET} -j DROP"
                log_structured "SUCCESS" "UNBLOCK" "${TARGET}" "SIMULATION" "Đã mô phỏng gỡ chặn iptables cho IPv4 ${TARGET}"
            fi
        fi

    elif [[ "${TARGET_TYPE}" == "MAC" ]]; then
        if [[ "${ACTION}" == "block" ]]; then
            if command -v iptables >/dev/null 2>&1 && [[ "${IS_ROOT}" -eq 1 ]]; then
                iptables -C INPUT -m mac --mac-source "${TARGET}" -j DROP 2>/dev/null || iptables -I INPUT -m mac --mac-source "${TARGET}" -j DROP
                log_structured "SUCCESS" "BLOCK" "${TARGET}" "IPTABLES_ENFORCED" "Đã áp dụng quy tắc iptables chặn MAC nguồn ${TARGET}"
            else
                echo "[SIMULATION] iptables -I INPUT -m mac --mac-source ${TARGET} -j DROP"
                log_structured "SUCCESS" "BLOCK" "${TARGET}" "SIMULATION" "Đã mô phỏng chặn địa chỉ MAC ${TARGET}"
            fi
        else
            if command -v iptables >/dev/null 2>&1 && [[ "${IS_ROOT}" -eq 1 ]]; then
                while iptables -D INPUT -m mac --mac-source "${TARGET}" -j DROP 2>/dev/null; do :; done
                log_structured "SUCCESS" "UNBLOCK" "${TARGET}" "IPTABLES_ENFORCED" "Đã gỡ quy tắc iptables chặn MAC nguồn ${TARGET}"
            else
                echo "[SIMULATION] iptables -D INPUT -m mac --mac-source ${TARGET} -j DROP"
                log_structured "SUCCESS" "UNBLOCK" "${TARGET}" "SIMULATION" "Đã mô phỏng gỡ chặn địa chỉ MAC ${TARGET}"
            fi
        fi

    elif [[ "${TARGET_TYPE}" == "IPV6" ]]; then
        if [[ "${ACTION}" == "block" ]]; then
            if command -v ip6tables >/dev/null 2>&1 && [[ "${IS_ROOT}" -eq 1 ]]; then
                ip6tables -C INPUT -s "${TARGET}" -j DROP 2>/dev/null || ip6tables -I INPUT -s "${TARGET}" -j DROP
                ip6tables -C OUTPUT -d "${TARGET}" -j DROP 2>/dev/null || ip6tables -I OUTPUT -d "${TARGET}" -j DROP
                log_structured "SUCCESS" "BLOCK" "${TARGET}" "IP6TABLES_ENFORCED" "Đã thêm quy tắc ip6tables chặn IPv6 ${TARGET}"
            else
                echo "[SIMULATION] ip6tables -I INPUT -s ${TARGET} -j DROP"
                log_structured "SUCCESS" "BLOCK" "${TARGET}" "SIMULATION" "Đã mô phỏng chặn IPv6 ${TARGET}"
            fi
        else
            if command -v ip6tables >/dev/null 2>&1 && [[ "${IS_ROOT}" -eq 1 ]]; then
                while ip6tables -D INPUT -s "${TARGET}" -j DROP 2>/dev/null; do :; done
                while ip6tables -D OUTPUT -d "${TARGET}" -j DROP 2>/dev/null; do :; done
                log_structured "SUCCESS" "UNBLOCK" "${TARGET}" "IP6TABLES_ENFORCED" "Đã gỡ quy tắc ip6tables chặn IPv6 ${TARGET}"
            else
                echo "[SIMULATION] ip6tables -D INPUT -s ${TARGET} -j DROP"
                log_structured "SUCCESS" "UNBLOCK" "${TARGET}" "SIMULATION" "Đã mô phỏng gỡ chặn IPv6 ${TARGET}"
            fi
        fi
    fi
fi

exit 0
