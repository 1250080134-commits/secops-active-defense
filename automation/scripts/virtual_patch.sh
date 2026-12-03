#!/usr/bin/env bash
# ==============================================================================
# Tên kịch bản: virtual_patch.sh
# Mô tả: Ghi nhận quy tắc Vá lỗ hổng ảo (Virtual Patch) cho Nginx/WAF
# ==============================================================================
set -euo pipefail

ENDPOINT_PATH="${1:-}"
if [[ -z "${ENDPOINT_PATH}" ]]; then
    echo "[VIRTUAL_PATCH] Thiếu đường dẫn endpoint mục tiêu." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/logs"
mkdir -p "${LOG_DIR}"
CONF_FILE="${LOG_DIR}/virtual_patch_rules.conf"
LOG_FILE="${LOG_DIR}/isolation.log"

TS="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo "location = ${ENDPOINT_PATH} { return 403; } # added ${TS}" >> "${CONF_FILE}"
echo "[${TS}] VIRTUAL_PATCH_APPLIED | endpoint=${ENDPOINT_PATH}" >> "${LOG_FILE}"
echo "[VIRTUAL_PATCH] Đã áp dụng quy tắc chặn tạm thời cho endpoint: ${ENDPOINT_PATH}"
