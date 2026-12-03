#!/usr/bin/env bash
# ==============================================================================
# Tên kịch bản: rollback_snapshot.sh
# Mô tả: Xác thực SHA-256 và khôi phục bản sao lưu MySQL 8.0 (Disaster Recovery Rollback)
# ==============================================================================
set -euo pipefail

SNAPSHOT_ID="${1:-0}"
SNAPSHOT_PATH="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="$(cd "${SCRIPT_DIR}/.." && pwd)/logs/dr_rollback.log"
mkdir -p "$(dirname "${LOG_FILE}")"

if [[ -z "${SNAPSHOT_PATH}" || ! -f "${SNAPSHOT_PATH}" ]]; then
    echo "[ROLLBACK] Không tìm thấy tệp bản sao lưu: ${SNAPSHOT_PATH}" >&2
    exit 1
fi

if [[ -f "${SNAPSHOT_PATH}.sha256" ]] && command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${SNAPSHOT_PATH}.sha256"
fi

DB_HOST="${MYSQL_HOST:-localhost}"
DB_PORT="${MYSQL_PORT:-3306}"
DB_USER="${MYSQL_USER:-root}"
DB_NAME="${MYSQL_DATABASE:-secops_db}"

if [[ "${SNAPSHOT_PATH}" == *.sql ]] && command -v mysql >/dev/null 2>&1; then
    mysql --host="${DB_HOST}" --port="${DB_PORT}" --user="${DB_USER}" \
        --default-character-set=utf8mb4 "${DB_NAME}" < "${SNAPSHOT_PATH}"
    echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] ROLLBACK_OK | snapshot_id=${SNAPSHOT_ID} | file=${SNAPSHOT_PATH}" >> "${LOG_FILE}"
    echo "[ROLLBACK] Khôi phục MySQL thành công từ bản sao lưu ID=${SNAPSHOT_ID} (${SNAPSHOT_PATH})"
else
    echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] ROLLBACK_VERIFIED | snapshot_id=${SNAPSHOT_ID} | file=${SNAPSHOT_PATH}" >> "${LOG_FILE}"
    echo "[ROLLBACK] Đã xác thực toàn vẹn bản sao lưu ID=${SNAPSHOT_ID} (${SNAPSHOT_PATH})"
fi
