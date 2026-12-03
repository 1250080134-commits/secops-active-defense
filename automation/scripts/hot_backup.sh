#!/usr/bin/env bash
# ==============================================================================
# Tên kịch bản: hot_backup.sh
# Mô tả: Tạo bản sao lưu nóng MySQL 8.0 (.sql + .sha256) vào thư mục automation/backups
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKUP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/backups"
LOG_FILE="$(cd "${SCRIPT_DIR}/.." && pwd)/logs/dr_rollback.log"

mkdir -p "${BACKUP_DIR}" "$(dirname "${LOG_FILE}")"

DB_HOST="${MYSQL_HOST:-localhost}"
DB_PORT="${MYSQL_PORT:-3306}"
DB_USER="${MYSQL_USER:-root}"
DB_NAME="${MYSQL_DATABASE:-secops_db}"
STAMP="$(date -u +%Y%m%d_%H%M%S)"
OUT_FILE="${BACKUP_DIR}/hot_backup_${DB_NAME}_${STAMP}.sql"

if command -v mysqldump >/dev/null 2>&1; then
    mysqldump --host="${DB_HOST}" --port="${DB_PORT}" --user="${DB_USER}" \
        --single-transaction --routines --triggers --default-character-set=utf8mb4 \
        --ignore-table="${DB_NAME}.backup_snapshots" \
        --ignore-table="${DB_NAME}.restore_operations" \
        --ignore-table="${DB_NAME}.audit_logs" \
        "${DB_NAME}" > "${OUT_FILE}"
    sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"
    echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] HOT_BACKUP_OK | file=${OUT_FILE}" >> "${LOG_FILE}"
    echo "[HOT_BACKUP] Đã sao lưu thành công: ${OUT_FILE}"
else
    echo "[HOT_BACKUP] Không tìm thấy lệnh mysqldump trong PATH." >&2
    exit 1
fi
