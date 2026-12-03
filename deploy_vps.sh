#!/usr/bin/env bash
# ==============================================================================
# Kịch bản triển khai 1-Click lên VPS Linux (Ubuntu 22.04 / 24.04) bằng Docker
# Cách dùng:
#   1. Chỉ chạy bằng IP VPS (HTTP cổng 80):
#      sudo ./deploy_vps.sh
#   2. Chạy kèm tên miền + tự động cấp HTTPS SSL (Let's Encrypt):
#      sudo ./deploy_vps.sh secops.yourdomain.com
# ==============================================================================
set -euo pipefail

DOMAIN_ARG="${1:-}"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${PROJECT_DIR}"

echo "============================================================================"
echo "  TRIỂN KHAI SECOPS ACTIVE DEFENSE PLATFORM LÊN VPS LINUX (DOCKER COMPOSE)"
echo "============================================================================"

# 1. Cài đặt Docker & Docker Compose Plugin nếu chưa có
if ! command -v docker >/dev/null 2>&1; then
    echo "[1/5] Đang cài đặt Docker Engine + Docker Compose Plugin..."
    apt-get update -y
    apt-get install -y ca-certificates curl gnupg lsb-release ufw
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg
    echo \
      "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
      $(. /etc/os-release && echo "${VERSION_CODENAME}") stable" > /etc/apt/sources.list.d/docker.list
    apt-get update -y
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    systemctl enable --now docker
else
    echo "[1/5] Docker đã được cài đặt sẵn: $(docker --version)"
fi

# 2. Mở tường lửa UFW đúng 3 cổng cần thiết (SSH 22, HTTP 80, HTTPS 443)
if command -v ufw >/dev/null 2>&1; then
    echo "[2/5] Cấu hình tường lửa UFW (mở SSH 22, HTTP 80, HTTPS 443; khóa 3306/8000 từ ngoài)..."
    ufw allow OpenSSH >/dev/null 2>&1 || ufw allow 22/tcp >/dev/null 2>&1 || true
    ufw allow 80/tcp >/dev/null 2>&1 || true
    ufw allow 443/tcp >/dev/null 2>&1 || true
    ufw --force enable >/dev/null 2>&1 || true
fi

# 3. Khởi tạo tệp .env bảo mật cho VPS nếu chưa tồn tại
if [[ ! -f ".env" ]]; then
    echo "[3/5] Tạo tệp .env production với khóa bí mật ngẫu nhiên..."
    MYSQL_PASS="$(openssl rand -hex 12)"
    JWT_SEC="$(openssl rand -hex 24)"
    SENSOR_SEC="$(openssl rand -hex 16)"
    PUBLIC_IP="$(curl -fsS https://api.ipify.org || hostname -I | awk '{print $1}')"
    ORIGIN_URL="${DOMAIN_ARG:+https://${DOMAIN_ARG},http://${DOMAIN_ARG}}"
    ORIGIN_URL="${ORIGIN_URL:-http://${PUBLIC_IP},http://localhost}"

    cat > .env <<EOF
MYSQL_ROOT_PASSWORD=${MYSQL_PASS}
DATABASE_URL=mysql+aiomysql://root:${MYSQL_PASS}@mysql:3306/secops_db?charset=utf8mb4
JWT_SECRET_KEY=${JWT_SEC}
JWT_EXPIRE_MINUTES=720
SENSOR_API_KEY=${SENSOR_SEC}
AUTO_ISOLATION_RISK_THRESHOLD=85
CORS_ALLOWED_ORIGINS=${ORIGIN_URL}
CORS_ALLOWED_ORIGIN_REGEX=^https://.*\.trycloudflare\.com$
DOMAIN=${DOMAIN_ARG}
EOF
    chmod 600 .env
    echo "    -> Đã tạo .env bảo mật (MYSQL_ROOT_PASSWORD & JWT_SECRET_KEY ngẫu nhiên)."
else
    echo "[3/5] Giữ nguyên tệp .env hiện có."
fi

# 4. Đảm bảo quyền thực thi & định dạng LF cho các script
sed -i 's/\r$//' automation/scripts/*.sh deploy_vps.sh 2>/dev/null || true
chmod +x automation/scripts/*.sh deploy_vps.sh

# 5. Khởi chạy cụm container Production
echo "[4/5] Build & khởi động cụm container (MySQL 8.0 + FastAPI + Nginx)..."
if [[ -n "${DOMAIN_ARG}" ]]; then
    # Khi bật Caddy HTTPS trên cổng 80/443, chuyển Nginx nội bộ sang 127.0.0.1:8080
    FRONTEND_PORT="127.0.0.1:8080" DOMAIN="${DOMAIN_ARG}" \
      docker compose -f docker-compose.yml -f docker-compose.vps.yml --profile https up -d --build
    ACCESS_URL="https://${DOMAIN_ARG}"
else
    FRONTEND_PORT="80" \
      docker compose -f docker-compose.yml -f docker-compose.vps.yml up -d --build
    PUBLIC_IP="$(curl -fsS https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"
    ACCESS_URL="http://${PUBLIC_IP}"
fi

echo "[5/5] Đợi hệ thống khởi động & kiểm tra sức khỏe (Health Check)..."
sleep 8
docker compose ps
if curl -fsS "http://127.0.0.1:8000/" >/dev/null 2>&1; then
    echo ""
    echo "============================================================================"
    echo "  TRIỂN KHAI THÀNH CÔNG!"
    echo "  - Trang Quản trị SOC    : ${ACCESS_URL}/"
    echo "  - Cổng Khách hàng       : ${ACCESS_URL}/client"
    echo "  - Tài khoản Admin       : admin / admin123"
    echo "  - Tài khoản Khách hàng  : khachhang_an / client123"
    echo "============================================================================"
else
    echo "[!] Backend đang khởi tạo thêm, chạy 'docker compose logs -f backend' để theo dõi."
fi
