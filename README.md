# Hệ thống Quản lý Tài sản An ninh CNTT, Giám sát Web Client & Cô lập Sự cố Tự động
*(SecOps Active Defense Platform — Multi-User RBAC, MySQL 8.0 & Online HTTPS Deployment)*

---

## 1. Kiến trúc & Các phân hệ chính

- **`backend/` (FastAPI + SQLAlchemy Async + MySQL 8.0 — 22 bảng)**:
  - `app/core/auth.py`: Xác thực JWT HS256, băm mật khẩu PBKDF2-HMAC-SHA256, bắt buộc phân quyền phía máy chủ (`require_roles` cho 4 vai trò: `admin`, `analyst`, `viewer`, `customer`), chống leo thang đặc quyền ở đăng ký công khai, và trích xuất IP chuẩn Reverse Proxy (`CF-Connecting-IP` / `X-Forwarded-For` / `X-Real-IP`).
  - `app/core/audit.py`: Ghi nhận tự động mọi thao tác tạo/sửa/xóa/phản ứng sự cố vào bảng `audit_logs`.
  - `app/api/v1/auth.py`: Đăng nhập, đăng ký công khai an toàn (`customer`/`viewer`), quản lý người dùng & phân quyền (`admin`), tra cứu `audit_logs`.
  - `app/api/v1/assets.py`: CRUD đầy đủ Tài sản CMDB (`hosts`, `service_ports`, `api_endpoints`, `ip_allocations`, `config_files`, `domains`).
  - `app/api/v1/security.py`: Cảnh báo bảo mật CVSS v3.1, Danh sách đen tường lửa, Cô lập / Gỡ cô lập IP/MAC tự động, Vá ảo (`VirtualPatchRule`), Phiếu khắc phục (`RemediationTicket`), Honeypot Brute-Force lưu trên bảng `login_attempts` của MySQL, xuất báo cáo CSV/HTML/JSON.
  - `app/api/v1/client_portal.py`: Cổng dịch vụ khách hàng CloudViet lấy sản phẩm (`products`) & tạo/tra cứu đơn hàng thật (`orders`) theo `user_id` trong MySQL, tích hợp WAF và kiểm soát BOLA/IDOR.
  - `app/api/v1/scanner.py`: Engine quét bề mặt tấn công gửi HTTP Probe & DNS Subdomain thật (không giả lập khi lỗi mạng).
  - `app/api/v1/dr.py` & `app/services/dr_manager.py`: Sao lưu nóng MySQL thật (`mysqldump` + mã băm SHA-256) và khôi phục dữ liệu 1-Click Rollback lưu lịch sử vào `restore_operations`.
- **`frontend/` (React 18 + Vite + TailwindCSS + Nginx Reverse Proxy)**:
  - Sử dụng relative API `/api` qua proxy (Vite Preview/Dev và Nginx Container) để hoạt động đồng nhất trên Local, LAN, Docker và Online HTTPS (không lộ cổng 8000, không lỗi Mixed Content).
  - Hỗ trợ song song hai phiên đăng nhập độc lập: **SOC Dashboard (`/`)** và **CloudViet Client Portal (`/client`)**.
- **`automation/scripts/`**: Đầy đủ kịch bản `isolate_incident.sh`, `isolate_incident.ps1`, `hot_backup.sh`, `rollback_snapshot.sh`, `virtual_patch.sh`, `attack_sim.py`, `vm_attack_suite.sh`.
- **`database/schema_mysql.sql`**: Lược đồ đầy đủ 22 bảng MySQL 8.0 UTF8MB4.

---

## 2. Tài khoản mẫu khởi tạo sẵn trong MySQL 8.0

| Vai trò (`role`) | Tài khoản (`username`) | Mật khẩu mặc định | Phạm vi sử dụng |
| :--- | :--- | :--- | :--- |
| `admin` | `admin` | `admin123` | Toàn quyền SOC Dashboard (`/`), quản lý User/RBAC, Rollback DR |
| `analyst` | `dev_sec` | `dev123` | Kỹ sư DevSecOps: Quét lỗ hổng, Vá ảo, Cô lập IP, CMDB, Tạo Backup |
| `viewer` | `viewer` | `viewer123` | Chỉ xem Dashboard SOC, xem Audit Logs và xuất báo cáo (bị chặn `403` khi ghi) |
| `customer` | `khachhang_an` | `client123` | Khách hàng Cổng Web Client (`/client`), đặt mua dịch vụ, xem đơn `#101` |
| `customer` | `vip_corp` | `vip123` | Khách hàng VIP sở hữu đơn hàng `#999` (phục vụ kiểm thử BOLA/IDOR) |

*(Người dùng mới có thể tự đăng ký tài khoản `customer` tại `/client` hoặc `viewer` tại `/` — hệ thống chặn tự đăng ký `admin`/`analyst`).*

---

## 3. Hướng dẫn Triển khai & Vận hành Online HTTPS

### Cách 1: Triển khai Online HTTPS 1-Click trên Windows (Cloudflare Tunnel)
1. Đảm bảo dịch vụ **MySQL 8.0** đang chạy (`secops_db`) và tệp `.env` đã điền đúng `DATABASE_URL`.
2. Chạy tệp **`start_online.bat`** tại thư mục gốc dự án.
3. Sao chép đường dẫn công khai `https://<random>.trycloudflare.com` xuất hiện trên màn hình:
   - Trang Quản trị SOC: `https://<random>.trycloudflare.com/`
   - Cổng Khách hàng Đa người dùng: `https://<random>.trycloudflare.com/client`

### Cách 2: Triển khai Production bằng Docker Compose (VPS / Cloud Server)
```bash
cp .env.example .env
# Cập nhật MYSQL_ROOT_PASSWORD, JWT_SECRET_KEY, SENSOR_API_KEY trong .env
docker compose up -d --build
```
Truy cập hệ thống qua cổng `3000` (Nginx Reverse Proxy phục vụ cả Frontend SPA và `/api/` Backend) hoặc gắn Nginx/Cloudflare SSL phía trước để chạy tên miền HTTPS chính thức.
