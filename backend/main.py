import ipaddress
import logging
import os
import urllib.parse
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.core.database import engine, Base, async_session
from app.core.auth import hash_password, extract_client_ip
import app.models  # Đăng ký toàn bộ 22 mô hình SQLAlchemy vào Base.metadata
from app.models import (
    User,
    UserStatus,
    Host,
    ServicePort,
    ServiceProtocol,
    ApiEndpoint,
    HttpMethod,
    IpAllocation,
    ConfigFile,
    Domain,
    Subdomain,
    ThreatIpReputation,
    SecurityAlert,
    AlertSeverity,
    FirewallBlacklist,
    Incident,
    IncidentSeverity,
    IncidentStatus,
    RemediationTicket,
    BackupSnapshot,
    SnapshotType,
    Product,
    Order,
    AuditLog,
    AuditAction,
)
from app.api.v1 import assets, security, dr, auth, scanner, client_portal
from app.services.security import async_isolate_compromised_asset

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

# Bộ quy tắc WAF tầng middleware phát hiện mẫu yêu cầu bất thường trên URI / Query / User-Agent
WAF_REQUEST_SIGNATURES = (
    "' or 1=1",
    "union select",
    "../etc/passwd",
    "..\\windows\\win.ini",
    "<script>",
    "sqlmap",
    "nikto",
    "nmap scripting engine",
)

app = FastAPI(
    title="IT Security Asset Management & Automated Incident Isolation System",
    description="Hệ thống Quản lý Tài sản An ninh CNTT, Cổng Dịch vụ Web Client Đa người dùng và Cô lập Sự cố Tự động (MySQL 8.0).",
    version="2.0.0",
)

# Cấu hình CORS linh hoạt từ .env cho cả Local, LAN, Docker và Online HTTPS Domain/Tunnel
raw_origins = os.getenv(
    "CORS_ALLOWED_ORIGINS",
    "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173",
)
allowed_origins = [o.strip() for o in raw_origins.split(",") if o.strip()]
allow_origin_regex = os.getenv(
    "CORS_ALLOWED_ORIGIN_REGEX",
    r"^https://.*\.trycloudflare\.com$",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_origin_regex=allow_origin_regex,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_inspection_middleware(request: Request, call_next):
    """
    Middleware giám sát gói tin HTTP thời gian thực (Lightweight WAF / IDS Sensor):
    - Trích xuất IP thật kể cả khi đi qua Reverse Proxy (Nginx / Cloudflare Tunnel).
    - Nếu IP nằm trong `firewall_blacklist` của MySQL -> trả 403 ngay.
    - Nếu URI/Query/User-Agent vi phạm mẫu WAF -> tự động cô lập, lưu MySQL và chặn kết nối.
    """
    client_ip = extract_client_ip(request)
    is_external_client = client_ip not in ("127.0.0.1", "::1", "localhost")

    if is_external_client and not request.url.path.startswith("/api/v1/auth"):
        try:
            validated_ip = str(ipaddress.ip_address(client_ip))
            async with async_session() as session:
                bl_check = await session.execute(
                    select(FirewallBlacklist).where(FirewallBlacklist.ip_address == validated_ip)
                )
                if bl_check.scalars().first():
                    return JSONResponse(
                        status_code=403,
                        content={
                            "detail": f"Truy cập bị từ chối: Địa chỉ IP {validated_ip} đang bị cô lập bởi hệ thống SecOps.",
                            "blocked_ip": validated_ip,
                        },
                    )

            raw_target = urllib.parse.unquote(
                f"{request.url.path}?{request.url.query} {request.headers.get('user-agent', '')}"
            ).lower()

            matched_sig = next((sig for sig in WAF_REQUEST_SIGNATURES if sig in raw_target), None)
            if matched_sig:
                iso_res = await async_isolate_compromised_asset(
                    target=validated_ip,
                    reason=f"IDS Middleware detected WAF violation ({matched_sig})",
                )
                async with async_session() as session:
                    alert = SecurityAlert(
                        alert_type="WAF/IDS Signature Violation",
                        severity=AlertSeverity.critical,
                        description=f"WAF chặn yêu cầu chứa mẫu vi phạm '{matched_sig}' trên URI {request.url.path}",
                        source_ip=validated_ip,
                        destination_ip="192.168.10.10",
                        cvss_score="9.8",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        timestamp=datetime.now(timezone.utc),
                        is_resolved=False,
                    )
                    session.add(alert)
                    existing_bl = await session.execute(
                        select(FirewallBlacklist).where(FirewallBlacklist.ip_address == validated_ip)
                    )
                    if not existing_bl.scalars().first():
                        session.add(
                            FirewallBlacklist(
                                ip_address=validated_ip,
                                reason=f"Tự động chặn bởi WAF Middleware (Mẫu: {matched_sig})",
                                added_at=datetime.now(timezone.utc),
                            )
                        )
                    await session.commit()

                return JSONResponse(
                    status_code=403,
                    content={
                        "detail": f"WAF phát hiện vi phạm ({matched_sig})! Địa chỉ IP {validated_ip} đã bị cô lập tự động.",
                        "isolation": iso_res,
                    },
                )
        except Exception as mw_err:
            logger.debug("Bỏ qua kiểm tra middleware cho IP %s: %s", client_ip, mw_err)

    return await call_next(request)


async def seed_initial_mysql_data():
    """Khởi tạo và bổ sung dữ liệu mẫu chuẩn UTF-8 cho toàn bộ 22 bảng trong MySQL 8.0."""
    async with async_session() as session:
        # 1. Seed 8 tài khoản chuẩn đa vai trò (admin, analyst, viewer, 5 khách hàng doanh nghiệp/cá nhân)
        seed_users = [
            ("admin", "admin@secops.edu.vn", "Đặng Ngọc Phát", "admin", "admin123"),
            ("dev_sec", "dev@secops.edu.vn", "Trần Minh Quân", "analyst", "dev123"),
            ("viewer", "audit@secops.edu.vn", "Lê Thị Thu Hà", "viewer", "viewer123"),
            ("khachhang_an", "an.nguyen@cloudviet.vn", "Nguyễn Văn An", "customer", "client123"),
            ("minhthu_corp", "thu.pham@technova.vn", "Phạm Minh Thư (TechNova)", "customer", "client123"),
            ("hoangnam_it", "nam.vo@saigonlog.vn", "Võ Hoàng Nam (SaigonLog)", "customer", "client123"),
            ("lananh_dev", "lananh@vinapay.vn", "Trần Lan Anh (VinaPay)", "customer", "client123"),
            ("vip_corp", "cto@saoviet-finance.vn", "Tập đoàn Tài chính Sao Việt (VIP)", "customer", "vip123"),
        ]
        user_map = {}
        for uname, email, fname, role, pwd in seed_users:
            res = await session.execute(select(User).where(User.username == uname))
            u = res.scalars().first()
            if not u:
                u = User(
                    username=uname,
                    email=email,
                    full_name=fname,
                    role=role,
                    hashed_password=hash_password(pwd),
                    is_active=True,
                    status=UserStatus.active,
                )
                session.add(u)
                await session.flush()
            user_map[uname] = u
        await session.commit()

        # 2. Seed Hosts, Ports, Endpoints, Domains, Alerts, Tickets nếu chưa có
        host_res = await session.execute(select(Host).order_by(Host.id.asc()))
        existing_hosts = host_res.scalars().all()
        if not existing_hosts:
            h1 = Host(hostname="prod-api-gateway-01", ip_address="192.168.10.10", mac_address="00:1a:2b:3c:4d:5e")
            h2 = Host(hostname="prod-mysql-db-01", ip_address="192.168.10.20", mac_address="00:1a:2b:3c:4d:5f")
            h3 = Host(hostname="client-web-portal-01", ip_address="10.10.0.15", mac_address="aa:bb:cc:dd:ee:01")
            session.add_all([h1, h2, h3])
            await session.flush()
            existing_hosts = [h1, h2, h3]

            session.add_all([
                ServicePort(port_number=443, protocol=ServiceProtocol.tcp, service_name="nginx-https", host_id=h1.id),
                ServicePort(port_number=8000, protocol=ServiceProtocol.tcp, service_name="fastapi-soc-backend", host_id=h1.id),
                ServicePort(port_number=3306, protocol=ServiceProtocol.tcp, service_name="mysql-8.0", host_id=h2.id),
                ServicePort(port_number=3000, protocol=ServiceProtocol.tcp, service_name="client-web-portal", host_id=h3.id),
                ApiEndpoint(path="/api/v1/assets/hosts", method=HttpMethod.GET, host_id=h1.id),
                ApiEndpoint(path="/api/v1/security/isolate", method=HttpMethod.POST, host_id=h1.id),
                ApiEndpoint(path="/api/v1/client/products", method=HttpMethod.GET, host_id=h3.id),
                ApiEndpoint(path="/api/v1/client/orders/{order_id}", method=HttpMethod.GET, host_id=h3.id),
            ])

            dom = Domain(name="secops-client.local")
            session.add(dom)
            await session.flush()
            session.add_all([
                Subdomain(name="api.secops-client.local", domain_id=dom.id),
                Subdomain(name="portal.secops-client.local", domain_id=dom.id),
            ])

            session.add_all([
                ThreatIpReputation(ip_address="104.244.76.13", reputation_score=88, threat_types="Tor Exit Node, SSH Brute-Force"),
                ThreatIpReputation(ip_address="185.220.101.7", reputation_score=86, threat_types="Tor Exit Node, Port Scanner"),
                ThreatIpReputation(ip_address="1.2.3.45", reputation_score=92, threat_types="AbuseIPDB High Confidence Bot"),
            ])

            session.add_all([
                SecurityAlert(
                    alert_type="SQL Input Filter Violation",
                    severity=AlertSeverity.critical,
                    description="Phát hiện chuỗi payload bất thường nhắm vào cổng API /api/v1/auth/login",
                    source_ip="1.2.3.45",
                    destination_ip="192.168.10.10",
                    cvss_score="9.8",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    is_resolved=True,
                ),
                SecurityAlert(
                    alert_type="SSH Brute Force (Tor Exit Node)",
                    severity=AlertSeverity.high,
                    description="Phát hiện hơn 150 lần đăng nhập thất bại liên tiếp từ mạng Tor Exit Node",
                    source_ip="104.244.76.13",
                    destination_ip="192.168.10.20",
                    cvss_score="8.1",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    is_resolved=True,
                ),
            ])

            inc = Incident(
                title="Rà soát lộ tệp cấu hình .env & phân quyền IDOR trên Web Client",
                description="Khởi tạo phiếu kiểm tra an ninh định kỳ cho đội ngũ Dev",
                severity=IncidentSeverity.high,
                status=IncidentStatus.open,
                reported_at=datetime.now(timezone.utc),
            )
            session.add(inc)
            await session.flush()
            session.add_all([
                RemediationTicket(
                    incident_id=inc.id,
                    ticket_id="SEC-1116-ENV1",
                    description="[OWASP A05 | CVSS 9.1] Khóa truy cập công khai tệp /.env và /.git/config trên Web Client",
                    status="open",
                    assigned_to="dev_sec (DevSecOps Team)",
                ),
                RemediationTicket(
                    incident_id=inc.id,
                    ticket_id="SEC-1116-IDOR",
                    description="[OWASP A01 | CVSS 8.1] Bổ sung kiểm tra quyền sở hữu đơn hàng tại /api/v1/client/orders/{id}",
                    status="open",
                    assigned_to="dev_sec (DevSecOps Team)",
                ),
            ])
            await session.commit()

        # 3. Seed IP Allocations (IPAM) nếu bảng đang trống
        ipam_check = await session.execute(select(IpAllocation).limit(1))
        if not ipam_check.scalars().first():
            lease_exp = datetime.now(timezone.utc) + timedelta(days=30)
            session.add_all([
                IpAllocation(ip_address="192.168.10.10", mac_address="00:1a:2b:3c:4d:5e", hostname="prod-api-gateway-01", is_assigned=True, leased_until=lease_exp),
                IpAllocation(ip_address="192.168.10.20", mac_address="00:1a:2b:3c:4d:5f", hostname="prod-mysql-db-01", is_assigned=True, leased_until=lease_exp),
                IpAllocation(ip_address="10.10.0.15", mac_address="aa:bb:cc:dd:ee:01", hostname="client-web-portal-01", is_assigned=True, leased_until=lease_exp),
                IpAllocation(ip_address="192.168.10.50", mac_address=None, hostname=None, is_assigned=False, leased_until=None),
            ])
            await session.commit()

        # 4. Seed Config Files nếu bảng đang trống
        cfg_check = await session.execute(select(ConfigFile).limit(1))
        if not cfg_check.scalars().first() and existing_hosts:
            h1_id = existing_hosts[0].id
            h2_id = existing_hosts[1].id if len(existing_hosts) > 1 else h1_id
            session.add_all([
                ConfigFile(
                    host_id=h1_id,
                    path="/etc/nginx/conf.d/secops-proxy.conf",
                    content="location /api/ {\n  proxy_pass http://backend:8000/api/;\n  proxy_set_header X-Real-IP $remote_addr;\n  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n}",
                ),
                ConfigFile(
                    host_id=h2_id,
                    path="/etc/mysql/conf.d/utf8mb4.cnf",
                    content="[mysqld]\ncharacter-set-server=utf8mb4\ncollation-server=utf8mb4_unicode_ci\nmax_connections=200",
                ),
            ])
            await session.commit()

        # 5. Đồng bộ 8 gói dịch vụ chuẩn cho Cổng Khách hàng (tự động cập nhật bản cũ trên MySQL/Azure)
        seed_products = [
            (
                ("Gói Cloud Server Enterprise NVMe",),
                "Máy chủ Cloud Doanh nghiệp NVMe",
                "Hạ tầng Cloud",
                4500000,
                "4.500.000 VNĐ/tháng",
                "Sẵn sàng",
                "Cung cấp 16 vCPU, 64GB RAM, 500GB SSD NVMe tốc độ cao, 1 IP tĩnh riêng, băng thông không giới hạn, chống DDoS cơ bản và cam kết Uptime 99.99%.",
            ),
            (
                ("Chứng chỉ bảo mật SSL/TLS Wildcard Pro",),
                "Chứng chỉ Bảo mật SSL/TLS Wildcard",
                "Chứng chỉ Bảo mật",
                2800000,
                "2.800.000 VNĐ/năm",
                "Sẵn sàng",
                "Cấp phát chứng chỉ HTTPS mã hóa 256-bit cho 1 tên miền chính và không giới hạn tên miền phụ (*.domain.vn), hỗ trợ cài đặt miễn phí và tự động gia hạn.",
            ),
            (
                ("Thiết bị Tường lửa Cứng Next-Gen Firewall",),
                "Thiết bị Tường lửa Thế hệ mới (NGFW)",
                "Thiết bị Mạng",
                38000000,
                "38.000.000 VNĐ",
                "Còn 5 thiết bị",
                "Bàn giao thiết bị tường lửa vật lý băng thông 10Gbps tích hợp lọc gói tin sâu, ngăn chặn xâm nhập IPS/IDS, VPN cho 200 nhân sự và bảo hành tận nơi 36 tháng.",
            ),
            (
                ("Dịch vụ Sao lưu Khôi phục Thảm họa (DR Backup)",),
                "Dịch vụ Sao lưu & Khôi phục Dữ liệu (Cloud Backup)",
                "Sao lưu & Phục hồi",
                1900000,
                "1.900.000 VNĐ/tháng",
                "Sẵn sàng",
                "Cung cấp 1TB lưu trữ độc lập, tự động sao lưu CSDL & máy chủ hàng ngày kèm mã kiểm tra toàn vẹn SHA-256, lưu giữ 30 bản gần nhất và phục hồi sự cố trong 15 phút.",
            ),
            (
                ("Gói Cloud WAF & Chống DDoS L7 Enterprise",),
                "Tường lửa Ứng dụng Web (WAF) & Chống DDoS",
                "Bảo mật Web",
                3200000,
                "3.200.000 VNĐ/tháng",
                "Sẵn sàng",
                "Bảo vệ tối đa 5 Website/API khỏi SQL Injection, XSS, bot tấn công DDoS tầng ứng dụng và hỗ trợ bật Vá ảo (Virtual Patching) khóa lỗ hổng trong 5 phút.",
            ),
            (
                ("Dịch vụ Giám sát SOC 24/7 & Cảnh báo SIEM",),
                "Dịch vụ Giám sát An ninh SOC 24/7",
                "Vận hành SOC",
                6500000,
                "6.500.000 VNĐ/tháng",
                "Sẵn sàng",
                "Kỹ sư an ninh theo dõi hệ thống 24/7 cho tối đa 20 máy chủ, cảnh báo tức thời theo thang điểm CVSS v3.1, tự động cô lập IP tấn công và gửi báo cáo sự cố hàng tháng.",
            ),
            (
                ("Máy chủ Cơ sở Dữ liệu MySQL HA Cluster",),
                "Cụm Cơ sở Dữ liệu MySQL Dự phòng (HA)",
                "Cơ sở Dữ liệu",
                5200000,
                "5.200.000 VNĐ/tháng",
                "Sẵn sàng",
                "Triển khai cụm 2 máy chủ MySQL 8.0 chạy song song (Chính – Dự phòng), 8 vCPU, 32GB RAM/nút, tự động chuyển mạch khi gặp lỗi, mã hóa kết nối TLS và tối ưu truy vấn.",
            ),
            (
                ("Gói Đánh giá An ninh & Pentest Web/API",),
                "Dịch vụ Kiểm thử & Đánh giá Bảo mật Web/API",
                "Kiểm định Bảo mật",
                12000000,
                "12.000.000 VNĐ/gói",
                "Đặt lịch ngay",
                "Rà soát toàn diện 1 ứng dụng Web/API theo chuẩn OWASP, kiểm thử xâm nhập thủ công, bàn giao báo cáo phân tích lỗ hổng kèm hướng dẫn vá lỗi và kiểm tra lại miễn phí 1 lần.",
            ),
        ]
        product_map = {}
        legacy_to_new_name = {}
        for legacy_names, pname, pcat, pvnd, pdisp, pstock, pdesc in seed_products:
            match_names = [pname, *legacy_names]
            p_res = await session.execute(select(Product).where(Product.name.in_(match_names)))
            prod = p_res.scalars().first()
            if not prod:
                prod = Product(
                    name=pname,
                    category=pcat,
                    price_vnd=pvnd,
                    price_display=pdisp,
                    stock_label=pstock,
                    description=pdesc,
                )
                session.add(prod)
                await session.flush()
            else:
                prod.name = pname
                prod.category = pcat
                prod.price_vnd = pvnd
                prod.price_display = pdisp
                prod.stock_label = pstock
                prod.description = pdesc
            product_map[pname] = prod
            for old_n in legacy_names:
                legacy_to_new_name[old_n] = pname
        await session.commit()

        # 6. Seed bộ đơn hàng chuẩn gắn đúng chủ sở hữu khách hàng trong MySQL (idempotent theo order ID)
        seed_orders = [
            (101, "khachhang_an", "Máy chủ Cloud Doanh nghiệp NVMe", "Nguyễn Văn An", 1, "4.500.000 VNĐ", "Đã thanh toán", "4111-xxxx-xxxx-1234", False),
            (102, "khachhang_an", "Chứng chỉ Bảo mật SSL/TLS Wildcard", "Nguyễn Văn An", 1, "2.800.000 VNĐ", "Đang kích hoạt", "4111-xxxx-xxxx-1234", False),
            (103, "minhthu_corp", "Tường lửa Ứng dụng Web (WAF) & Chống DDoS", "Phạm Minh Thư (TechNova)", 2, "6.400.000 VNĐ", "Đã thanh toán", "4242-xxxx-xxxx-5678", False),
            (104, "hoangnam_it", "Cụm Cơ sở Dữ liệu MySQL Dự phòng (HA)", "Võ Hoàng Nam (SaigonLog)", 1, "5.200.000 VNĐ", "Đã xác nhận", "5105-xxxx-xxxx-8812", False),
            (105, "lananh_dev", "Dịch vụ Sao lưu & Khôi phục Dữ liệu (Cloud Backup)", "Trần Lan Anh (VinaPay)", 1, "1.900.000 VNĐ", "Đã thanh toán", "4012-xxxx-xxxx-3349", False),
            (999, "vip_corp", "Thiết bị Tường lửa Thế hệ mới (NGFW)", "[MẬT] Tập đoàn Tài chính Sao Việt (Khách hàng VIP)", 1, "480.000.000 VNĐ", "Đang vận hành (Dữ liệu hạn chế)", "5500-xxxx-xxxx-9999 | REF=VIP-CONTRACT-2026", True),
        ]
        for oid, owner_key, prod_name, cname, qty, total_disp, ostatus, card, is_sens in seed_orders:
            o_res = await session.execute(select(Order).where(Order.id == oid))
            existing_ord = o_res.scalars().first()
            if not existing_ord:
                owner = user_map.get(owner_key)
                prod = product_map.get(prod_name)
                session.add(
                    Order(
                        id=oid,
                        user_id=owner.id if owner else None,
                        product_id=prod.id if prod else None,
                        customer_name=cname,
                        product_name=prod.name if prod else prod_name,
                        quantity=qty,
                        total_display=total_disp,
                        status=ostatus,
                        card_masked=card,
                        is_sensitive=is_sens,
                    )
                )
            elif existing_ord.product_name in legacy_to_new_name:
                existing_ord.product_name = legacy_to_new_name[existing_ord.product_name]
        await session.commit()

        # 7. Ghi nhận 1 bản ghi AuditLog khởi tạo nếu bảng đang trống
        audit_check = await session.execute(select(AuditLog).limit(1))
        if not audit_check.scalars().first():
            admin_u = user_map.get("admin")
            session.add(
                AuditLog(
                    user_id=admin_u.id if admin_u else None,
                    action=AuditAction.create,
                    table_name="system_init",
                    record_id=1,
                    changes='{"event": "database_schema_v2_initialized", "tables": 22}',
                    timestamp=datetime.now(timezone.utc),
                )
            )
            await session.commit()


@app.on_event("startup")
async def on_startup():
    """Khởi động ứng dụng: Kết nối MySQL 8.0, đồng bộ toàn bộ 22 bảng và nạp dữ liệu mẫu."""
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await seed_initial_mysql_data()
        logger.info("Đã kết nối cơ sở dữ liệu MySQL 8.0 và đồng bộ 22 bảng thành công.")
    except Exception as exc:
        logger.error("Không thể kết nối tới cơ sở dữ liệu khi khởi động: %s", exc)


app.include_router(auth.router, prefix="/api/v1")
app.include_router(assets.router, prefix="/api/v1")
app.include_router(security.router, prefix="/api/v1")
app.include_router(scanner.router, prefix="/api/v1")
app.include_router(client_portal.router, prefix="/api/v1")
app.include_router(dr.router, prefix="/api/v1")


@app.get("/")
async def root():
    """Endpoint kiểm tra trạng thái hoạt động (Health Check) của dịch vụ Backend."""
    return {
        "status": "online",
        "version": "2.0.0",
        "database": "MySQL 8.0 (22 tables)",
        "message": "IT Security Asset Management & Automated Incident Isolation API",
        "docs_url": "/docs",
    }
