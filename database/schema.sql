-- ==============================================================================
-- LƯỢC ĐỒ CƠ SỞ DỮ LIỆU POSTGRESQL (SCHEMA & OPTIMIZATION)
-- Hệ thống Quản lý Tài sản An ninh CNTT & Cô lập Sự cố Tự động
-- ==============================================================================

-- 1. Khởi tạo các kiểu dữ liệu liệt kê (ENUM Types)
DO $$ BEGIN
    CREATE TYPE userstatus AS ENUM ('active', 'inactive');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE serviceprotocol AS ENUM ('tcp', 'udp');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE httpmethod AS ENUM ('GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE snapshottype AS ENUM ('full', 'incremental');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE restorestatus AS ENUM ('pending', 'in_progress', 'success', 'failed');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE auditaction AS ENUM ('create', 'update', 'delete');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE incidentstatus AS ENUM ('open', 'investigating', 'resolved', 'closed');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE incidentseverity AS ENUM ('low', 'medium', 'high', 'critical');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE alertseverity AS ENUM ('low', 'medium', 'high', 'critical');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
    CREATE TYPE actionenum AS ENUM ('allow', 'deny');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- 2. Hàm Trigger tự động cập nhật cột updated_at khi bản ghi thay đổi
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ==============================================================================
-- 3. NHÓM BẢNG QUẢN LÝ TÀI SẢN SỐ (ASSET MANAGEMENT TABLES)
-- ==============================================================================

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    hashed_password VARCHAR(255) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    status userstatus NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hosts (
    id SERIAL PRIMARY KEY,
    hostname VARCHAR(255) NOT NULL UNIQUE,
    ip_address INET UNIQUE,
    mac_address VARCHAR(17),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS domains (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS subdomains (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_subdomains_name_domain UNIQUE (name, domain_id)
);

CREATE TABLE IF NOT EXISTS ip_allocations (
    id SERIAL PRIMARY KEY,
    ip_address INET NOT NULL UNIQUE,
    mac_address VARCHAR(17),
    hostname VARCHAR(255),
    is_assigned BOOLEAN NOT NULL DEFAULT FALSE,
    leased_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS service_ports (
    id SERIAL PRIMARY KEY,
    port_number INTEGER NOT NULL CHECK (port_number BETWEEN 1 AND 65535),
    protocol serviceprotocol NOT NULL,
    service_name VARCHAR(100),
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_service_ports_host_port_proto UNIQUE (host_id, port_number, protocol)
);

CREATE TABLE IF NOT EXISTS api_endpoints (
    id SERIAL PRIMARY KEY,
    path VARCHAR(255) NOT NULL,
    method httpmethod NOT NULL,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_api_endpoints_host_path_method UNIQUE (host_id, path, method)
);

CREATE TABLE IF NOT EXISTS config_files (
    id SERIAL PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    path VARCHAR(255) NOT NULL,
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_config_files_host_path UNIQUE (host_id, path)
);

-- ==============================================================================
-- 4. NHÓM BẢNG GIÁM SÁT AN NINH & CÔ LẬP SỰ CỐ (SECURITY & INCIDENT TABLES)
-- ==============================================================================

CREATE TABLE IF NOT EXISTS access_logs (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_ip INET,
    destination_ip INET,
    port INTEGER,
    protocol VARCHAR(10),
    action actionenum,
    message TEXT
);

CREATE TABLE IF NOT EXISTS threat_ip_reputation (
    id SERIAL PRIMARY KEY,
    ip_address INET NOT NULL UNIQUE,
    reputation_score INTEGER NOT NULL CHECK (reputation_score BETWEEN -100 AND 100),
    threat_types VARCHAR(255) NOT NULL,
    last_updated TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_alerts (
    id SERIAL PRIMARY KEY,
    alert_type VARCHAR(100) NOT NULL,
    severity alertseverity NOT NULL,
    description TEXT NOT NULL,
    source_ip INET,
    destination_ip INET,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_resolved BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS firewall_blacklist (
    id SERIAL PRIMARY KEY,
    ip_address INET NOT NULL,
    reason TEXT NOT NULL,
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incidents (
    id SERIAL PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    description TEXT NOT NULL,
    severity incidentseverity NOT NULL,
    status incidentstatus NOT NULL DEFAULT 'open',
    reported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS virtual_patch_rules (
    id SERIAL PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    rule_description TEXT NOT NULL,
    applies_to VARCHAR(50) NOT NULL,
    target VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS remediation_tickets (
    id SERIAL PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    ticket_id VARCHAR(100) NOT NULL UNIQUE,
    description TEXT NOT NULL,
    status VARCHAR(50) NOT NULL,
    assigned_to VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ==============================================================================
-- 5. NHÓM BẢNG KHÔI PHỤC THẢM HỌA & KIỂM TOÁN (DR & AUDIT TABLES)
-- ==============================================================================

CREATE TABLE IF NOT EXISTS backup_snapshots (
    id SERIAL PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    snapshot_name VARCHAR(255) NOT NULL,
    snapshot_type snapshottype NOT NULL,
    location VARCHAR(255) NOT NULL,
    size_bytes BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    verified_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS restore_operations (
    id SERIAL PRIMARY KEY,
    backup_snapshot_id INTEGER NOT NULL REFERENCES backup_snapshots(id) ON DELETE CASCADE,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    status restorestatus NOT NULL DEFAULT 'pending',
    start_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    end_time TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    action auditaction NOT NULL,
    table_name VARCHAR(100) NOT NULL,
    record_id INTEGER NOT NULL,
    changes TEXT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ==============================================================================
-- 6. TỐI ƯU HÓA TRUY VẤN BẰNG CHỈ MỤC (INDEXES ON IP, MAC, TIMESTAMPS, FOREIGN KEYS)
-- ==============================================================================

-- Chỉ mục trên bảng hosts (IP, MAC, thời gian tạo)
CREATE INDEX IF NOT EXISTS ix_hosts_ip_address ON hosts (ip_address);
CREATE INDEX IF NOT EXISTS ix_hosts_mac_address ON hosts (mac_address);
CREATE INDEX IF NOT EXISTS ix_hosts_created_at ON hosts (created_at DESC);
CREATE INDEX IF NOT EXISTS ix_hosts_ip_mac ON hosts (ip_address, mac_address);

-- Chỉ mục trên bảng ip_allocations
CREATE INDEX IF NOT EXISTS ix_ip_allocations_ip_address ON ip_allocations (ip_address);
CREATE INDEX IF NOT EXISTS ix_ip_allocations_mac_address ON ip_allocations (mac_address);
CREATE INDEX IF NOT EXISTS ix_ip_allocations_mac_assigned ON ip_allocations (mac_address, is_assigned);

-- Chỉ mục trên bảng service_ports & api_endpoints
CREATE INDEX IF NOT EXISTS ix_service_ports_host_id ON service_ports (host_id);
CREATE INDEX IF NOT EXISTS ix_service_ports_port_proto ON service_ports (port_number, protocol);
CREATE INDEX IF NOT EXISTS ix_api_endpoints_host_id ON api_endpoints (host_id);
CREATE INDEX IF NOT EXISTS ix_api_endpoints_method_path ON api_endpoints (method, path);

-- Chỉ mục trên bảng access_logs (tối ưu truy vấn theo IP nguồn/đích và dấu thời gian)
CREATE INDEX IF NOT EXISTS ix_access_logs_timestamp ON access_logs (timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_access_logs_source_ip ON access_logs (source_ip);
CREATE INDEX IF NOT EXISTS ix_access_logs_destination_ip ON access_logs (destination_ip);
CREATE INDEX IF NOT EXISTS ix_access_logs_src_dst_time ON access_logs (source_ip, destination_ip, timestamp DESC);

-- Chỉ mục trên bảng threat_ip_reputation
CREATE INDEX IF NOT EXISTS ix_threat_ip_reputation_ip ON threat_ip_reputation (ip_address);
CREATE INDEX IF NOT EXISTS ix_threat_ip_score_updated ON threat_ip_reputation (reputation_score, last_updated DESC);

-- Chỉ mục trên bảng security_alerts (tối ưu hiển thị Dashboard & lọc cảnh báo theo IP/mức độ)
CREATE INDEX IF NOT EXISTS ix_security_alerts_source_ip ON security_alerts (source_ip);
CREATE INDEX IF NOT EXISTS ix_security_alerts_destination_ip ON security_alerts (destination_ip);
CREATE INDEX IF NOT EXISTS ix_security_alerts_created_at ON security_alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS ix_security_alerts_severity_created ON security_alerts (severity, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_security_alerts_src_dst_ip ON security_alerts (source_ip, destination_ip);

-- Chỉ mục trên bảng firewall_blacklist
CREATE INDEX IF NOT EXISTS ix_firewall_blacklist_ip_address ON firewall_blacklist (ip_address);
CREATE INDEX IF NOT EXISTS ix_firewall_blacklist_added_at ON firewall_blacklist (added_at DESC);
CREATE INDEX IF NOT EXISTS ix_firewall_blacklist_ip_expires ON firewall_blacklist (ip_address, expires_at);

-- Chỉ mục trên bảng incidents, backup_snapshots, restore_operations, audit_logs
CREATE INDEX IF NOT EXISTS ix_incidents_status_severity ON incidents (status, severity);
CREATE INDEX IF NOT EXISTS ix_backup_snapshots_host_created ON backup_snapshots (host_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_restore_operations_host_status ON restore_operations (host_id, status);
CREATE INDEX IF NOT EXISTS ix_audit_logs_table_record_time ON audit_logs (table_name, record_id, timestamp DESC);

-- ==============================================================================
-- 7. DỮ LIỆU MẪU KHỞI TẠO (SEED DATA) PHỤC VỤ DEMO BẢO VỆ ĐỒ ÁN
-- ==============================================================================

INSERT INTO hosts (hostname, ip_address, mac_address)
VALUES
    ('prod-api-gateway-01', '192.168.10.10', '00:1a:2b:3c:4d:5e'),
    ('prod-db-cluster-01', '192.168.10.20', '00:1a:2b:3c:4d:5f'),
    ('dmz-web-frontend-01', '10.10.0.15', 'aa:bb:cc:dd:ee:01')
ON CONFLICT (hostname) DO NOTHING;

INSERT INTO service_ports (port_number, protocol, service_name, host_id)
SELECT 443, 'tcp', 'nginx-https', id FROM hosts WHERE hostname = 'prod-api-gateway-01'
ON CONFLICT DO NOTHING;

INSERT INTO service_ports (port_number, protocol, service_name, host_id)
SELECT 8000, 'tcp', 'fastapi-backend', id FROM hosts WHERE hostname = 'prod-api-gateway-01'
ON CONFLICT DO NOTHING;

INSERT INTO service_ports (port_number, protocol, service_name, host_id)
SELECT 5432, 'tcp', 'postgresql', id FROM hosts WHERE hostname = 'prod-db-cluster-01'
ON CONFLICT DO NOTHING;

INSERT INTO api_endpoints (path, method, host_id)
SELECT '/api/v1/assets/hosts', 'GET', id FROM hosts WHERE hostname = 'prod-api-gateway-01'
ON CONFLICT DO NOTHING;

INSERT INTO api_endpoints (path, method, host_id)
SELECT '/api/v1/security/isolate', 'POST', id FROM hosts WHERE hostname = 'prod-api-gateway-01'
ON CONFLICT DO NOTHING;

INSERT INTO security_alerts (alert_type, severity, description, source_ip, destination_ip, timestamp, is_resolved)
VALUES
    ('SQL Injection Attempt', 'critical', 'Phát hiện chuỗi payload SQLi tấn công vào cổng API /api/v1/login', '1.2.3.45', '192.168.10.10', NOW() - INTERVAL '15 minutes', FALSE),
    ('SSH Brute Force', 'high', 'Phát hiện hơn 150 lần đăng nhập SSH thất bại liên tiếp từ mạng Tor Exit Node', '104.244.76.13', '192.168.10.20', NOW() - INTERVAL '30 minutes', FALSE),
    ('Port Scanning Detected', 'medium', 'Phát hiện hành vi quét cổng SYN Stealth Scan trên dải mạng DMZ', '185.220.101.7', '10.10.0.15', NOW() - INTERVAL '1 hour', FALSE);

INSERT INTO backup_snapshots (host_id, snapshot_name, snapshot_type, location, size_bytes, verified_at)
SELECT id, 'snap-prod-api-20261022-full', 'full', '/var/backups/snapshots/prod-api-full.tar.gz', 1073741824, NOW()
FROM hosts WHERE hostname = 'prod-api-gateway-01';
