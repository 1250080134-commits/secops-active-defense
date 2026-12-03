from sqlalchemy import (
    Column,
    Integer,
    BigInteger,
    String,
    DateTime,
    Boolean,
    Text,
    ForeignKey,
    Enum,
    Index,
    UniqueConstraint,
)
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
import enum

# Kiểu lưu trữ địa chỉ IPv4 / IPv6 tương thích đa hệ quản trị (MySQL 8.0, MariaDB, PostgreSQL)
IPAddressType = String(45)

from app.core.database import Base


# ==============================================================================
# ĐỊNH NGHĨA CÁC KIỂU LIỆT KÊ (ENUMS) CHO TRẠNG THÁI VÀ PHÂN LOẠI TRONG HỆ THỐNG
# ==============================================================================

class UserStatus(str, enum.Enum):
    """Trạng thái hoạt động của tài khoản người dùng quản trị."""
    active = "active"
    inactive = "inactive"


class ProtocolEnum(str, enum.Enum):
    """Giao thức truyền tải tầng mạng/giao vận."""
    tcp = "tcp"
    udp = "udp"


class HttpMethod(str, enum.Enum):
    """Các phương thức HTTP tiêu chuẩn của API Endpoint."""
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class ServiceProtocol(str, enum.Enum):
    """Giao thức của cổng dịch vụ mạng mở trên máy chủ."""
    tcp = "tcp"
    udp = "udp"


class SnapshotType(str, enum.Enum):
    """Loại bản sao lưu dữ liệu: Toàn phần (full) hoặc Gia tăng (incremental)."""
    full = "full"
    incremental = "incremental"


class RestoreStatus(str, enum.Enum):
    """Trạng thái tiến trình khôi phục sau thảm họa (Disaster Recovery)."""
    pending = "pending"
    in_progress = "in_progress"
    success = "success"
    failed = "failed"


class AuditAction(str, enum.Enum):
    """Loại hành động thay đổi dữ liệu trong nhật ký kiểm toán."""
    create = "create"
    update = "update"
    delete = "delete"


class IncidentStatus(str, enum.Enum):
    """Trạng thái xử lý sự cố an ninh mạng."""
    open = "open"
    investigating = "investigating"
    resolved = "resolved"
    closed = "closed"


class IncidentSeverity(str, enum.Enum):
    """Mức độ nghiêm trọng của sự cố an ninh."""
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class AlertSeverity(str, enum.Enum):
    """Mức độ nghiêm trọng của cảnh báo bảo mật thời gian thực."""
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ActionEnum(str, enum.Enum):
    """Hành động xử lý gói tin của tường lửa: Cho phép (allow) hoặc Chặn (deny)."""
    allow = "allow"
    deny = "deny"


class ThreatType(str, enum.Enum):
    """Phân loại mối đe dọa an ninh mạng."""
    malware = "malware"
    phishing = "phishing"
    botnet = "botnet"
    spam = "spam"
    ransomware = "ransomware"


# ==============================================================================
# NHÓM MÔ HÌNH QUẢN LÝ TÀI SẢN SỐ (ASSET MANAGEMENT MODELS)
# ==============================================================================

class User(Base):
    """Bảng lưu trữ thông tin tài khoản quản trị viên, kỹ sư DevSecOps và người xem báo cáo."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    full_name = Column(String(100), nullable=True)
    role = Column(String(20), default="admin", index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True, index=True, nullable=False)
    status = Column(Enum(UserStatus), default=UserStatus.active, index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    # Quan hệ với nhật ký kiểm toán và đơn hàng khách hàng (Client Portal)
    audit_logs = relationship("AuditLog", back_populates="user", passive_deletes=True)
    orders = relationship("Order", back_populates="user", passive_deletes=True)


class Host(Base):
    """
    Bảng lưu trữ danh sách máy chủ và thiết bị mạng trong hạ tầng.
    Sử dụng VARCHAR(45) tương thích chuẩn IPv4/IPv6 trên MySQL/MariaDB và đánh chỉ mục (Index)
    trên IP, MAC, thời gian tạo để tăng tốc độ truy vấn tìm kiếm tài sản.
    """
    __tablename__ = "hosts"
    __table_args__ = (
        Index("ix_hosts_ip_mac", "ip_address", "mac_address"),
    )

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String(255), unique=True, index=True, nullable=False)
    ip_address = Column(IPAddressType, unique=True, index=True, nullable=True)
    mac_address = Column(String(17), index=True, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    # Quan hệ một-nhiều với tự động xóa dây chuyền (Cascade Delete) khi máy chủ bị xóa
    ports = relationship(
        "ServicePort",
        back_populates="host",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    endpoints = relationship(
        "ApiEndpoint",
        back_populates="host",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    config_files = relationship(
        "ConfigFile",
        back_populates="host",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    backup_snapshots = relationship(
        "BackupSnapshot",
        back_populates="host",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    restore_operations = relationship(
        "RestoreOperation",
        back_populates="host",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Domain(Base):
    """Bảng quản lý danh sách tên miền chính của tổ chức."""
    __tablename__ = "domains"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    subdomains = relationship(
        "Subdomain",
        back_populates="domain",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Subdomain(Base):
    """Bảng quản lý tên miền phụ (Subdomain) gắn với tên miền chính."""
    __tablename__ = "subdomains"
    __table_args__ = (
        UniqueConstraint("name", "domain_id", name="uq_subdomains_name_domain"),
    )

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), index=True, nullable=False)
    domain_id = Column(
        Integer,
        ForeignKey("domains.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    domain = relationship("Domain", back_populates="subdomains")


class IpAllocation(Base):
    """Bảng quản lý cấp phát địa chỉ IP (IPAM/DHCP Lease) trong mạng nội bộ."""
    __tablename__ = "ip_allocations"
    __table_args__ = (
        Index("ix_ip_allocations_mac_assigned", "mac_address", "is_assigned"),
    )

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(IPAddressType, unique=True, index=True, nullable=False)
    mac_address = Column(String(17), index=True, nullable=True)
    hostname = Column(String(255), index=True, nullable=True)
    is_assigned = Column(Boolean, default=False, index=True, nullable=False)
    leased_until = Column(DateTime(timezone=True), index=True, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class ServicePort(Base):
    """Bảng lưu trữ các cổng dịch vụ (TCP/UDP) đang mở trên từng máy chủ."""
    __tablename__ = "service_ports"
    __table_args__ = (
        UniqueConstraint("host_id", "port_number", "protocol", name="uq_service_ports_host_port_proto"),
        Index("ix_service_ports_port_proto", "port_number", "protocol"),
    )

    id = Column(Integer, primary_key=True, index=True)
    port_number = Column(Integer, index=True, nullable=False)
    protocol = Column(Enum(ServiceProtocol), nullable=False)
    service_name = Column(String(100), index=True, nullable=True)
    host_id = Column(
        Integer,
        ForeignKey("hosts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    host = relationship("Host", back_populates="ports")


class ApiEndpoint(Base):
    """Bảng lưu trữ danh mục API Endpoint thuộc từng máy chủ ứng dụng."""
    __tablename__ = "api_endpoints"
    __table_args__ = (
        UniqueConstraint("host_id", "path", "method", name="uq_api_endpoints_host_path_method"),
        Index("ix_api_endpoints_method_path", "method", "path"),
    )

    id = Column(Integer, primary_key=True, index=True)
    path = Column(String(255), index=True, nullable=False)
    method = Column(Enum(HttpMethod), index=True, nullable=False)
    host_id = Column(
        Integer,
        ForeignKey("hosts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    host = relationship("Host", back_populates="endpoints")


class ConfigFile(Base):
    """Bảng lưu trữ tệp cấu hình quan trọng của máy chủ phục vụ kiểm tra toàn vẹn."""
    __tablename__ = "config_files"
    __table_args__ = (
        UniqueConstraint("host_id", "path", name="uq_config_files_host_path"),
    )

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(
        Integer,
        ForeignKey("hosts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    path = Column(String(255), index=True, nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    host = relationship("Host", back_populates="config_files")


# ==============================================================================
# NHÓM MÔ HÌNH GIÁM SÁT AN NINH & TÌNH BÁO MỐI ĐE DỌA (SECURITY MODELS)
# ==============================================================================

class AccessLog(Base):
    """
    Bảng lưu trữ nhật ký truy cập mạng (Access Logs).
    Đánh chỉ mục kết hợp trên (source_ip, destination_ip, timestamp) để tối ưu truy vấn điều tra số.
    """
    __tablename__ = "access_logs"
    __table_args__ = (
        Index("ix_access_logs_src_dst_time", "source_ip", "destination_ip", "timestamp"),
    )

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    source_ip = Column(IPAddressType, index=True, nullable=True)
    destination_ip = Column(IPAddressType, index=True, nullable=True)
    port = Column(Integer, index=True, nullable=True)
    protocol = Column(String(10), nullable=True)
    action = Column(Enum(ActionEnum), index=True, nullable=True)
    message = Column(Text, nullable=True)


class ThreatIpReputation(Base):
    """Bảng lưu trữ điểm uy tín và phân loại mối đe dọa của các địa chỉ IP (Threat Intelligence)."""
    __tablename__ = "threat_ip_reputation"
    __table_args__ = (
        Index("ix_threat_ip_score_updated", "reputation_score", "last_updated"),
    )

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(IPAddressType, unique=True, index=True, nullable=False)
    reputation_score = Column(Integer, index=True, nullable=False)
    threat_types = Column(String(255), nullable=False)
    last_updated = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        index=True,
        nullable=False,
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)


class SecurityAlert(Base):
    """
    Bảng lưu trữ các cảnh báo bảo mật phát sinh khi phát hiện hành vi xâm nhập bất thường.
    Đánh chỉ mục trên source_ip, destination_ip, severity, timestamp và created_at.
    Hỗ trợ lưu điểm số và vector chuẩn CVSS v3.1 phục vụ xuất báo cáo an ninh.
    """
    __tablename__ = "security_alerts"
    __table_args__ = (
        Index("ix_security_alerts_severity_created", "severity", "created_at"),
        Index("ix_security_alerts_src_dst_ip", "source_ip", "destination_ip"),
    )

    id = Column(Integer, primary_key=True, index=True)
    alert_type = Column(String(100), index=True, nullable=False)
    severity = Column(Enum(AlertSeverity), index=True, nullable=False)
    description = Column(Text, nullable=False)
    source_ip = Column(IPAddressType, index=True, nullable=True)
    destination_ip = Column(IPAddressType, index=True, nullable=True)
    cvss_score = Column(String(10), nullable=True)
    cvss_vector = Column(String(120), nullable=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    is_resolved = Column(Boolean, default=False, index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class FirewallBlacklist(Base):
    """Bảng lưu trữ danh sách các địa chỉ IP đã bị chặn trên tường lửa hệ thống."""
    __tablename__ = "firewall_blacklist"
    __table_args__ = (
        Index("ix_firewall_blacklist_ip_expires", "ip_address", "expires_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(IPAddressType, index=True, nullable=False)
    reason = Column(Text, nullable=False)
    added_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), index=True, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


# ==============================================================================
# NHÓM MÔ HÌNH QUẢN LÝ SỰ CỐ & VÁ LỖ HỔNG ẢO (INCIDENT & VIRTUAL PATCHING MODELS)
# ==============================================================================

class Incident(Base):
    """Bảng quản lý hồ sơ sự cố an ninh mạng."""
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status_severity", "status", "severity"),
    )

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255), index=True, nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(Enum(IncidentSeverity), index=True, nullable=False)
    status = Column(Enum(IncidentStatus), default=IncidentStatus.open, index=True, nullable=False)
    reported_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    resolved_at = Column(DateTime(timezone=True), index=True, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    virtual_patch_rules = relationship(
        "VirtualPatchRule",
        back_populates="incident",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    remediation_tickets = relationship(
        "RemediationTicket",
        back_populates="incident",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class VirtualPatchRule(Base):
    """Bảng lưu trữ các quy tắc vá ảo (Virtual Patching) áp dụng cho sự cố đang mở."""
    __tablename__ = "virtual_patch_rules"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    rule_description = Column(Text, nullable=False)
    applies_to = Column(String(50), index=True, nullable=False)
    target = Column(String(255), index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    incident = relationship("Incident", back_populates="virtual_patch_rules")


class RemediationTicket(Base):
    """Bảng lưu trữ phiếu yêu cầu khắc phục lỗ hổng liên kết với sự cố."""
    __tablename__ = "remediation_tickets"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    ticket_id = Column(String(100), unique=True, index=True, nullable=False)
    description = Column(Text, nullable=False)
    status = Column(String(50), index=True, nullable=False)
    assigned_to = Column(String(255), index=True, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    incident = relationship("Incident", back_populates="remediation_tickets")


# ==============================================================================
# NHÓM MÔ HÌNH KHÔI PHỤC THẢM HỌA & KIỂM TOÁN (DISASTER RECOVERY & AUDIT MODELS)
# ==============================================================================

class BackupSnapshot(Base):
    """Bảng lưu trữ thông tin các bản sao lưu (Backup Snapshots) của máy chủ."""
    __tablename__ = "backup_snapshots"
    __table_args__ = (
        Index("ix_backup_snapshots_host_created", "host_id", "created_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(
        Integer,
        ForeignKey("hosts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    snapshot_name = Column(String(255), index=True, nullable=False)
    snapshot_type = Column(Enum(SnapshotType), index=True, nullable=False)
    location = Column(String(255), nullable=False)
    size_bytes = Column(BigInteger, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    host = relationship("Host", back_populates="backup_snapshots")
    restore_operations = relationship(
        "RestoreOperation",
        back_populates="backup_snapshot",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class RestoreOperation(Base):
    """Bảng lưu trữ lịch sử và trạng thái các phiên khôi phục dữ liệu (Restore/Rollback)."""
    __tablename__ = "restore_operations"
    __table_args__ = (
        Index("ix_restore_operations_host_status", "host_id", "status"),
    )

    id = Column(Integer, primary_key=True, index=True)
    backup_snapshot_id = Column(
        Integer,
        ForeignKey("backup_snapshots.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    host_id = Column(
        Integer,
        ForeignKey("hosts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    status = Column(Enum(RestoreStatus), default=RestoreStatus.pending, index=True, nullable=False)
    start_time = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    end_time = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    backup_snapshot = relationship("BackupSnapshot", back_populates="restore_operations")
    host = relationship("Host", back_populates="restore_operations")


class AuditLog(Base):
    """
    Bảng lưu trữ nhật ký kiểm toán hệ thống.
    Sử dụng ondelete='SET NULL' cho user_id để bảo toàn lịch sử kiểm toán ngay cả khi tài khoản bị xóa.
    """
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_table_record_time", "table_name", "record_id", "timestamp"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    action = Column(Enum(AuditAction), index=True, nullable=False)
    table_name = Column(String(100), index=True, nullable=False)
    record_id = Column(Integer, index=True, nullable=False)
    changes = Column(Text, nullable=False)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    user = relationship("User", back_populates="audit_logs")


class ScanResult(Base):
    """
    Bảng lưu trữ kết quả của Engine Quét Bề Mặt Tấn Công Tự Động (Tuần 4 Đề cương):
    Ghi nhận kết quả do thám Subdomain, dò lộ lọt tệp cấu hình (.env, .git) và kiểm thử phân quyền API (BOLA/IDOR).
    """
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    target_url = Column(String(255), index=True, nullable=False)
    scan_type = Column(String(50), index=True, nullable=False)
    risk_level = Column(String(20), index=True, nullable=False)
    cvss_score = Column(String(10), nullable=True)
    cvss_vector = Column(String(120), nullable=True)
    findings_summary = Column(Text, nullable=False)
    findings_json = Column(Text, nullable=False)
    scanned_by = Column(String(50), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)


# ==============================================================================
# NHÓM MÔ HÌNH NGHIỆP VỤ WEB CLIENT & GIÁM SÁT XÁC THỰC (CLIENT PORTAL & AUTH TELEMETRY)
# ==============================================================================

class Product(Base):
    """Bảng lưu trữ danh mục sản phẩm/dịch vụ Cloud & Bảo mật của Trang Web Client (thay thế dữ liệu tĩnh)."""
    __tablename__ = "products"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), index=True, nullable=False)
    category = Column(String(100), index=True, nullable=False)
    price_vnd = Column(BigInteger, nullable=False, default=0)
    price_display = Column(String(80), nullable=False)
    stock_label = Column(String(80), nullable=False, default="Sẵn sàng")
    description = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    orders = relationship("Order", back_populates="product", passive_deletes=True)


class Order(Base):
    """Bảng lưu trữ đơn hàng thực tế của nhiều khách hàng trên Trang Web Client (phục vụ đa người dùng & kiểm soát BOLA/IDOR)."""
    __tablename__ = "orders"
    __table_args__ = (
        Index("ix_orders_user_created", "user_id", "created_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    product_id = Column(
        Integer,
        ForeignKey("products.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    customer_name = Column(String(150), nullable=False)
    product_name = Column(String(200), nullable=False)
    quantity = Column(Integer, nullable=False, default=1)
    total_display = Column(String(80), nullable=False)
    status = Column(String(80), index=True, nullable=False, default="Đã xác nhận")
    card_masked = Column(String(255), nullable=True)
    is_sensitive = Column(Boolean, default=False, index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    user = relationship("User", back_populates="orders")
    product = relationship("Product", back_populates="orders")


class LoginAttempt(Base):
    """Bảng lưu trữ lịch sử đăng nhập thất bại trong MySQL phục vụ phát hiện Brute Force bền vững đa tiến trình."""
    __tablename__ = "login_attempts"
    __table_args__ = (
        Index("ix_login_attempts_ip_created", "ip_address", "created_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(IPAddressType, index=True, nullable=False)
    username = Column(String(100), index=True, nullable=False)
    endpoint = Column(String(100), nullable=False, default="/api/v1/security/honeypot-login")
    succeeded = Column(Boolean, default=False, index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=False)
