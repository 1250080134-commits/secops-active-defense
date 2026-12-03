from pydantic import BaseModel, Field, validator
from datetime import datetime
from typing import Optional, List, Any
from enum import Enum
import ipaddress
import re


# Hàm kiểm tra tính hợp lệ của địa chỉ IP (hỗ trợ IPv4/IPv6 chuẩn cho MySQL 8.0 / MariaDB)
def validate_ip_address(ip: Any) -> Optional[str]:
    """Xác thực và chuẩn hóa địa chỉ IPv4/IPv6 thành chuỗi ký tự an toàn."""
    if ip is None or ip == "":
        return None
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        raise ValueError(f"Định dạng địa chỉ IP không hợp lệ: {ip}")


# Hàm kiểm tra và chuẩn hóa địa chỉ MAC về dạng chuẩn xx:xx:xx:xx:xx:xx
def validate_mac_address(mac: Optional[str]) -> Optional[str]:
    """Xác thực địa chỉ MAC (hỗ trợ dấu hai chấm, gạch ngang hoặc dấu chấm) và chuẩn hóa."""
    if mac is None or mac == "":
        return None
    normalized = re.sub(r"[:\-.]", "", str(mac).strip()).lower()
    if not re.match(r"^[0-9a-f]{12}$", normalized):
        raise ValueError(f"Định dạng địa chỉ MAC không hợp lệ: {mac}")
    return ":".join([normalized[i : i + 2] for i in range(0, 12, 2)])


# ==============================================================================
# NHÓM SCHEMA NGƯỜI DÙNG (USER SCHEMAS)
# ==============================================================================

class UserBase(BaseModel):
    """Schema cơ sở cho thông tin người dùng hệ thống."""
    username: str = Field(..., min_length=3, max_length=50, description="Tên đăng nhập quản trị viên")
    email: str = Field(..., max_length=255, description="Địa chỉ thư điện tử")
    full_name: Optional[str] = Field(None, max_length=100, description="Họ và tên đầy đủ")
    role: Optional[str] = Field("analyst", max_length=20, description="Vai trò: admin | analyst | viewer")


class UserCreate(UserBase):
    """Schema dữ liệu đầu vào khi tạo mới tài khoản người dùng."""
    password: str = Field(..., min_length=6, description="Mật khẩu tối thiểu 6 ký tự")


class UserUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật thông tin người dùng."""
    username: Optional[str] = Field(None, min_length=3, max_length=50)
    email: Optional[str] = Field(None, max_length=255)
    full_name: Optional[str] = Field(None, max_length=100)
    role: Optional[str] = Field(None, max_length=20)
    password: Optional[str] = Field(None, min_length=6)
    is_active: Optional[bool] = None


class UserResponse(UserBase):
    """Schema dữ liệu trả về thông tin người dùng."""
    id: int
    is_active: bool
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ==============================================================================
# NHÓM SCHEMA MÁY CHỦ & TÀI SẢN MẠNG (HOST & ASSET SCHEMAS)
# ==============================================================================

class HostBase(BaseModel):
    """Schema cơ sở cho máy chủ (Host) trong hạ tầng mạng."""
    hostname: str = Field(..., min_length=1, max_length=255, description="Tên định danh máy chủ (Hostname)")
    ip_address: Optional[str] = Field(None, description="Địa chỉ IPv4 hoặc IPv6 của máy chủ")
    mac_address: Optional[str] = Field(None, max_length=17, description="Địa chỉ vật lý MAC của card mạng")

    @validator("ip_address", pre=True)
    def validate_ip(cls, v):
        return validate_ip_address(v)

    @validator("mac_address", pre=True)
    def validate_mac(cls, v):
        return validate_mac_address(v)


class HostCreate(HostBase):
    """Schema dữ liệu đầu vào khi thêm mới một máy chủ vào hệ thống quản lý tài sản."""


class HostUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật thông tin máy chủ."""
    hostname: Optional[str] = Field(None, min_length=1, max_length=255)
    ip_address: Optional[str] = None
    mac_address: Optional[str] = Field(None, max_length=17)

    @validator("ip_address", pre=True)
    def validate_ip(cls, v):
        return validate_ip_address(v)

    @validator("mac_address", pre=True)
    def validate_mac(cls, v):
        return validate_mac_address(v)


class HostResponse(HostBase):
    """Schema dữ liệu trả về thông tin chi tiết của máy chủ."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ==============================================================================
# NHÓM SCHEMA TÊN MIỀN & TÊN MIỀN PHỤ (DOMAIN & SUBDOMAIN SCHEMAS)
# ==============================================================================

class DomainBase(BaseModel):
    """Schema cơ sở cho tên miền chính."""
    name: str = Field(..., max_length=255, description="Tên miền (ví dụ: example.edu.vn)")


class DomainCreate(DomainBase):
    """Schema dữ liệu đầu vào khi đăng ký tên miền mới."""


class DomainUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật tên miền."""
    name: Optional[str] = Field(None, max_length=255)


class DomainResponse(DomainBase):
    """Schema dữ liệu trả về thông tin tên miền."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class SubdomainBase(BaseModel):
    """Schema cơ sở cho tên miền phụ."""
    name: str = Field(..., max_length=255)
    domain_id: int


class SubdomainCreate(SubdomainBase):
    """Schema dữ liệu đầu vào khi tạo mới tên miền phụ."""


class SubdomainUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật tên miền phụ."""
    name: Optional[str] = Field(None, max_length=255)
    domain_id: Optional[int] = None


class SubdomainResponse(SubdomainBase):
    """Schema dữ liệu trả về thông tin tên miền phụ."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ==============================================================================
# NHÓM SCHEMA CẤP PHÁT IP, CỔNG DỊCH VỤ, API ENDPOINT & TỆP CẤU HÌNH
# ==============================================================================

class IpAllocationBase(BaseModel):
    """Schema cơ sở cho bản ghi cấp phát địa chỉ IP."""
    ip_address: Optional[str] = None
    mac_address: Optional[str] = Field(None, max_length=17)
    hostname: Optional[str] = Field(None, max_length=255)
    is_assigned: Optional[bool] = False
    leased_until: Optional[datetime] = None

    @validator("ip_address", pre=True)
    def validate_ip(cls, v):
        return validate_ip_address(v)

    @validator("mac_address", pre=True)
    def validate_mac(cls, v):
        return validate_mac_address(v)


class IpAllocationCreate(IpAllocationBase):
    """Schema dữ liệu đầu vào khi tạo mới bản ghi cấp phát IP."""


class IpAllocationUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật bản ghi cấp phát IP."""
    ip_address: Optional[str] = None
    mac_address: Optional[str] = Field(None, max_length=17)
    hostname: Optional[str] = Field(None, max_length=255)
    is_assigned: Optional[bool] = None
    leased_until: Optional[datetime] = None

    @validator("ip_address", pre=True)
    def validate_ip(cls, v):
        return validate_ip_address(v)

    @validator("mac_address", pre=True)
    def validate_mac(cls, v):
        return validate_mac_address(v)


class IpAllocationResponse(IpAllocationBase):
    """Schema dữ liệu trả về thông tin cấp phát IP."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class ServiceProtocol(str, Enum):
    """Giao thức cổng dịch vụ mạng."""
    tcp = "tcp"
    udp = "udp"


class ServicePortBase(BaseModel):
    """Schema cơ sở cho cổng dịch vụ mở trên máy chủ."""
    port_number: int = Field(..., ge=1, le=65535, description="Số hiệu cổng mạng (1-65535)")
    protocol: ServiceProtocol
    service_name: Optional[str] = Field(None, max_length=100, description="Tên dịch vụ chạy trên cổng")
    host_id: int


class ServicePortCreate(ServicePortBase):
    """Schema dữ liệu đầu vào khi khai báo cổng dịch vụ mới."""


class ServicePortUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật cổng dịch vụ."""
    port_number: Optional[int] = Field(None, ge=1, le=65535)
    protocol: Optional[ServiceProtocol] = None
    service_name: Optional[str] = Field(None, max_length=100)
    host_id: Optional[int] = None


class ServicePortResponse(ServicePortBase):
    """Schema dữ liệu trả về thông tin cổng dịch vụ."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class HttpMethod(str, Enum):
    """Các phương thức HTTP hợp lệ cho API Endpoint."""
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class ApiEndpointBase(BaseModel):
    """Schema cơ sở cho API Endpoint thuộc máy chủ."""
    path: str = Field(..., max_length=255, description="Đường dẫn URI của API (bắt đầu bằng /)")
    method: HttpMethod
    host_id: int


class ApiEndpointCreate(ApiEndpointBase):
    """Schema dữ liệu đầu vào khi thêm mới API Endpoint."""


class ApiEndpointUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật API Endpoint."""
    path: Optional[str] = Field(None, max_length=255)
    method: Optional[HttpMethod] = None
    host_id: Optional[int] = None


class ApiEndpointResponse(ApiEndpointBase):
    """Schema dữ liệu trả về thông tin API Endpoint."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class ConfigFileBase(BaseModel):
    """Schema cơ sở cho tệp cấu hình máy chủ."""
    host_id: int
    path: str = Field(..., max_length=255)
    content: str


class ConfigFileCreate(ConfigFileBase):
    """Schema dữ liệu đầu vào khi lưu tệp cấu hình mới."""


class ConfigFileUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật tệp cấu hình."""
    host_id: Optional[int] = None
    path: Optional[str] = Field(None, max_length=255)
    content: Optional[str] = None


class ConfigFileResponse(ConfigFileBase):
    """Schema dữ liệu trả về thông tin tệp cấu hình."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ==============================================================================
# NHÓM SCHEMA CẢNH BÁO AN NINH & DANH SÁCH ĐEN TƯỜNG LỬA (SECURITY SCHEMAS)
# ==============================================================================

class AlertSeverity(str, Enum):
    """Mức độ nghiêm trọng của cảnh báo an ninh."""
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class SecurityAlertBase(BaseModel):
    """Schema cơ sở cho cảnh báo bảo mật (Security Alert)."""
    alert_type: str = Field(..., min_length=2, max_length=100, description="Loại cảnh báo (ví dụ: SQL Injection, SSH Brute Force)")
    severity: AlertSeverity
    description: str = Field(..., min_length=3, description="Mô tả chi tiết hành vi tấn công")
    source_ip: Optional[str] = Field(None, description="Địa chỉ IP nguồn phát sinh tấn công")
    destination_ip: Optional[str] = Field(None, description="Địa chỉ IP máy chủ đích bị tấn công")
    cvss_score: Optional[str] = Field(None, max_length=10, description="Điểm số lỗ hổng chuẩn CVSS v3.1 (0.0 - 10.0)")
    cvss_vector: Optional[str] = Field(None, max_length=120, description="Chuỗi Vector chuẩn CVSS v3.1")
    timestamp: Optional[datetime] = None

    @validator("source_ip", pre=True)
    def validate_source_ip(cls, v):
        return validate_ip_address(v)

    @validator("destination_ip", pre=True)
    def validate_destination_ip(cls, v):
        return validate_ip_address(v)


class SecurityAlertCreate(SecurityAlertBase):
    """Schema dữ liệu đầu vào khi tạo mới cảnh báo bảo mật (hỗ trợ tự động cô lập nếu nghiêm trọng)."""
    auto_isolate: bool = Field(
        True,
        description="Tự động kích hoạt kịch bản Bash cô lập IP nguồn nếu cảnh báo ở mức high/critical",
    )


class SecurityAlertUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật trạng thái cảnh báo bảo mật."""
    alert_type: Optional[str] = Field(None, max_length=100)
    severity: Optional[AlertSeverity] = None
    description: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    timestamp: Optional[datetime] = None
    is_resolved: Optional[bool] = None

    @validator("source_ip", pre=True)
    def validate_source_ip(cls, v):
        return validate_ip_address(v)

    @validator("destination_ip", pre=True)
    def validate_destination_ip(cls, v):
        return validate_ip_address(v)


class SecurityAlertResponse(SecurityAlertBase):
    """Schema dữ liệu trả về của cảnh báo bảo mật."""
    id: int
    is_resolved: bool = False
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class FirewallBlacklistBase(BaseModel):
    """Schema cơ sở cho danh sách đen tường lửa (Firewall Blacklist)."""
    ip_address: Optional[str] = None
    reason: str
    added_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None

    @validator("ip_address", pre=True)
    def validate_ip(cls, v):
        return validate_ip_address(v)


class FirewallBlacklistCreate(FirewallBlacklistBase):
    """Schema dữ liệu đầu vào khi thêm IP vào danh sách đen tường lửa."""


class FirewallBlacklistUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật bản ghi danh sách đen tường lửa."""
    ip_address: Optional[str] = None
    reason: Optional[str] = None
    added_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None

    @validator("ip_address", pre=True)
    def validate_ip(cls, v):
        return validate_ip_address(v)


class FirewallBlacklistResponse(FirewallBlacklistBase):
    """Schema dữ liệu trả về của danh sách đen tường lửa."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ==============================================================================
# NHÓM SCHEMA SỰ CỐ, VÁ LỖ HỔNG ẢO & TÌNH BÁO MỐI ĐE DỌA (INCIDENT & THREAT SCHEMAS)
# ==============================================================================

class IncidentSeverity(str, Enum):
    """Mức độ nghiêm trọng của sự cố."""
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class IncidentStatus(str, Enum):
    """Trạng thái xử lý sự cố."""
    open = "open"
    investigating = "investigating"
    resolved = "resolved"
    closed = "closed"


class IncidentBase(BaseModel):
    """Schema cơ sở cho hồ sơ sự cố an ninh."""
    title: str = Field(..., max_length=255)
    description: str
    severity: IncidentSeverity
    status: IncidentStatus
    reported_at: datetime
    resolved_at: Optional[datetime] = None


class IncidentCreate(IncidentBase):
    """Schema dữ liệu đầu vào khi tạo mới hồ sơ sự cố."""


class IncidentUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật hồ sơ sự cố."""
    title: Optional[str] = Field(None, max_length=255)
    description: Optional[str] = None
    severity: Optional[IncidentSeverity] = None
    status: Optional[IncidentStatus] = None
    reported_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None


class IncidentResponse(IncidentBase):
    """Schema dữ liệu trả về của hồ sơ sự cố."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class VirtualPatchRuleBase(BaseModel):
    """Schema cơ sở cho quy tắc vá ảo (Virtual Patch Rule)."""
    incident_id: int
    rule_description: str
    applies_to: str = Field(..., max_length=50)
    target: str = Field(..., max_length=255)


class VirtualPatchRuleCreate(VirtualPatchRuleBase):
    """Schema dữ liệu đầu vào khi tạo quy tắc vá ảo."""


class VirtualPatchRuleUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật quy tắc vá ảo."""
    incident_id: Optional[int] = None
    rule_description: Optional[str] = None
    applies_to: Optional[str] = Field(None, max_length=50)
    target: Optional[str] = Field(None, max_length=255)


class VirtualPatchRuleResponse(VirtualPatchRuleBase):
    """Schema dữ liệu trả về của quy tắc vá ảo."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class RemediationTicketBase(BaseModel):
    """Schema cơ sở cho phiếu xử lý khắc phục sự cố."""
    incident_id: int
    ticket_id: str = Field(..., max_length=100)
    description: str
    status: str = Field(..., max_length=50)
    assigned_to: Optional[str] = Field(None, max_length=255)


class RemediationTicketCreate(RemediationTicketBase):
    """Schema dữ liệu đầu vào khi tạo phiếu khắc phục sự cố."""


class RemediationTicketUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật phiếu khắc phục sự cố."""
    incident_id: Optional[int] = None
    ticket_id: Optional[str] = Field(None, max_length=100)
    description: Optional[str] = None
    status: Optional[str] = Field(None, max_length=50)
    assigned_to: Optional[str] = Field(None, max_length=255)


class RemediationTicketResponse(RemediationTicketBase):
    """Schema dữ liệu trả về của phiếu khắc phục sự cố."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class ThreatIpReputationBase(BaseModel):
    """Schema cơ sở cho điểm uy tín địa chỉ IP (Threat Intelligence)."""
    ip_address: Optional[str] = None
    reputation_score: int = Field(..., ge=-100, le=100)
    threat_types: str = Field(..., max_length=255)
    last_updated: datetime

    @validator("ip_address", pre=True)
    def validate_ip(cls, v):
        return validate_ip_address(v)


class ThreatIpReputationCreate(ThreatIpReputationBase):
    """Schema dữ liệu đầu vào khi thêm đánh giá uy tín IP."""


class ThreatIpReputationUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật đánh giá uy tín IP."""
    ip_address: Optional[str] = None
    reputation_score: Optional[int] = None
    threat_types: Optional[str] = Field(None, max_length=255)
    last_updated: Optional[datetime] = None

    @validator("ip_address", pre=True)
    def validate_ip(cls, v):
        return validate_ip_address(v)


class ThreatIpReputationResponse(ThreatIpReputationBase):
    """Schema dữ liệu trả về của đánh giá uy tín IP."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class ActionEnum(str, Enum):
    """Hành động cho phép hoặc từ chối truy cập."""
    allow = "allow"
    deny = "deny"


class AccessLogBase(BaseModel):
    """Schema cơ sở cho nhật ký truy cập mạng."""
    timestamp: datetime
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = Field(None, max_length=10)
    action: ActionEnum
    message: str

    @validator("source_ip", pre=True)
    def validate_source_ip(cls, v):
        return validate_ip_address(v)

    @validator("destination_ip", pre=True)
    def validate_destination_ip(cls, v):
        return validate_ip_address(v)


class AccessLogCreate(AccessLogBase):
    """Schema dữ liệu đầu vào khi ghi nhận nhật ký truy cập mới."""


class AccessLogUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật nhật ký truy cập."""
    timestamp: Optional[datetime] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = Field(None, max_length=10)
    action: Optional[ActionEnum] = None
    message: Optional[str] = None

    @validator("source_ip", pre=True)
    def validate_source_ip(cls, v):
        return validate_ip_address(v)

    @validator("destination_ip", pre=True)
    def validate_destination_ip(cls, v):
        return validate_ip_address(v)


class AccessLogResponse(AccessLogBase):
    """Schema dữ liệu trả về của nhật ký truy cập."""
    id: int

    class Config:
        from_attributes = True


# ==============================================================================
# NHÓM SCHEMA SAO LƯU, KHÔI PHỤC THẢM HỌA & NHẬT KÝ KIỂM TOÁN (DR & AUDIT SCHEMAS)
# ==============================================================================

class SnapshotType(str, Enum):
    """Loại bản sao lưu hệ thống."""
    full = "full"
    incremental = "incremental"


class BackupSnapshotBase(BaseModel):
    """Schema cơ sở cho bản sao lưu dữ liệu (Backup Snapshot)."""
    host_id: int
    snapshot_name: str = Field(..., max_length=255)
    snapshot_type: SnapshotType
    location: str = Field(..., max_length=255)
    size_bytes: int
    created_at: Optional[datetime] = None
    verified_at: Optional[datetime] = None


class BackupSnapshotCreate(BackupSnapshotBase):
    """Schema dữ liệu đầu vào khi tạo bản sao lưu mới."""


class BackupSnapshotUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật thông tin bản sao lưu."""
    host_id: Optional[int] = None
    snapshot_name: Optional[str] = Field(None, max_length=255)
    snapshot_type: Optional[SnapshotType] = None
    location: Optional[str] = Field(None, max_length=255)
    size_bytes: Optional[int] = None
    verified_at: Optional[datetime] = None


class BackupSnapshotResponse(BackupSnapshotBase):
    """Schema dữ liệu trả về của bản sao lưu."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class RestoreStatus(str, Enum):
    """Trạng thái tiến trình khôi phục dữ liệu."""
    pending = "pending"
    in_progress = "in_progress"
    success = "success"
    failed = "failed"


class RestoreOperationBase(BaseModel):
    """Schema cơ sở cho phiên khôi phục dữ liệu."""
    backup_snapshot_id: int
    host_id: int
    status: RestoreStatus
    start_time: datetime
    end_time: Optional[datetime] = None


class RestoreOperationCreate(RestoreOperationBase):
    """Schema dữ liệu đầu vào khi khởi tạo phiên khôi phục dữ liệu."""


class RestoreOperationUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật phiên khôi phục dữ liệu."""
    backup_snapshot_id: Optional[int] = None
    host_id: Optional[int] = None
    status: Optional[RestoreStatus] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None


class RestoreOperationResponse(RestoreOperationBase):
    """Schema dữ liệu trả về của phiên khôi phục dữ liệu."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class AuditAction(str, Enum):
    """Hành động kiểm toán dữ liệu."""
    create = "create"
    update = "update"
    delete = "delete"


class AuditLogBase(BaseModel):
    """Schema cơ sở cho nhật ký kiểm toán."""
    user_id: Optional[int] = None
    action: AuditAction
    table_name: str = Field(..., max_length=100)
    record_id: int
    changes: str
    timestamp: datetime


class AuditLogCreate(AuditLogBase):
    """Schema dữ liệu đầu vào khi tạo bản ghi kiểm toán."""


class AuditLogUpdate(BaseModel):
    """Schema dữ liệu đầu vào khi cập nhật bản ghi kiểm toán."""
    user_id: Optional[int] = None
    action: Optional[AuditAction] = None
    table_name: Optional[str] = Field(None, max_length=100)
    record_id: Optional[int] = None
    changes: Optional[str] = None
    timestamp: Optional[datetime] = None


class AuditLogResponse(AuditLogBase):
    """Schema dữ liệu trả về của nhật ký kiểm toán."""
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# Schema tổng hợp thông tin máy chủ kèm cổng dịch vụ và API endpoint (sử dụng cho Dashboard)
class HostSummary(BaseModel):
    """Schema tóm tắt máy chủ kèm danh sách cổng dịch vụ và API endpoint."""
    id: int
    hostname: str
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    ports: List[ServicePortResponse] = []
    endpoints: List[ApiEndpointResponse] = []

    @validator("ip_address", pre=True)
    def validate_ip(cls, v):
        return validate_ip_address(v)

    @validator("mac_address", pre=True)
    def validate_mac(cls, v):
        return validate_mac_address(v)

    class Config:
        from_attributes = True


# ==============================================================================
# NHÓM SCHEMA SẢN PHẨM & ĐƠN HÀNG WEB CLIENT (CLIENT PORTAL SCHEMAS)
# ==============================================================================

class ProductResponse(BaseModel):
    """Schema trả về danh mục dịch vụ Cloud & Bảo mật từ MySQL."""
    id: int
    name: str
    category: str
    price_vnd: int
    price_display: str
    stock_label: str
    description: str
    is_active: bool = True

    class Config:
        from_attributes = True


class OrderCreate(BaseModel):
    """Schema đầu vào khi khách hàng đặt mua dịch vụ trên Cổng Web Client."""
    product_id: int = Field(..., ge=1, description="Mã sản phẩm trong bảng products")
    quantity: int = Field(1, ge=1, le=50, description="Số lượng gói dịch vụ")
    note: Optional[str] = Field(None, max_length=255, description="Ghi chú đơn hàng")


class OrderResponse(BaseModel):
    """Schema trả về thông tin đơn hàng khách hàng từ bảng orders trong MySQL."""
    order_id: int
    user_id: Optional[int] = None
    owner_username: Optional[str] = None
    customer_name: str
    product_id: Optional[int] = None
    product: str
    quantity: int = 1
    total: str
    status: str
    card_masked: Optional[str] = None
    is_sensitive: bool = False
    created_at: Optional[datetime] = None
