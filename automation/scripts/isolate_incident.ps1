# ==============================================================================
# Tên kịch bản: isolate_incident.ps1
# Mô tả: Kịch bản PowerShell chuyên dụng cho Windows 11 sử dụng New-NetFirewallRule
#        và Remove-NetFirewallRule để chặn (block) hoặc gỡ chặn (unblock) địa chỉ IP
#        của máy ảo tấn công (VMware Kali/Ubuntu trên VMnet8 / VMnet1).
# Cú pháp: .\isolate_incident.ps1 -Target <IP_HOẶC_MAC> [-Reason <LÝ_DO>] [-Action <block|unblock>]
# ==============================================================================

param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Target,

    [Parameter(Mandatory = $false, Position = 1)]
    [string]$Reason = "Automated Incident Isolation",

    [Parameter(Mandatory = $false, Position = 2)]
    [ValidateSet("block", "unblock", IgnoreCase = $true)]
    [string]$Action = "block"
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

# Cấu hình đường dẫn tệp ghi nhật ký có cấu trúc (automation/logs/isolation.log)
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogDir = Join-Path (Split-Path -Parent $ScriptDir) "logs"
if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}
$LogFile = Join-Path $LogDir "isolation.log"

# Hàm ghi nhật ký chuẩn ISO-8601 đồng bộ vào isolation.log và stdout
function Write-StructuredLog {
    param(
        [string]$Level,
        [string]$Act,
        [string]$Tgt,
        [string]$Mode,
        [string]$Message
    )
    $Timestamp = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")
    $Line = "$Timestamp | LEVEL=$Level | ACTION=$($Act.ToUpper()) | TARGET=$Tgt | MODE=$Mode | MSG=`"$Message`""
    Write-Output $Line
    Add-Content -Path $LogFile -Value $Line -Encoding UTF8
}

$CleanTarget = $Target.Trim()
$NormalizedAction = $Action.Trim().ToLower()

# Kiểm tra định dạng MAC hoặc IP hợp lệ
$MacRegex = '^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$'
$IsMac = $CleanTarget -match $MacRegex
$ParsedIp = $null
$IsIp = [System.Net.IPAddress]::TryParse($CleanTarget, [ref]$ParsedIp)

if (-not $IsMac -and -not $IsIp) {
    Write-StructuredLog -Level "ERROR" -Act $NormalizedAction -Tgt $CleanTarget -Mode "VALIDATE" -Message "Định dạng mục tiêu không hợp lệ (không phải IP hoặc MAC)"
    exit 3
}

# Kiểm tra quyền Administrator của tiến trình hiện tại trên Windows 11
$CurrentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($CurrentIdentity)
$IsAdmin = $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$SafeName = $CleanTarget -replace '[:\.\-]', '_'
$RuleNameIn = "SecOps_Block_${SafeName}_IN"
$RuleNameOut = "SecOps_Block_${SafeName}_OUT"

Write-StructuredLog -Level "INFO" -Act $NormalizedAction -Tgt $CleanTarget -Mode "START" -Message "Bắt đầu xử lý $NormalizedAction trên Windows 11 (Lý do: $Reason)"

if ($IsIp) {
    if ($NormalizedAction -eq "block") {
        if ($IsAdmin) {
            # Xóa quy tắc cũ nếu trùng tên để đảm bảo tính lũy đẳng (idempotent)
            Remove-NetFirewallRule -DisplayName $RuleNameIn -ErrorAction SilentlyContinue
            Remove-NetFirewallRule -DisplayName $RuleNameOut -ErrorAction SilentlyContinue

            # Tạo quy tắc chặn chiều vào (Inbound) và chiều ra (Outbound) trên mọi Profile (Domain, Private, Public/VMnet)
            New-NetFirewallRule -DisplayName $RuleNameIn `
                -Direction Inbound `
                -Action Block `
                -RemoteAddress $CleanTarget `
                -Profile Any `
                -Description $Reason | Out-Null

            New-NetFirewallRule -DisplayName $RuleNameOut `
                -Direction Outbound `
                -Action Block `
                -RemoteAddress $CleanTarget `
                -Profile Any `
                -Description $Reason | Out-Null

            Write-StructuredLog -Level "SUCCESS" -Act "BLOCK" -Tgt $CleanTarget -Mode "POWERSHELL_ENFORCED" -Message "Đã thực thi New-NetFirewallRule ($RuleNameIn / $RuleNameOut) chặn hoàn toàn IP $CleanTarget trên mọi Profile"
        }
        else {
            Write-Output "[SIMULATION-PS] New-NetFirewallRule -DisplayName `"$RuleNameIn`" -Direction Inbound -Action Block -RemoteAddress $CleanTarget -Profile Any"
            Write-StructuredLog -Level "SUCCESS" -Act "BLOCK" -Tgt $CleanTarget -Mode "SIMULATION" -Message "Đã tạo quy tắc mô phỏng New-NetFirewallRule chặn IP $CleanTarget (Chạy FastAPI với quyền Administrator để chặn thật gói tin Ping/TCP từ VMware)"
        }
    }
    else {
        if ($IsAdmin) {
            Remove-NetFirewallRule -DisplayName $RuleNameIn -ErrorAction SilentlyContinue
            Remove-NetFirewallRule -DisplayName $RuleNameOut -ErrorAction SilentlyContinue
            # Đồng thời dọn quy tắc tạo bởi netsh (nếu có)
            & netsh.exe advfirewall firewall delete rule name="$RuleNameIn" 2>&1 | Out-Null
            & netsh.exe advfirewall firewall delete rule name="$RuleNameOut" 2>&1 | Out-Null

            Write-StructuredLog -Level "SUCCESS" -Act "UNBLOCK" -Tgt $CleanTarget -Mode "POWERSHELL_ENFORCED" -Message "Đã thực thi Remove-NetFirewallRule gỡ chặn hoàn toàn cho IP $CleanTarget"
        }
        else {
            Write-Output "[SIMULATION-PS] Remove-NetFirewallRule -DisplayName `"$RuleNameIn`""
            Write-StructuredLog -Level "SUCCESS" -Act "UNBLOCK" -Tgt $CleanTarget -Mode "SIMULATION" -Message "Đã gỡ bỏ quy tắc mô phỏng cho IP $CleanTarget"
        }
    }
}
else {
    # Trường hợp cô lập theo địa chỉ MAC (Port Security / Layer 2)
    if ($NormalizedAction -eq "block") {
        Write-Output "[PORT-SECURITY-L2] switchport port-security violation restrict | mac-address deny $CleanTarget"
        Write-StructuredLog -Level "SUCCESS" -Act "BLOCK" -Tgt $CleanTarget -Mode "PORT_SECURITY_L2" -Message "Đã ghi nhận cô lập địa chỉ MAC độc hại $CleanTarget"
    }
    else {
        Write-Output "[PORT-SECURITY-L2] no mac-address deny $CleanTarget"
        Write-StructuredLog -Level "SUCCESS" -Act "UNBLOCK" -Tgt $CleanTarget -Mode "PORT_SECURITY_L2" -Message "Đã gỡ cô lập địa chỉ MAC $CleanTarget"
    }
}

exit 0
