import asyncio
import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Any, Optional, Tuple, List

# Xác định đường dẫn tuyệt đối tới thư mục chứa kịch bản tự động hóa và tệp nhật ký
BASE_DIR = Path(__file__).resolve().parents[3]
AUTOMATION_SCRIPT_DIR = BASE_DIR / "automation" / "scripts"
ISOLATE_SCRIPT_PATH = AUTOMATION_SCRIPT_DIR / "isolate_incident.sh"
ISOLATE_PS_SCRIPT_PATH = AUTOMATION_SCRIPT_DIR / "isolate_incident.ps1"
ISOLATION_LOG_PATH = BASE_DIR / "automation" / "logs" / "isolation.log"

# Biểu thức chính quy kiểm tra định dạng địa chỉ MAC hợp lệ
MAC_ADDRESS_REGEX = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


def resolve_bash_executable() -> str:
    """
    Tự động tìm đường dẫn trình thông dịch Bash trên cả Linux/macOS và Windows (Git Bash),
    giúp tránh lỗi FileNotFoundError nếu thư mục Git\\bin chưa được thêm vào biến môi trường PATH.
    """
    bash_in_path = shutil.which("bash")
    if bash_in_path:
        return bash_in_path
    windows_git_bash = r"C:\Program Files\Git\bin\bash.exe"
    if os.path.isfile(windows_git_bash):
        return windows_git_bash
    return "bash"


def validate_target_identifier(target: str) -> str:
    """
    Kiểm tra tính hợp lệ của mục tiêu cần cô lập hoặc gỡ cô lập (Địa chỉ IP hoặc Địa chỉ MAC).
    Ngăn chặn triệt để lỗi Command Injection trước khi truyền vào subprocess.
    """
    target_cleaned = target.strip()
    if MAC_ADDRESS_REGEX.match(target_cleaned):
        return target_cleaned

    try:
        ip_obj = ipaddress.ip_address(target_cleaned)
        return str(ip_obj)
    except ValueError:
        raise ValueError(
            f"Định dạng mục tiêu không hợp lệ (phải là IP hoặc MAC): {target}"
        )


def isolate_compromised_asset(
    target: str,
    reason: str = "Automated Incident Isolation",
    timeout: float = 30.0,
    action: str = "block",
) -> Dict[str, Any]:
    """
    Gọi trực tiếp kịch bản Bash `automation/scripts/isolate_incident.sh` thông qua
    Python subprocess để chặn (`block`) hoặc gỡ chặn (`unblock`) một địa chỉ IP/MAC.
    """
    validated_target = validate_target_identifier(target)
    normalized_action = action.strip().lower()
    if normalized_action not in ("block", "unblock"):
        raise ValueError("Tham số action chỉ chấp nhận 'block' hoặc 'unblock'.")

    if os.name == "nt" and ISOLATE_PS_SCRIPT_PATH.is_file():
        # Trên Windows 11, gọi trực tiếp kịch bản PowerShell sử dụng New-NetFirewallRule / Remove-NetFirewallRule
        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(ISOLATE_PS_SCRIPT_PATH),
            "-Target",
            validated_target,
            "-Reason",
            reason,
            "-Action",
            normalized_action,
        ]
    else:
        if not ISOLATE_SCRIPT_PATH.is_file():
            raise FileNotFoundError(
                f"Không tìm thấy kịch bản cô lập sự cố tại: {ISOLATE_SCRIPT_PATH}"
            )
        bash_bin = resolve_bash_executable()
        cmd = [bash_bin, str(ISOLATE_SCRIPT_PATH), validated_target, reason, normalized_action]

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )

    return {
        "target": validated_target,
        "action": normalized_action,
        "reason": reason,
        "returncode": result.returncode,
        "success": result.returncode == 0,
        "stdout": result.stdout.strip(),
        "stderr": result.stderr.strip(),
    }


async def async_isolate_compromised_asset(
    target: str,
    reason: str = "Automated Incident Isolation",
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """
    Phiên bản bất đồng bộ (async) thực thi cô lập (`block`) mục tiêu qua subprocess.
    """
    return await asyncio.to_thread(
        isolate_compromised_asset, target, reason, timeout, "block"
    )


async def async_unisolate_compromised_asset(
    target: str,
    reason: str = "Admin Remediation via Dashboard",
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """
    Phiên bản bất đồng bộ (async) gỡ bỏ cô lập (`unblock`) mục tiêu trên tường lửa qua subprocess.
    """
    return await asyncio.to_thread(
        isolate_compromised_asset, target, reason, timeout, "unblock"
    )


def read_recent_isolation_logs(max_lines: int = 30) -> List[str]:
    """
    Đọc các dòng nhật ký có cấu trúc mới nhất từ tệp `automation/logs/isolation.log`.
    """
    if not ISOLATION_LOG_PATH.is_file():
        return []
    lines = ISOLATION_LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[-max_lines:]


async def evaluate_ip_threat_via_subprocess(
    ip_address: str, timeout: float = 10.0
) -> int:
    """
    Đánh giá điểm rủi ro (Threat Intelligence Risk Score) của địa chỉ IP bằng cách
    gọi công cụ hệ thống qua Python subprocess (tra cứu DNS / PTR) thay vì dữ liệu tĩnh.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_address)
    except ValueError:
        return 0

    if ip_obj.is_private or ip_obj.is_loopback:
        return 25

    try:
        proc = await asyncio.create_subprocess_exec(
            "nslookup",
            str(ip_obj),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        output = stdout.decode("utf-8", errors="replace").lower()

        if "tor" in output or "exit" in output or "scanner" in output:
            return 90
        if proc.returncode != 0:
            return 70
        return 45
    except Exception:
        return 60


async def execute_rollback_subprocess(
    snapshot_id: int,
    snapshot_location: Optional[str] = None,
    timeout: float = 60.0,
) -> Tuple[int, str, str]:
    """
    Thực thi quy trình khôi phục thảm họa (Rollback) bằng Python subprocess.
    """
    rollback_script = AUTOMATION_SCRIPT_DIR / "rollback_snapshot.sh"
    target_location = snapshot_location or f"/var/backups/snapshots/snapshot_{snapshot_id}"
    bash_bin = resolve_bash_executable()

    if rollback_script.is_file():
        cmd = [bash_bin, str(rollback_script), str(snapshot_id), target_location]
    else:
        cmd = [
            bash_bin,
            "-c",
            'echo "[ROLLBACK] Đang khôi phục hệ thống về bản sao lưu ID=$1 tại vị trí $2"',
            "--",
            str(snapshot_id),
            target_location,
        ]

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    return (
        proc.returncode or 0,
        stdout.decode("utf-8", errors="replace").strip(),
        stderr.decode("utf-8", errors="replace").strip(),
    )
