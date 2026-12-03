import asyncio
import ipaddress
import os
import re
from pathlib import Path
from typing import Tuple, Optional
from app.services.security import resolve_bash_executable

# Đường dẫn mặc định trỏ tới thư mục automation/scripts của dự án
DEFAULT_AUTOMATION_SCRIPT_DIR = str(
    Path(__file__).resolve().parents[3] / "automation" / "scripts"
)


class SystemExecutor:
    """
    Bộ thực thi bất đồng bộ (Asynchronous Executor) cho các kịch bản quản trị và bảo mật hệ thống.
    Được thiết kế để gọi các kịch bản Bash một cách an toàn kèm kiểm tra đầu vào nghiêm ngặt
    nhằm ngăn chặn hoàn toàn lỗ hổng thực thi lệnh từ xa (Command Injection).
    """

    def __init__(self, script_dir: str = DEFAULT_AUTOMATION_SCRIPT_DIR, default_timeout: float = 30.0):
        self.script_dir = script_dir
        self.default_timeout = default_timeout

        # Đảm bảo thư mục chứa kịch bản tự động hóa tồn tại
        if not os.path.isdir(self.script_dir):
            raise ValueError(f"Thư mục kịch bản không tồn tại: {self.script_dir}")

    async def _run_script(
        self,
        script_name: str,
        args: list[str],
        timeout: Optional[float] = None,
    ) -> Tuple[int, str, str]:
        """
        Thực thi an toàn một kịch bản hệ thống với danh sách tham số đã được xác thực.

        Nguyên tắc bảo mật:
        - Sử dụng asyncio.create_subprocess_exec (không bật shell) để chống Command Injection.
        - Giới hạn kịch bản chỉ nằm trong thư mục self.script_dir (chống Path Traversal).
        - Truyền các đối số dưới dạng phần tử mảng độc lập.
        """
        # Ngăn chặn tấn công nhảy thư mục (Directory Traversal)
        if "/" in script_name or "\\" in script_name or ".." in script_name:
            raise ValueError("Tên kịch bản không hợp lệ")

        script_path = os.path.join(self.script_dir, script_name)
        if not os.path.isfile(script_path):
            raise FileNotFoundError(f"Không tìm thấy kịch bản tại: {script_path}")

        timeout = timeout if timeout is not None else self.default_timeout

        try:
            # Gọi qua trình thông dịch bash đối với tệp .sh để tương thích đa nền tảng
            bash_bin = resolve_bash_executable()
            cmd = [bash_bin, script_path, *args] if script_name.endswith(".sh") else [script_path, *args]
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                raise TimeoutError(f"Thực thi kịch bản quá thời gian chờ ({timeout} giây)")

            return (
                process.returncode or 0,
                stdout.decode("utf-8", errors="replace"),
                stderr.decode("utf-8", errors="replace"),
            )
        except Exception as exc:
            raise RuntimeError(f"Lỗi khi thực thi kịch bản {script_name}: {str(exc)}") from exc

    async def block_ip(self, ip_address: str, timeout: Optional[float] = None) -> Tuple[int, str, str]:
        """
        Chặn một địa chỉ IP độc hại bằng kịch bản cô lập sự cố.
        Xác thực chặt chẽ định dạng IPv4/IPv6 trước khi truyền vào subprocess.
        """
        try:
            ipaddress.ip_address(ip_address)
        except ValueError:
            raise ValueError(f"Định dạng địa chỉ IP không hợp lệ: {ip_address}")

        # Ưu tiên sử dụng isolate_incident.sh nếu tồn tại, ngược lại gọi block_ip.sh
        target_script = (
            "isolate_incident.sh"
            if os.path.isfile(os.path.join(self.script_dir, "isolate_incident.sh"))
            else "block_ip.sh"
        )
        return await self._run_script(target_script, [ip_address, "Blocked via SystemExecutor"], timeout)

    async def virtual_patch(self, endpoint_path: str, timeout: Optional[float] = None) -> Tuple[int, str, str]:
        """
        Tạo quy tắc vá ảo (Virtual Patch) cho một đường dẫn API Endpoint bị khai thác.
        """
        if not re.match(r"^/[a-zA-Z0-9._/-]+$", endpoint_path):
            raise ValueError(
                "Đường dẫn endpoint không hợp lệ. Phải bắt đầu bằng dấu / và chỉ chứa ký tự an toàn."
            )

        return await self._run_script("virtual_patch.sh", [endpoint_path], timeout)

    async def hot_backup(self, timeout: Optional[float] = None) -> Tuple[int, str, str]:
        """
        Thực thi sao lưu nóng (Hot Backup) hệ thống thông qua kịch bản hot_backup.sh.
        """
        return await self._run_script("hot_backup.sh", [], timeout)

    async def isolate_incident(
        self,
        target: str,
        reason: str = "Automated Incident Isolation",
        timeout: Optional[float] = None,
    ) -> Tuple[int, str, str]:
        """
        Cô lập tài sản bị xâm phạm hoặc chặn địa chỉ IP/MAC độc hại bằng kịch bản isolate_incident.sh.
        """
        mac_regex = r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$"
        if not re.match(mac_regex, target):
            try:
                ipaddress.ip_address(target)
            except ValueError:
                raise ValueError(f"Định dạng IP hoặc MAC không hợp lệ: {target}")

        return await self._run_script("isolate_incident.sh", [target, reason], timeout)
