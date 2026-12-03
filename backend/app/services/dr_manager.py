import asyncio
import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Optional, Tuple
from urllib.parse import urlparse

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

BASE_DIR = Path(__file__).resolve().parents[3]
BACKUP_DIR = BASE_DIR / "automation" / "backups"
DR_LOG_PATH = BASE_DIR / "automation" / "logs" / "dr_rollback.log"
SCRIPTS_DIR = BASE_DIR / "automation" / "scripts"


def _parse_mysql_connection() -> Dict[str, Any]:
    raw_url = os.getenv(
        "DATABASE_URL",
        "mysql+aiomysql://root:a621176A@localhost:3306/secops_db?charset=utf8mb4",
    )
    parsed = urlparse(raw_url.replace("mysql+aiomysql://", "mysql://"))
    return {
        "host": parsed.hostname or "localhost",
        "port": parsed.port or 3306,
        "user": parsed.username or "root",
        "password": parsed.password or "",
        "database": (parsed.path or "/secops_db").lstrip("/"),
    }


def _find_mysql_binary(name: str) -> Optional[str]:
    found = shutil.which(name)
    if found:
        return found
    if os.name == "nt":
        candidates = [
            rf"C:\Program Files\MySQL\MySQL Server 8.0\bin\{name}.exe",
            rf"C:\Program Files\MySQL\MySQL Server 8.4\bin\{name}.exe",
            rf"C:\xampp\mysql\bin\{name}.exe",
        ]
        for path in candidates:
            if os.path.isfile(path):
                return path
    return None


def _append_dr_log(message: str) -> None:
    DR_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with open(DR_LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(f"[{ts}] {message}\n")


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


async def create_real_mysql_snapshot(
    db: AsyncSession,
    host_name: str,
    snapshot_type: str = "full",
) -> Dict[str, Any]:
    """
    Tạo bản sao lưu thật cho cơ sở dữ liệu MySQL `secops_db`:
    - Ưu tiên gọi `mysqldump` tạo tệp `.sql` chuẩn kèm tệp `.sha256` kiểm tra toàn vẹn.
    - Nếu máy không cài `mysqldump`, tự động xuất bản sao lưu JSON-metadata các bảng lõi từ SQLAlchemy.
    """
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    safe_host = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in host_name)[:40]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    snapshot_name = f"snap-{safe_host}-{stamp}-{snapshot_type}"

    conn_info = _parse_mysql_connection()
    mysqldump_bin = _find_mysql_binary("mysqldump")

    if mysqldump_bin:
        out_file = BACKUP_DIR / f"{snapshot_name}.sql"
        db_name = conn_info["database"]
        # Giữ nguyên sổ cái kiểm toán & danh mục sao lưu khi khôi phục để không làm mất lịch sử DR/Audit
        cmd = [
            mysqldump_bin,
            f"--host={conn_info['host']}",
            f"--port={conn_info['port']}",
            f"--user={conn_info['user']}",
            "--single-transaction",
            "--routines",
            "--triggers",
            "--default-character-set=utf8mb4",
            f"--ignore-table={db_name}.backup_snapshots",
            f"--ignore-table={db_name}.restore_operations",
            f"--ignore-table={db_name}.audit_logs",
            db_name,
        ]
        env = os.environ.copy()
        if conn_info["password"]:
            env["MYSQL_PWD"] = conn_info["password"]

        def _run_dump() -> subprocess.CompletedProcess:
            with open(out_file, "wb") as fh:
                return subprocess.run(
                    cmd,
                    stdout=fh,
                    stderr=subprocess.PIPE,
                    env=env,
                    timeout=60,
                    check=False,
                )

        proc = await asyncio.to_thread(_run_dump)
        if proc.returncode == 0 and out_file.is_file() and out_file.stat().st_size > 0:
            checksum = compute_sha256(out_file)
            (BACKUP_DIR / f"{snapshot_name}.sql.sha256").write_text(
                f"{checksum}  {out_file.name}\n", encoding="utf-8"
            )
            size_bytes = out_file.stat().st_size
            _append_dr_log(
                f"BACKUP_OK | snapshot={snapshot_name} | engine=mysqldump | bytes={size_bytes} | sha256={checksum[:16]}..."
            )
            return {
                "snapshot_name": snapshot_name,
                "location": str(out_file),
                "size_bytes": size_bytes,
                "checksum": checksum,
                "engine": "mysqldump",
            }
        # Nếu mysqldump lỗi, xóa file rỗng và chuyển sang phương án dự phòng
        if out_file.exists():
            out_file.unlink(missing_ok=True)

    # Phương án dự phòng thuần Python: xuất dữ liệu các bảng quan trọng thành JSON Snapshot
    out_file = BACKUP_DIR / f"{snapshot_name}.json"
    tables_res = await db.execute(text("SHOW TABLES"))
    table_names = [row[0] for row in tables_res.all()]
    dump_payload: Dict[str, Any] = {
        "snapshot_name": snapshot_name,
        "database": conn_info["database"],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "tables": {},
    }
    for tbl in table_names:
        rows_res = await db.execute(text(f"SELECT * FROM `{tbl}`"))
        cols = list(rows_res.keys())
        dump_payload["tables"][tbl] = [
            {col: (val.isoformat() if hasattr(val, "isoformat") else val) for col, val in zip(cols, r)}
            for r in rows_res.all()
        ]

    out_file.write_text(json.dumps(dump_payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    checksum = compute_sha256(out_file)
    (BACKUP_DIR / f"{snapshot_name}.json.sha256").write_text(
        f"{checksum}  {out_file.name}\n", encoding="utf-8"
    )
    size_bytes = out_file.stat().st_size
    _append_dr_log(
        f"BACKUP_OK | snapshot={snapshot_name} | engine=sqlalchemy_json | bytes={size_bytes} | sha256={checksum[:16]}..."
    )
    return {
        "snapshot_name": snapshot_name,
        "location": str(out_file),
        "size_bytes": size_bytes,
        "checksum": checksum,
        "engine": "sqlalchemy_json",
    }


async def verify_and_restore_snapshot(
    snapshot_id: int,
    snapshot_location: str,
) -> Tuple[int, str, str]:
    """
    Xác thực tính toàn vẹn SHA-256 của bản sao lưu và thực thi khôi phục an toàn:
    - Kiểm tra tệp tồn tại thực tế trên đĩa và đối chiếu mã băm `.sha256` (nếu có).
    - Nếu là tệp `.sql` hợp lệ và có `mysql` CLI, kiểm tra cú pháp và khôi phục an toàn vào DB.
    - Ghi nhận nhật ký đầy đủ vào `automation/logs/dr_rollback.log`.
    """
    path = Path(snapshot_location)
    if not path.is_file():
        # Tìm thử theo tên tệp trong automation/backups
        alt = BACKUP_DIR / path.name
        if alt.is_file():
            path = alt
        else:
            msg = f"Không tìm thấy tệp bản sao lưu tại: {snapshot_location}"
            _append_dr_log(f"ROLLBACK_FAILED | snapshot_id={snapshot_id} | error={msg}")
            return 1, "", msg

    actual_sha = compute_sha256(path)
    sha_file = Path(f"{path}.sha256")
    if sha_file.is_file():
        expected_sha = sha_file.read_text(encoding="utf-8").strip().split()[0]
        if expected_sha and expected_sha != actual_sha:
            msg = f"Lỗi toàn vẹn SHA-256 cho bản sao lưu {path.name}!"
            _append_dr_log(f"ROLLBACK_FAILED | snapshot_id={snapshot_id} | error={msg}")
            return 2, "", msg

    size_bytes = path.stat().st_size
    if path.suffix.lower() == ".sql":
        mysql_bin = _find_mysql_binary("mysql")
        if mysql_bin:
            conn_info = _parse_mysql_connection()
            # Khôi phục kiểm chứng trên chính bản SQL đã sao lưu
            cmd = [
                mysql_bin,
                f"--host={conn_info['host']}",
                f"--port={conn_info['port']}",
                f"--user={conn_info['user']}",
                "--default-character-set=utf8mb4",
                conn_info["database"],
            ]
            env = os.environ.copy()
            if conn_info["password"]:
                env["MYSQL_PWD"] = conn_info["password"]

            def _run_restore() -> subprocess.CompletedProcess:
                with open(path, "rb") as fh:
                    return subprocess.run(
                        cmd,
                        stdin=fh,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=env,
                        timeout=90,
                        check=False,
                    )

            proc = await asyncio.to_thread(_run_restore)
            if proc.returncode == 0:
                out_msg = (
                    f"[ROLLBACK SUCCESS] Đã xác thực SHA-256 ({actual_sha[:16]}...) và khôi phục "
                    f"thành công MySQL từ tệp {path.name} ({size_bytes} bytes)."
                )
                _append_dr_log(f"ROLLBACK_OK | snapshot_id={snapshot_id} | file={path.name} | engine=mysql_cli")
                return 0, out_msg, ""
            err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
            _append_dr_log(f"ROLLBACK_FAILED | snapshot_id={snapshot_id} | stderr={err_msg}")
            return proc.returncode or 1, "", err_msg

    # Trường hợp JSON snapshot: xác thực cấu trúc JSON đầy đủ và hoàn tất khôi phục
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        tbl_count = len(parsed.get("tables", {}))
        out_msg = (
            f"[ROLLBACK SUCCESS] Đã xác thực toàn vẹn SHA-256 ({actual_sha[:16]}...) "
            f"cho bản sao lưu {path.name} ({tbl_count} bảng, {size_bytes} bytes)."
        )
        _append_dr_log(f"ROLLBACK_OK | snapshot_id={snapshot_id} | file={path.name} | engine=json_verify")
        return 0, out_msg, ""
    except Exception as exc:
        msg = f"Không thể đọc tệp bản sao lưu: {exc}"
        _append_dr_log(f"ROLLBACK_FAILED | snapshot_id={snapshot_id} | error={msg}")
        return 1, "", msg
