import os
from pathlib import Path
from typing import AsyncGenerator
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    create_async_engine,
    async_sessionmaker,
    AsyncSession,
)
from sqlalchemy.orm import declarative_base

# Tự động nạp biến môi trường từ tệp .env (nếu có cài đặt python-dotenv)
try:
    from dotenv import load_dotenv

    env_path = Path(__file__).resolve().parents[3] / ".env"
    if env_path.is_file():
        load_dotenv(dotenv_path=env_path, override=True)
    else:
        load_dotenv(override=True)
except ImportError:
    os.environ.setdefault(
        "DATABASE_URL",
        "mysql+aiomysql://root:a621176A@localhost:3306/secops_db?charset=utf8mb4",
    )

# Chuỗi kết nối tới cơ sở dữ liệu MySQL / MariaDB sử dụng driver bất đồng bộ aiomysql
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "mysql+aiomysql://root:a621176A@localhost:3306/secops_db?charset=utf8mb4",
)

# Lớp cơ sở (Base) dùng chung cho tất cả các mô hình SQLAlchemy ORM
Base = declarative_base()

# Khởi tạo công cụ kết nối cơ sở dữ liệu bất đồng bộ (AsyncEngine) kèm cấu hình pool tối ưu
engine: AsyncEngine = create_async_engine(
    DATABASE_URL,
    echo=False,
    pool_pre_ping=True,
    pool_recycle=1800,
)

# Khởi tạo trình tạo phiên làm việc bất đồng bộ (AsyncSessionMaker)
async_session = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """
    Dependency cung cấp phiên kết nối cơ sở dữ liệu (AsyncSession) cho từng request FastAPI.
    Tự động hoàn tác (rollback) nếu phát sinh ngoại lệ và đóng kết nối an toàn.
    """
    async with async_session() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
