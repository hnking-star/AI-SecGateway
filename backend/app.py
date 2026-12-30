"""兼容薄垫片：兼容旧启动命令 `uvicorn app:app`。"""

from main import app

__all__ = ["app"]
