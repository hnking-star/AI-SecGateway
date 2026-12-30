"""集中配置管理模块。"""

import os
from dataclasses import dataclass

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@dataclass(frozen=True)
class Settings:
    app_title: str = "AI-SecGateway"
    app_version: str = "2.0.0"
    app_description: str = "大模型与智能体安全防护网关（标准分层架构 · 控制面 + 数据面骨架）"
    jwt_algorithm: str = "HS256"
    jwt_expire_hours: int = 24
    default_gateway_host: str = "http://127.0.0.1:8090"

    @property
    def db_path(self) -> str:
        return os.environ.get("AI_SEC_GATEWAY_DB", os.path.join(BACKEND_DIR, "gateway.db"))

    @property
    def jwt_secret(self) -> str:
        return os.environ.get("AI_SEC_GATEWAY_JWT_SECRET", "ai-sec-gateway-dev-jwt-secret-2026")


settings = Settings()
