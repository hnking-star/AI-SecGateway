"""聚合全部 /api/v1 控制面资源路由。"""

from fastapi import APIRouter

from api.v1 import apps, auth, channels, logs, rules, tools, users
from schemas.common import HealthResponse

api_v1_router = APIRouter(prefix="/api/v1")


@api_v1_router.get("/health", response_model=HealthResponse, tags=["Health"])
def health() -> HealthResponse:
    return HealthResponse(status="ok", service="AI-SecGateway")


api_v1_router.include_router(auth.router)
api_v1_router.include_router(apps.router)
api_v1_router.include_router(rules.router)
api_v1_router.include_router(tools.router)
api_v1_router.include_router(logs.router)
api_v1_router.include_router(channels.router)
api_v1_router.include_router(users.router)
