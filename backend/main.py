"""
AI-SecGateway 应用装配入口 (main.py)
- 组装 FastAPI 实例、CORS 中间件、全局业务异常处理、控制面 /api/v1 路由与数据面 /gw 路由
- 通过 lifespan 在启动时幂等初始化 SQLite 表结构与演示种子数据
"""

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.gateway import gateway_router
from api.v1.router import api_v1_router
from core.config import settings
from core.database import init_db
from core.exceptions import register_exception_handlers


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    init_db()
    yield


def create_app() -> FastAPI:
    application = FastAPI(
        title=settings.app_title,
        version=settings.app_version,
        description=settings.app_description,
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    register_exception_handlers(application)
    application.include_router(api_v1_router)
    application.include_router(gateway_router)
    return application


app = create_app()
