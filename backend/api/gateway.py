"""
数据面透明反向代理控制器：
- 模式 B（兼容路径前缀）：`/gw/{app_key}/{full_path:path}`
- 模式 A（主推 · 纯换 Domain，保留任意自定义接口路径）：`/{full_path:path}`
注意：本路由必须在 `/api/v1/*` 以及 FastAPI 内置 `/docs`, `/openapi.json`, `/redoc` 之后挂载，且对保留前缀做显式保护，绝不拦截控制面 API。
"""

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from core.exceptions import NotFoundError
from services import gateway_service

gateway_router = APIRouter(tags=["Data Plane Transparent Proxy"])

_EXTRA_PROXY_METHODS = ["GET", "PUT", "PATCH", "DELETE", "HEAD"]
_RESERVED_EXACT_PATHS = frozenset({"docs", "redoc", "openapi.json", "docs/oauth2-redirect"})


def _is_reserved_control_plane_path(full_path: str) -> bool:
    norm = full_path.strip("/")
    if norm == "api/v1" or norm.startswith("api/v1/"):
        return True
    if norm in _RESERVED_EXACT_PATHS:
        return True
    return False


def _to_fastapi_response(result: dict) -> Response:
    status_code = int(result.get("status_code", 200))
    headers = dict(result.get("headers") or {})
    if result.get("is_json", True):
        return JSONResponse(content=result.get("body"), status_code=status_code, headers=headers)
    media_type = headers.pop("content-type", None) or headers.pop("Content-Type", None) or "text/plain; charset=utf-8"
    return Response(content=str(result.get("body") or ""), status_code=status_code, headers=headers, media_type=media_type)


async def _handle_compat_prefix_proxy(app_key: str, full_path: str, request: Request) -> Response:
    raw_body = await request.body()
    result = await gateway_service.proxy_transparent_request(
        method=request.method,
        full_path=full_path,
        query_string=request.url.query,
        headers=dict(request.headers),
        raw_body=raw_body,
        app_key=app_key,
    )
    return _to_fastapi_response(result)


async def _handle_transparent_domain_proxy(full_path: str, request: Request) -> Response:
    if _is_reserved_control_plane_path(full_path):
        raise NotFoundError(f"未找到控制面接口: /{full_path.lstrip('/')}")

    raw_body = await request.body()
    result = await gateway_service.proxy_transparent_request(
        method=request.method,
        full_path=full_path,
        query_string=request.url.query,
        headers=dict(request.headers),
        raw_body=raw_body,
        app_key=None,
    )
    return _to_fastapi_response(result)


@gateway_router.post("/gw/{app_key}/{full_path:path}")
async def compat_prefix_proxy(app_key: str, full_path: str, request: Request) -> Response:
    return await _handle_compat_prefix_proxy(app_key, full_path, request)


@gateway_router.api_route(
    "/gw/{app_key}/{full_path:path}",
    methods=_EXTRA_PROXY_METHODS,
    include_in_schema=False,
)
async def compat_prefix_proxy_other_methods(app_key: str, full_path: str, request: Request) -> Response:
    return await _handle_compat_prefix_proxy(app_key, full_path, request)


@gateway_router.post("/{full_path:path}")
async def transparent_domain_proxy(full_path: str, request: Request) -> Response:
    return await _handle_transparent_domain_proxy(full_path, request)


@gateway_router.api_route(
    "/{full_path:path}",
    methods=_EXTRA_PROXY_METHODS,
    include_in_schema=False,
)
async def transparent_domain_proxy_other_methods(full_path: str, request: Request) -> Response:
    return await _handle_transparent_domain_proxy(full_path, request)
