"""数据面网关代理控制器 (/gw/{app_key}/v1/chat/completions)。"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Header

from schemas.log import ChatCompletionRequest
from services import gateway_service

gateway_router = APIRouter(tags=["Data Plane Gateway"])


@gateway_router.post("/gw/{app_key}/v1/chat/completions")
async def chat_completions(
    app_key: str,
    req: ChatCompletionRequest,
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    return await gateway_service.proxy_chat_completions(
        app_key=app_key,
        model=req.model,
        messages=req.messages,
        tool_calls=req.tool_calls,
        authorization=authorization,
    )
