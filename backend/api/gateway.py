"""数据面网关代理控制器 (/gw/{app_key}/v1/chat/completions, /gw/{app_key}/tool/proxy)。"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Header

from schemas.log import ChatCompletionRequest, ToolProxyRequest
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
        tool_outputs=req.tool_outputs,
        tools=req.tools,
        caller_user=req.caller_user,
        caller_role=req.caller_role,
        mock_scenario=req.mock_scenario,
        authorization=authorization,
    )


@gateway_router.post("/gw/{app_key}/tool/proxy")
async def tool_proxy(
    app_key: str,
    req: ToolProxyRequest,
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    return await gateway_service.proxy_tool_call(
        app_key=app_key,
        tool_name=req.tool_name,
        arguments=req.arguments,
        caller_user=req.caller_user,
        caller_role=req.caller_role,
        tool_output=req.tool_output,
        authorization=authorization,
    )
