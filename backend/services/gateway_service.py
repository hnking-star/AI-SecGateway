"""数据面网关代理业务逻辑服务（串联三大占位扫描器并持久化日志）。"""

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from core.database import hash_secret
from core.exceptions import ForbiddenError, NotFoundError, UnauthorizedError
from modules.dlp_scanner import scan_dlp
from modules.prompt_scanner import scan_prompt
from modules.sql_tool_scanner import scan_tool_call
from repositories import app_repo, log_repo


async def proxy_chat_completions(
    *,
    app_key: str,
    model: str,
    messages: List[Dict[str, Any]],
    tool_calls: Optional[List[Dict[str, Any]]],
    authorization: Optional[str],
) -> Dict[str, Any]:
    pair = app_repo.get_by_key(app_key)
    if not pair:
        raise NotFoundError(f"未找到接入应用: {app_key}")
    app_obj, gw_key_hash = pair
    if not app_obj["enabled"]:
        raise ForbiddenError("该应用已在网关停用")

    if authorization and authorization.startswith("Bearer "):
        provided_key = authorization[7:].strip()
        if hash_secret(provided_key) != gw_key_hash:
            raise UnauthorizedError("无效的应用网关密钥 (gw_api_key)")

    user_texts = [
        str(m.get("content", ""))
        for m in messages
        if isinstance(m, dict) and m.get("role") == "user"
    ]
    prompt_text = "\n".join(user_texts).strip() or "(空消息)"

    # 依次调用三大安全模块占位 Stub（后续由小组成员补充具体扫描逻辑）
    prompt_res = await scan_prompt(prompt_text, {"bindings": app_obj["bindings"]})
    dlp_in_res = await scan_dlp(prompt_text, direction="input")

    tool_results: List[Dict[str, Any]] = []
    if tool_calls:
        for tc in tool_calls:
            fn = tc.get("function") or {}
            t_name = fn.get("name") or tc.get("name") or "unknown_tool"
            raw_args = fn.get("arguments") or tc.get("arguments") or {}
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {"raw": raw_args}
            tool_results.append(await scan_tool_call(t_name, raw_args, caller_role="customer"))

    # TODO: 后续在此处转发至上游真实模型 (app_obj["upstream_base_url"])
    reply_text = (
        "[AI-SecGateway 代理骨架] 已通过三大占位扫描器校验并放行，收到输入："
        f"{dlp_in_res.get('processed_text', prompt_text)}"
    )
    dlp_out_res = await scan_dlp(reply_text, direction="output")

    app_repo.record_traffic(app_obj["id"], blocked=False)
    log_repo.create_log(
        module="prompt",
        app_key=app_obj["app_key"],
        app_name=app_obj["name"],
        caller_user="gateway_client",
        caller_role="customer",
        summary=prompt_text[:160],
        risk_score=float(prompt_res.get("final_prob", 0.0)),
        status=prompt_res.get("decision", "allow"),
        detail={
            "local_score": float(prompt_res.get("local_score", 0.0)),
            "llm_prob": float(prompt_res.get("llm_prob", 0.0)),
            "final_prob": float(prompt_res.get("final_prob", 0.0)),
            "category": prompt_res.get("category", "safe"),
            "reason": prompt_res.get("reason", "扫描逻辑待接入（当前默认放行）"),
            "channel_name": "Gateway-Stub",
            "tool_checks": len(tool_results),
        },
    )

    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:10]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model or app_obj["upstream_model"],
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": dlp_out_res.get("processed_text", reply_text)},
                "finish_reason": "stop",
            }
        ],
        "security_meta": {
            "prompt_guard": prompt_res,
            "dlp_input": dlp_in_res,
            "tool_guard": tool_results,
            "dlp_output": dlp_out_res,
        },
    }
