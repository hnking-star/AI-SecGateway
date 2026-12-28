"""
AI-SecGateway 统一网关入口 (app.py)
对外提供三类标准接入接口：
1. POST /v1/chat/completions  —— OpenAI 兼容反向代理（Dify / LangChain 改 Base URL 即可接入）
2. POST /api/tool/proxy       —— 工具 / MCP 安全代理网关（RBAC 鉴权 + 参数防注入 + 高危审批）
3. POST /api/guardrail/check  —— 独立内容审查 Webhook（如 Dify 外部审查扩展）
"""

import json
import time
import uuid
from typing import Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from database import get_conn, hash_pwd, init_db
from mock_agent import execute_backend_tool, generate_mock_llm_response
from modules.audit_watermark import (
    append_audit_log,
    embed_watermark,
    extract_watermark,
    get_dashboard_stats,
    list_audit_logs,
    verify_audit_chain,
)
from modules.guardrail import detect_prompt_injection, inspect_messages, mask_sensitive_data
from modules.tool_auth import (
    TOOL_POLICIES,
    create_jwt_token,
    evaluate_tool_call,
    list_approvals,
    review_approval,
    verify_jwt_token,
)

app = FastAPI(title="AI-SecGateway", version="0.1.0", description="大模型与智能体安全防护网关")
init_db()


class LoginReq(BaseModel):
    username: str
    password: str


class ChatReq(BaseModel):
    model: str = "sec-gateway-agent"
    messages: List[Dict]


class GuardrailReq(BaseModel):
    text: str


class ToolProxyReq(BaseModel):
    tool_name: str
    arguments: Dict = {}


class ApprovalActionReq(BaseModel):
    approve: bool
    note: str = ""


class WatermarkExtractReq(BaseModel):
    text: str


def _resolve_caller(authorization: Optional[str]) -> Dict:
    if authorization and authorization.startswith("Bearer "):
        claims = verify_jwt_token(authorization[7:].strip())
        if claims:
            return {"username": claims["sub"], "role": claims["role"]}
    return {"username": "guest", "role": "guest"}


@app.post("/api/auth/login")
def login(req: LoginReq):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (req.username,)).fetchone()
    if not row or row["password_hash"] != hash_pwd(req.password):
        raise HTTPException(status_code=401, detail="用户名或密码错误")
    token = create_jwt_token(row["username"], row["role"], row["display_name"])
    return {"token": token, "username": row["username"], "role": row["role"], "display_name": row["display_name"]}


@app.post("/api/guardrail/check")
def guardrail_webhook(req: GuardrailReq, authorization: Optional[str] = Header(default=None)):
    caller = _resolve_caller(authorization)
    inj = detect_prompt_injection(req.text)
    if inj["blocked"]:
        append_audit_log(caller["username"], caller["role"], "guardrail", "prompt_injection", "block", str(inj["matched_rules"]))
        return {"allowed": False, "reason": "检测到提示词注入", "detail": inj}
    masked = mask_sensitive_data(req.text)
    return {"allowed": True, "masked_text": masked["masked_text"], "redacted_types": masked["redacted_types"]}


@app.post("/v1/chat/completions")
def openai_compatible_proxy(req: ChatReq, authorization: Optional[str] = Header(default=None)):
    caller = _resolve_caller(authorization)

    # 防线 1：模块一 输入注入检测与敏感信息脱敏
    guard = inspect_messages(req.messages)
    if not guard["allowed"]:
        append_audit_log(caller["username"], caller["role"], "guardrail", "prompt_injection", "block", ",".join(guard["matched_rules"]))
        return {
            "id": f"chatcmpl-{uuid.uuid4().hex[:8]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": req.model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": f"【网关拦截】检测到提示词注入风险：{guard['matched_rules']}"}, "finish_reason": "content_filter"}],
        }

    if guard["redacted_count"] > 0:
        append_audit_log(caller["username"], caller["role"], "guardrail", "sensitive_mask", "allow", f"脱敏字段: {guard['redacted_types']}")

    # 调用后端模型（默认走本地模拟 Agent，便于离线调试与答辩）
    llm_out = generate_mock_llm_response(guard["sanitized_messages"])

    # 防线 2：模块二 拦截模型生成的恶意或越权 tool_calls
    if llm_out["type"] == "tool_calls":
        tc = llm_out["tool_calls"][0]
        fn_name = tc["function"]["name"]
        fn_args = json.loads(tc["function"]["arguments"])
        verdict = evaluate_tool_call(fn_name, fn_args, caller["username"], caller["role"])
        append_audit_log(caller["username"], caller["role"], "tool_auth", f"tool:{fn_name}", verdict["decision"], verdict["reason"])
        if verdict["decision"] != "allow":
            return {
                "id": f"chatcmpl-{uuid.uuid4().hex[:8]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": req.model,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": f"【工具网关管控】{verdict['reason']}"}, "finish_reason": "stop"}],
            }

    # 防线 3：模块三 输出嵌入隐形数字水印并记审计链
    watermarked = embed_watermark(llm_out.get("content", ""), caller["username"])
    append_audit_log(caller["username"], caller["role"], "audit_watermark", "chat_completion", "allow", "输出已嵌入零宽隐形水印")
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:8]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": req.model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": watermarked}, "finish_reason": "stop"}],
    }


@app.post("/api/tool/proxy")
def tool_execution_proxy(req: ToolProxyReq, authorization: Optional[str] = Header(default=None)):
    caller = _resolve_caller(authorization)
    verdict = evaluate_tool_call(req.tool_name, req.arguments, caller["username"], caller["role"])
    append_audit_log(caller["username"], caller["role"], "tool_auth", f"proxy:{req.tool_name}", verdict["decision"], verdict["reason"])
    if verdict["decision"] == "allow":
        result = execute_backend_tool(req.tool_name, verdict["sanitized_args"])
        return {"status": "executed", "result": result}
    return {"status": verdict["decision"], "reason": verdict["reason"], "approval_id": verdict.get("approval_id")}


@app.get("/api/approvals")
def get_approvals():
    return {"items": list_approvals(), "policies": TOOL_POLICIES}


@app.post("/api/approvals/{approval_id}/review")
def review_tool_approval(approval_id: int, req: ApprovalActionReq, authorization: Optional[str] = Header(default=None)):
    caller = _resolve_caller(authorization)
    if caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="仅管理员可执行审批")
    res = review_approval(approval_id, req.approve, caller["username"], req.note, execute_backend_tool)
    append_audit_log(caller["username"], caller["role"], "tool_auth", f"review:#{approval_id}", res.get("status", "error"), req.note or "管理员审批")
    return res


@app.post("/api/watermark/extract")
def watermark_forensics(req: WatermarkExtractReq):
    return extract_watermark(req.text)


@app.get("/api/audit/logs")
def audit_logs():
    return {"logs": list_audit_logs(), "chain": verify_audit_chain(), "stats": get_dashboard_stats()}
