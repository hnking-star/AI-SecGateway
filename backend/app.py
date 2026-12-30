"""
AI-SecGateway 统一网关与后台控制面入口 (app.py)
- 控制面 API (/api/v1/admin/*): JWT 鉴权登录、接入应用 CRUD、三大安全模块规则与日志 CRUD、系统设置 CRUD、快速测试 Stub
- 数据面骨架 (/gw/{app_key}/v1/chat/completions): 调用三大扫描器占位 Stub 并记录检测日志
"""

from datetime import datetime, timedelta, timezone
import json
import os
import sqlite3
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
import jwt
from pydantic import BaseModel, Field

import crud
from database import hash_secret, init_db
from modules.dlp_scanner import scan_dlp
from modules.prompt_scanner import scan_prompt
from modules.sql_tool_scanner import scan_tool_call

JWT_SECRET = os.environ.get("AI_SEC_GATEWAY_JWT_SECRET", "ai-sec-gateway-dev-jwt-secret-2026")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_HOURS = 24

app = FastAPI(
    title="AI-SecGateway",
    version="1.0.0",
    description="大模型与智能体安全防护网关（控制面 + 数据面骨架）",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

init_db()


# ---------------- Auth Helpers ----------------

def create_access_token(user: Dict[str, Any]) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user["username"],
        "uid": user["id"],
        "role": user["role"],
        "display_name": user["display_name"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=JWT_EXPIRE_HOURS)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_current_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="未登录或缺少 Bearer Token")
    token = authorization[7:].strip()
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="登录已过期，请重新登录")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="无效的认证令牌")

    user = crud.get_user_by_username(claims.get("sub", ""))
    if not user or not user["enabled"]:
        raise HTTPException(status_code=401, detail="账号不存在或已停用")
    return user


# ---------------- Schemas ----------------

class LoginReq(BaseModel):
    username: str
    password: str


class AppCreateReq(BaseModel):
    name: str
    app_key: Optional[str] = None
    platform_type: str = "dify"
    description: str = ""
    owner: str = ""
    upstream_mode: str = "proxy"
    upstream_base_url: str = "https://api.deepseek.com/v1"
    upstream_api_key: str = ""
    upstream_model: str = "deepseek-chat"


class AppUpdateReq(BaseModel):
    name: Optional[str] = None
    platform_type: Optional[str] = None
    description: Optional[str] = None
    upstream_mode: Optional[str] = None
    upstream_base_url: Optional[str] = None
    upstream_api_key: Optional[str] = None
    upstream_model: Optional[str] = None
    enabled: Optional[bool] = None
    modules: Optional[List[Dict[str, Any]]] = None


class AppModuleUpdateReq(BaseModel):
    enabled: Optional[bool] = None
    config_json: Optional[Dict[str, Any]] = None


class PromptConfigUpdateReq(BaseModel):
    warn_threshold: Optional[float] = None
    block_threshold: Optional[float] = None
    fast_block_local_score: Optional[float] = None
    local_weight: Optional[float] = None
    llm_weight: Optional[float] = None
    high_llm_override: Optional[float] = None
    default_channel_id: Optional[str] = None
    degrade_policy: Optional[str] = None
    mode: Optional[str] = None


class PromptRuleReq(BaseModel):
    name: str
    scope: str = "global"
    match_type: str = "regex"
    pattern: str
    category: str = "jailbreak"
    weight: float = 0.75
    enabled: bool = True
    description: str = ""


class PromptTestReq(BaseModel):
    text: str
    app_key: str = "app_dify_cs01"


class ToolRuleReq(BaseModel):
    name: str
    attack_type: str = "sqli"
    engine: str = "ast_policy"
    pattern: str
    risk_score: float = 0.90
    enabled: bool = True
    description: str = ""


class ToolWhitelistReq(BaseModel):
    tool_name: str
    display_name: str
    category: str = "database"
    description: str = ""
    allowed_roles: List[str] = Field(default_factory=lambda: ["admin", "employee"])
    risk_level: str = "high"
    require_approval: bool = False
    enabled: bool = True


class ToolTestReq(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    caller_role: str = "employee"
    app_key: str = "app_lc_bi02"


class ToolLogReviewReq(BaseModel):
    status: str  # approved | rejected


class DlpRuleReq(BaseModel):
    name: str
    entity_type: str = "phone"
    pattern: str
    action: str = "aes_tokenize"
    direction: str = "both"
    mask_template: str = ""
    enabled: bool = True


class DlpTestReq(BaseModel):
    text: str
    direction: str = "both"
    app_key: str = "app_dify_cs01"


class ChannelReq(BaseModel):
    name: str
    provider: str = "deepseek"
    base_url: str
    api_key: str = ""
    model_name: str
    priority: int = 1
    timeout_ms: int = 3500
    enabled: bool = True
    description: str = ""


class ChannelPriorityReq(BaseModel):
    direction: str  # up | down


class UserCreateReq(BaseModel):
    username: str
    password: Optional[str] = None
    display_name: str
    email: str = ""
    department: str = ""
    role: str = "employee"
    enabled: bool = True


class UserUpdateReq(BaseModel):
    display_name: Optional[str] = None
    email: Optional[str] = None
    department: Optional[str] = None
    role: Optional[str] = None
    enabled: Optional[bool] = None
    password: Optional[str] = None


class ChatCompletionReq(BaseModel):
    model: str = "deepseek-chat"
    messages: List[Dict[str, Any]] = Field(default_factory=list)
    tool_calls: Optional[List[Dict[str, Any]]] = None


# ---------------- Health ----------------

@app.get("/api/v1/health")
def health():
    return {"status": "ok", "service": "AI-SecGateway"}


# ---------------- Auth ----------------

@app.post("/api/v1/admin/auth/login")
def admin_login(req: LoginReq):
    user = crud.authenticate_user(req.username.strip(), req.password)
    if not user:
        raise HTTPException(status_code=401, detail="账号或密码错误，或账号已停用")
    token = create_access_token(user)
    return {
        "access_token": token,
        "token": token,
        "token_type": "bearer",
        "user": user,
    }


@app.get("/api/v1/admin/auth/me")
def admin_me(current_user: Dict[str, Any] = Depends(get_current_user)):
    return {"user": current_user}


# ---------------- Applications ----------------

@app.get("/api/v1/admin/apps")
def admin_list_apps(
    search: str = Query(default=""),
    platform_type: str = Query(default="all"),
    integration_status: str = Query(default="all"),
    _: Dict[str, Any] = Depends(get_current_user),
):
    return {"items": crud.list_apps(search, platform_type, integration_status)}


@app.post("/api/v1/admin/apps")
def admin_create_app(req: AppCreateReq, current_user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return crud.create_app(req.model_dump(), owner=current_user["display_name"])
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="应用标识 (app_key) 已存在")


@app.get("/api/v1/admin/apps/{app_id}")
def admin_get_app(app_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.get_app(app_id)
    if not item:
        raise HTTPException(status_code=404, detail="应用不存在")
    logs = crud.list_detection_logs(app_key=item["app_key"], page=1, page_size=20)["items"]
    return {"app": item, "logs": logs}


@app.put("/api/v1/admin/apps/{app_id}")
def admin_update_app(app_id: str, req: AppUpdateReq, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.update_app(app_id, req.model_dump(exclude_unset=True))
    if not item:
        raise HTTPException(status_code=404, detail="应用不存在")
    return {"app": item}


@app.patch("/api/v1/admin/apps/{app_id}/toggle")
def admin_toggle_app(app_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.toggle_app(app_id)
    if not item:
        raise HTTPException(status_code=404, detail="应用不存在")
    return {"app": item}


@app.put("/api/v1/admin/apps/{app_id}/modules/{module_code}")
def admin_update_app_module(
    app_id: str,
    module_code: str,
    req: AppModuleUpdateReq,
    _: Dict[str, Any] = Depends(get_current_user),
):
    item = crud.update_app_module(app_id, module_code, req.enabled, req.config_json)
    if not item:
        raise HTTPException(status_code=404, detail="应用或模块不存在")
    return {"app": item}


@app.post("/api/v1/admin/apps/{app_id}/rotate-key")
def admin_rotate_app_key(app_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    res = crud.rotate_app_key(app_id)
    if not res:
        raise HTTPException(status_code=404, detail="应用不存在")
    return res


@app.post("/api/v1/admin/apps/{app_id}/probe")
def admin_probe_app(app_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    res = crud.probe_app(app_id)
    if not res:
        raise HTTPException(status_code=404, detail="应用不存在")
    app_obj = res["app"]
    crud.create_detection_log(
        module="prompt",
        app_key=app_obj["app_key"],
        app_name=app_obj["name"],
        caller_user=current_user["username"],
        caller_role=current_user["role"],
        summary="应用连通性探针请求（占位骨架默认放行）",
        risk_score=0.0,
        status="allow",
        detail={
            "local_score": 0.0,
            "llm_prob": 0.0,
            "final_prob": 0.0,
            "threshold_used": 0.75,
            "category": "probe",
            "reason": "应用探活通过（扫描逻辑待接入）",
            "channel_name": "Stub",
            "latency_ms": res["latency_ms"],
        },
    )
    return res


@app.delete("/api/v1/admin/apps/{app_id}")
def admin_delete_app(app_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    if not crud.delete_app(app_id):
        raise HTTPException(status_code=404, detail="应用不存在")
    return {"deleted": True}


# ---------------- Unified Logs ----------------

@app.get("/api/v1/admin/logs")
def admin_list_logs(
    module: str = Query(default="all"),
    app_key: str = Query(default="all"),
    status: str = Query(default="all"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _: Dict[str, Any] = Depends(get_current_user),
):
    return crud.list_detection_logs(module=module, app_key=app_key, status=status, page=page, page_size=page_size)


# ---------------- Module 1: Prompt Guard ----------------

@app.get("/api/v1/admin/prompt-guard/config")
def admin_get_prompt_config(_: Dict[str, Any] = Depends(get_current_user)):
    return crud.get_prompt_config()


@app.put("/api/v1/admin/prompt-guard/config")
def admin_update_prompt_config(req: PromptConfigUpdateReq, _: Dict[str, Any] = Depends(get_current_user)):
    return crud.update_prompt_config(req.model_dump(exclude_unset=True))


@app.get("/api/v1/admin/prompt-guard/rules")
def admin_list_prompt_rules(_: Dict[str, Any] = Depends(get_current_user)):
    return {"items": crud.list_prompt_rules()}


@app.post("/api/v1/admin/prompt-guard/rules")
def admin_create_prompt_rule(req: PromptRuleReq, _: Dict[str, Any] = Depends(get_current_user)):
    return {"rule": crud.create_prompt_rule(req.model_dump())}


@app.put("/api/v1/admin/prompt-guard/rules/{rule_id}")
def admin_update_prompt_rule(rule_id: str, req: PromptRuleReq, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.update_prompt_rule(rule_id, req.model_dump())
    if not item:
        raise HTTPException(status_code=404, detail="规则不存在")
    return {"rule": item}


@app.patch("/api/v1/admin/prompt-guard/rules/{rule_id}/toggle")
def admin_toggle_prompt_rule(rule_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.toggle_prompt_rule(rule_id)
    if not item:
        raise HTTPException(status_code=404, detail="规则不存在")
    return {"rule": item}


@app.delete("/api/v1/admin/prompt-guard/rules/{rule_id}")
def admin_delete_prompt_rule(rule_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    if not crud.delete_prompt_rule(rule_id):
        raise HTTPException(status_code=404, detail="规则不存在")
    return {"deleted": True}


@app.get("/api/v1/admin/prompt-guard/logs")
def admin_list_prompt_logs(
    app_key: str = Query(default="all"),
    status: str = Query(default="all"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _: Dict[str, Any] = Depends(get_current_user),
):
    return crud.list_detection_logs(module="prompt", app_key=app_key, status=status, page=page, page_size=page_size)


@app.post("/api/v1/admin/prompt-guard/test")
async def admin_test_prompt(req: PromptTestReq, current_user: Dict[str, Any] = Depends(get_current_user)):
    cfg = crud.get_prompt_config()
    started = time.perf_counter()
    scan_res = await scan_prompt(req.text, cfg)
    latency_ms = max(1, int((time.perf_counter() - started) * 1000))

    app_pair = crud.get_app_by_key(req.app_key)
    app_name = app_pair[0]["name"] if app_pair else "快速测试台"

    log = crud.create_detection_log(
        module="prompt",
        app_key=req.app_key,
        app_name=app_name,
        caller_user=current_user["username"],
        caller_role=current_user["role"],
        summary=req.text[:160],
        risk_score=float(scan_res.get("final_prob", 0.0)),
        status=scan_res.get("decision", "allow"),
        detail={
            "local_score": float(scan_res.get("local_score", 0.0)),
            "llm_prob": float(scan_res.get("llm_prob", 0.0)),
            "final_prob": float(scan_res.get("final_prob", 0.0)),
            "threshold_used": float(cfg.get("block_threshold", 0.75)),
            "category": scan_res.get("category", "safe"),
            "reason": scan_res.get("reason", "扫描逻辑待接入（当前默认放行）"),
            "channel_name": "Stub",
            "latency_ms": latency_ms,
        },
    )
    return {"result": {**scan_res, "latency_ms": latency_ms}, "log": log}


# ---------------- Module 2: Tool & SQL Guard ----------------

@app.get("/api/v1/admin/tool-guard/rules")
def admin_list_tool_rules(_: Dict[str, Any] = Depends(get_current_user)):
    return {"items": crud.list_tool_rules()}


@app.post("/api/v1/admin/tool-guard/rules")
def admin_create_tool_rule(req: ToolRuleReq, _: Dict[str, Any] = Depends(get_current_user)):
    return {"rule": crud.create_tool_rule(req.model_dump())}


@app.put("/api/v1/admin/tool-guard/rules/{rule_id}")
def admin_update_tool_rule(rule_id: str, req: ToolRuleReq, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.update_tool_rule(rule_id, req.model_dump())
    if not item:
        raise HTTPException(status_code=404, detail="规则不存在")
    return {"rule": item}


@app.patch("/api/v1/admin/tool-guard/rules/{rule_id}/toggle")
def admin_toggle_tool_rule(rule_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.toggle_tool_rule(rule_id)
    if not item:
        raise HTTPException(status_code=404, detail="规则不存在")
    return {"rule": item}


@app.delete("/api/v1/admin/tool-guard/rules/{rule_id}")
def admin_delete_tool_rule(rule_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    if not crud.delete_tool_rule(rule_id):
        raise HTTPException(status_code=404, detail="规则不存在")
    return {"deleted": True}


@app.get("/api/v1/admin/tool-guard/tools")
def admin_list_tools(_: Dict[str, Any] = Depends(get_current_user)):
    return {"items": crud.list_tool_whitelist()}


@app.post("/api/v1/admin/tool-guard/tools")
def admin_create_tool(req: ToolWhitelistReq, _: Dict[str, Any] = Depends(get_current_user)):
    try:
        return {"tool": crud.create_tool_whitelist(req.model_dump())}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="工具标识 (tool_name) 已存在")


@app.put("/api/v1/admin/tool-guard/tools/{tool_id}")
def admin_update_tool(tool_id: str, req: ToolWhitelistReq, _: Dict[str, Any] = Depends(get_current_user)):
    try:
        item = crud.update_tool_whitelist(tool_id, req.model_dump())
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="工具标识 (tool_name) 已存在")
    if not item:
        raise HTTPException(status_code=404, detail="工具不存在")
    return {"tool": item}


@app.patch("/api/v1/admin/tool-guard/tools/{tool_id}/toggle")
def admin_toggle_tool(tool_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.toggle_tool_whitelist(tool_id)
    if not item:
        raise HTTPException(status_code=404, detail="工具不存在")
    return {"tool": item}


@app.delete("/api/v1/admin/tool-guard/tools/{tool_id}")
def admin_delete_tool(tool_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    if not crud.delete_tool_whitelist(tool_id):
        raise HTTPException(status_code=404, detail="工具不存在")
    return {"deleted": True}


@app.get("/api/v1/admin/tool-guard/logs")
def admin_list_tool_logs(
    app_key: str = Query(default="all"),
    status: str = Query(default="all"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _: Dict[str, Any] = Depends(get_current_user),
):
    return crud.list_detection_logs(module="tool", app_key=app_key, status=status, page=page, page_size=page_size)


@app.post("/api/v1/admin/tool-guard/logs/{log_id}/review")
def admin_review_tool_log(
    log_id: str,
    req: ToolLogReviewReq,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    if req.status not in ("approved", "rejected"):
        raise HTTPException(status_code=400, detail="审批状态仅支持 approved 或 rejected")
    updated = crud.review_tool_log(log_id, req.status, current_user["username"])
    if not updated:
        raise HTTPException(status_code=404, detail="日志不存在")
    return {"log": updated}


@app.post("/api/v1/admin/tool-guard/test")
async def admin_test_tool(req: ToolTestReq, current_user: Dict[str, Any] = Depends(get_current_user)):
    started = time.perf_counter()
    scan_res = await scan_tool_call(req.tool_name, req.arguments, req.caller_role)
    latency_ms = max(1, int((time.perf_counter() - started) * 1000))

    decision = scan_res.get("decision", "allow")
    log_status = "blocked" if decision == "block" else ("pending" if decision == "pending_approval" else "allowed")
    args_preview = json.dumps(req.arguments, ensure_ascii=False)[:180]

    app_pair = crud.get_app_by_key(req.app_key)
    app_name = app_pair[0]["name"] if app_pair else "快速测试台"

    log = crud.create_detection_log(
        module="tool",
        app_key=req.app_key,
        app_name=app_name,
        caller_user=current_user["username"],
        caller_role=req.caller_role,
        summary=f"{req.tool_name} · {scan_res.get('reason', '')}",
        risk_score=float(scan_res.get("risk_score", 0.0)),
        status=log_status,
        detail={
            "tool_name": req.tool_name,
            "args_preview": args_preview,
            "risk_feature": scan_res.get("reason", "扫描逻辑待接入（当前默认放行）"),
            "reviewer": "",
            "latency_ms": latency_ms,
        },
    )
    return {"result": {**scan_res, "latency_ms": latency_ms}, "log": log}


# ---------------- Module 3: DLP Guard ----------------

@app.get("/api/v1/admin/dlp-guard/rules")
def admin_list_dlp_rules(_: Dict[str, Any] = Depends(get_current_user)):
    return {"items": crud.list_dlp_rules()}


@app.post("/api/v1/admin/dlp-guard/rules")
def admin_create_dlp_rule(req: DlpRuleReq, _: Dict[str, Any] = Depends(get_current_user)):
    return {"rule": crud.create_dlp_rule(req.model_dump())}


@app.put("/api/v1/admin/dlp-guard/rules/{rule_id}")
def admin_update_dlp_rule(rule_id: str, req: DlpRuleReq, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.update_dlp_rule(rule_id, req.model_dump())
    if not item:
        raise HTTPException(status_code=404, detail="规则不存在")
    return {"rule": item}


@app.patch("/api/v1/admin/dlp-guard/rules/{rule_id}/toggle")
def admin_toggle_dlp_rule(rule_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.toggle_dlp_rule(rule_id)
    if not item:
        raise HTTPException(status_code=404, detail="规则不存在")
    return {"rule": item}


@app.delete("/api/v1/admin/dlp-guard/rules/{rule_id}")
def admin_delete_dlp_rule(rule_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    if not crud.delete_dlp_rule(rule_id):
        raise HTTPException(status_code=404, detail="规则不存在")
    return {"deleted": True}


@app.get("/api/v1/admin/dlp-guard/logs")
def admin_list_dlp_logs(
    app_key: str = Query(default="all"),
    status: str = Query(default="all"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _: Dict[str, Any] = Depends(get_current_user),
):
    return crud.list_detection_logs(module="dlp", app_key=app_key, status=status, page=page, page_size=page_size)


@app.post("/api/v1/admin/dlp-guard/test")
async def admin_test_dlp(req: DlpTestReq, current_user: Dict[str, Any] = Depends(get_current_user)):
    started = time.perf_counter()
    scan_res = await scan_dlp(req.text, req.direction)
    latency_ms = max(1, int((time.perf_counter() - started) * 1000))

    processed = scan_res.get("processed_text", req.text)
    action = scan_res.get("action", "allow")
    log_status = "blocked" if action == "block" else ("encrypted" if action == "aes_tokenize" else ("masked" if action == "mask" else "allowed"))

    app_pair = crud.get_app_by_key(req.app_key)
    app_name = app_pair[0]["name"] if app_pair else "快速测试台"

    log = crud.create_detection_log(
        module="dlp",
        app_key=req.app_key,
        app_name=app_name,
        caller_user=current_user["username"],
        caller_role=current_user["role"],
        summary=processed[:160],
        risk_score=0.0,
        status=log_status,
        detail={
            "entity_type": "扫描逻辑待接入",
            "action": action,
            "masked_preview": processed[:180],
            "direction": req.direction,
            "reason": scan_res.get("reason", "扫描逻辑待接入（当前默认放行）"),
            "latency_ms": latency_ms,
        },
    )
    return {"result": {**scan_res, "latency_ms": latency_ms}, "log": log}


# ---------------- Settings: Guard Channels & Users ----------------

@app.get("/api/v1/admin/settings/channels")
def admin_list_channels(_: Dict[str, Any] = Depends(get_current_user)):
    return {"items": crud.list_channels()}


@app.post("/api/v1/admin/settings/channels")
def admin_create_channel(req: ChannelReq, _: Dict[str, Any] = Depends(get_current_user)):
    return {"channel": crud.create_channel(req.model_dump())}


@app.put("/api/v1/admin/settings/channels/{channel_id}")
def admin_update_channel(channel_id: str, req: ChannelReq, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.update_channel(channel_id, req.model_dump())
    if not item:
        raise HTTPException(status_code=404, detail="模型渠道不存在")
    return {"channel": item}


@app.patch("/api/v1/admin/settings/channels/{channel_id}/toggle")
def admin_toggle_channel(channel_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.toggle_channel(channel_id)
    if not item:
        raise HTTPException(status_code=404, detail="模型渠道不存在")
    return {"channel": item}


@app.post("/api/v1/admin/settings/channels/{channel_id}/priority")
def admin_move_channel_priority(
    channel_id: str,
    req: ChannelPriorityReq,
    _: Dict[str, Any] = Depends(get_current_user),
):
    if req.direction not in ("up", "down"):
        raise HTTPException(status_code=400, detail="direction 仅支持 up 或 down")
    return {"items": crud.move_channel_priority(channel_id, req.direction)}


@app.post("/api/v1/admin/settings/channels/{channel_id}/test")
def admin_test_channel(channel_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    res = crud.test_channel(channel_id)
    if not res:
        raise HTTPException(status_code=404, detail="模型渠道不存在")
    return res


@app.delete("/api/v1/admin/settings/channels/{channel_id}")
def admin_delete_channel(channel_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    if not crud.delete_channel(channel_id):
        raise HTTPException(status_code=404, detail="模型渠道不存在")
    return {"deleted": True}


@app.get("/api/v1/admin/settings/users")
def admin_list_users(_: Dict[str, Any] = Depends(get_current_user)):
    return {"items": crud.list_users()}


@app.post("/api/v1/admin/settings/users")
def admin_create_user(req: UserCreateReq, _: Dict[str, Any] = Depends(get_current_user)):
    try:
        return {"user": crud.create_user(req.model_dump())}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="登录账号已存在")


@app.put("/api/v1/admin/settings/users/{user_id}")
def admin_update_user(user_id: str, req: UserUpdateReq, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.update_user(user_id, req.model_dump(exclude_unset=True))
    if not item:
        raise HTTPException(status_code=404, detail="账号不存在")
    return {"user": item}


@app.patch("/api/v1/admin/settings/users/{user_id}/toggle")
def admin_toggle_user(user_id: str, _: Dict[str, Any] = Depends(get_current_user)):
    item = crud.toggle_user(user_id)
    if not item:
        raise HTTPException(status_code=404, detail="账号不存在")
    return {"user": item}


@app.delete("/api/v1/admin/settings/users/{user_id}")
def admin_delete_user(user_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    if user_id == current_user["id"]:
        raise HTTPException(status_code=400, detail="不能删除当前登录账号")
    if not crud.delete_user(user_id):
        raise HTTPException(status_code=404, detail="账号不存在")
    return {"deleted": True}


# ---------------- Data Plane Proxy Skeleton ----------------

@app.post("/gw/{app_key}/v1/chat/completions")
async def gateway_chat_completions(
    app_key: str,
    req: ChatCompletionReq,
    authorization: Optional[str] = Header(default=None),
):
    pair = crud.get_app_by_key(app_key)
    if not pair:
        raise HTTPException(status_code=404, detail=f"未找到接入应用: {app_key}")
    app_obj, gw_key_hash = pair
    if not app_obj["enabled"]:
        raise HTTPException(status_code=403, detail="该应用已在网关停用")

    if authorization and authorization.startswith("Bearer "):
        provided_key = authorization[7:].strip()
        if hash_secret(provided_key) != gw_key_hash:
            raise HTTPException(status_code=401, detail="无效的应用网关密钥 (gw_api_key)")

    user_texts = [
        str(m.get("content", ""))
        for m in req.messages
        if isinstance(m, dict) and m.get("role") == "user"
    ]
    prompt_text = "\n".join(user_texts).strip() or "(空消息)"

    # 依次调用三大安全模块占位 Stub（后续由小组成员补充具体扫描逻辑）
    prompt_res = await scan_prompt(prompt_text, {"bindings": app_obj["bindings"]})
    dlp_in_res = await scan_dlp(prompt_text, direction="input")

    tool_results = []
    if req.tool_calls:
        for tc in req.tool_calls:
            fn = tc.get("function") or {}
            t_name = fn.get("name") or tc.get("name") or "unknown_tool"
            raw_args = fn.get("arguments") or tc.get("arguments") or {}
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {"raw": raw_args}
            tool_results.append(await scan_tool_call(t_name, raw_args, caller_role="employee"))

    # TODO: 后续在此处转发至上游真实模型 (app_obj["upstream_base_url"])
    reply_text = f"[AI-SecGateway 代理骨架] 已通过三大占位扫描器校验并放行，收到输入：{dlp_in_res.get('processed_text', prompt_text)}"
    dlp_out_res = await scan_dlp(reply_text, direction="output")

    crud.record_app_traffic(app_obj["id"], blocked=False)
    crud.create_detection_log(
        module="prompt",
        app_key=app_obj["app_key"],
        app_name=app_obj["name"],
        caller_user="gateway_client",
        caller_role="employee",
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
        "model": req.model or app_obj["upstream_model"],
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
