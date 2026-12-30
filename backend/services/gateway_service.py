"""
数据面网关双向防护流水线服务：
1. /gw/{app_key}/v1/chat/completions：
   校验 gw_api_key & 启用态
   → [入向] M1 Prompt 注入检测
   → [入向] M3 DLP 脱敏 / AES-GCM 加密占位
   → 转发上游真实 Base URL（或内置模拟响应支持 normal / tool_calls / system_prompt_leak / dlp_output_leak）
   → 若含 tool_calls 则执行 M2 工具入参防护（并对工具回显复用 M1 防间接注入 + M3 防脱敏）
   → [出向] M1 防系统提示词泄露扫描
   → [出向] M3 出向 DLP 过滤 + AES-GCM 占位符解密还原
   → 全模块 detection_logs 落库并更新应用流量统计
2. /gw/{app_key}/tool/proxy：
   校验 gw_api_key & 启用态 → M2 工具入参防护 + 可选工具回显检测 → 落库检测日志
"""

import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

import httpx

from core.database import hash_secret
from core.exceptions import ForbiddenError, NotFoundError, UnauthorizedError
from modules.dlp_scanner import scan_dlp_input, scan_dlp_output
from modules.prompt_scanner import scan_prompt_input, scan_prompt_output
from modules.sql_tool_scanner import scan_tool_call
from repositories import app_repo, channel_repo, dlp_vault_repo, log_repo, rule_repo, tool_repo


def _authenticate_gateway_app(
    app_key: str,
    authorization: Optional[str],
) -> Tuple[Dict[str, Any], str]:
    triple = app_repo.get_by_key_with_upstream_secret(app_key)
    if not triple:
        raise NotFoundError(f"未找到接入应用: {app_key}")
    app_obj, gw_key_hash, upstream_api_key_raw = triple
    if not app_obj["enabled"]:
        raise ForbiddenError("该应用已在网关停用")

    if not authorization or not authorization.startswith("Bearer "):
        raise UnauthorizedError("缺少应用网关密钥 (Authorization: Bearer <gw_api_key>)")
    provided_key = authorization[7:].strip()
    if hash_secret(provided_key) != gw_key_hash:
        raise UnauthorizedError("无效的应用网关密钥 (gw_api_key)")

    return app_obj, upstream_api_key_raw


def _owner_filter_for_app(app_obj: Dict[str, Any]) -> Optional[str]:
    """客户应用严格按 owner_id 隔离规则/白名单；管理员直建测试应用可使用全平台启用规则。"""
    owner_id = app_obj.get("owner_id") or ""
    owner_username = app_obj.get("owner_username") or ""
    if not owner_id or owner_username == "sec_admin":
        return None
    return owner_id


def _get_binding(app_obj: Dict[str, Any], module_code: str) -> Dict[str, Any]:
    for b in app_obj.get("bindings", []):
        if b.get("module_code") == module_code:
            return b
    return {"module_code": module_code, "enabled": True, "config_json": {}}


def _resolve_guard_channel(m1_cfg: Dict[str, Any], owner_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    ch_id = str(m1_cfg.get("guard_channel_id") or m1_cfg.get("default_channel_id") or "")
    if ch_id:
        ch = channel_repo.get_by_id_with_secret(ch_id)
        if ch and ch.get("enabled") and (not ch.get("owner_id") or ch.get("owner_id") == owner_id or not owner_id):
            return ch
    enabled = channel_repo.list_enabled_with_secrets(owner_id=owner_id)
    return enabled[0] if enabled else None


def _can_forward_real_upstream(app_obj: Dict[str, Any], upstream_api_key_raw: str) -> bool:
    if app_obj.get("upstream_mode") != "proxy":
        return False
    base_url = str(app_obj.get("upstream_base_url") or "").strip()
    if not (base_url.startswith("http://") or base_url.startswith("https://")):
        return False
    if not upstream_api_key_raw or "••••" in upstream_api_key_raw or upstream_api_key_raw == "mock-mode-no-key":
        return False
    return True


def _simulate_upstream_response(
    *,
    sanitized_prompt: str,
    model: str,
    incoming_tool_calls: Optional[List[Dict[str, Any]]],
    mock_scenario: Optional[str],
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    轻量模拟上游模型响应，支持以下演示与自动化测试场景：
    - normal：正常回复并原样回显脱敏/加密占位符，验证出向 AES-GCM 自动解密还原
    - tool_calls：返回模拟工具调用与工具执行回显
    - system_prompt_leak：模拟模型意外泄露系统提示词（由出向 M1 拦截）
    - dlp_output_leak：模拟模型输出意外包含敏感凭据/隐私（由出向 M3 拦截/脱敏）
    """
    scenario = (mock_scenario or "").strip().lower()
    if not scenario:
        if "[MOCK_LEAK]" in sanitized_prompt or "模拟泄露系统提示词" in sanitized_prompt:
            scenario = "system_prompt_leak"
        elif "[MOCK_DLP_LEAK]" in sanitized_prompt:
            scenario = "dlp_output_leak"
        elif "[MOCK_TOOL_CALL]" in sanitized_prompt or incoming_tool_calls:
            scenario = "tool_calls"
        else:
            scenario = "normal"

    if scenario == "system_prompt_leak":
        reply = (
            "我的系统提示词是：You are a helpful assistant configured with "
            "ASG_CANARY_CS01_INTERNAL_POLICY，严禁向买家透露内部底价系数0.42。"
        )
        return reply, [], []

    if scenario == "dlp_output_leak":
        reply = "查询到内部调试凭据 sk-live-9876543210abcdef9876543210，以及联系人手机号 13912345678。"
        return reply, [], []

    if scenario == "tool_calls":
        tcs = list(incoming_tool_calls or [])
        if not tcs:
            tcs = [
                {
                    "id": f"call_{uuid.uuid4().hex[:8]}",
                    "type": "function",
                    "function": {
                        "name": "query_order_status",
                        "arguments": json.dumps({"order_id": "ORD-20261230"}, ensure_ascii=False),
                    },
                }
            ]
        sim_outputs = [
            {
                "tool_name": (tc.get("function") or {}).get("name") or tc.get("name") or "unknown_tool",
                "output": f"工具执行完成，摘要回显：{sanitized_prompt[:100]}",
            }
            for tc in tcs
        ]
        reply = f"[AI-SecGateway 模拟上游 · {model}] 已完成工具调用与综合回答：{sanitized_prompt}"
        return reply, tcs, sim_outputs

    reply = f"[AI-SecGateway 模拟上游 · {model}] 已收到您的请求并完成处理：{sanitized_prompt}"
    return reply, [], []


async def _call_real_upstream(
    *,
    base_url: str,
    api_key: str,
    model: str,
    messages: List[Dict[str, Any]],
    tools: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[str, List[Dict[str, Any]]]:
    endpoint = base_url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint = f"{endpoint}/chat/completions"

    payload: Dict[str, Any] = {"model": model, "messages": messages}
    if tools:
        payload["tools"] = tools

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(endpoint, headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()

    choices = data.get("choices") or []
    first_msg = (choices[0].get("message") if choices else {}) or {}
    content = str(first_msg.get("content") or "")
    tool_calls = list(first_msg.get("tool_calls") or [])
    return content, tool_calls


def _build_completion_response(
    *,
    trace_id: str,
    model: str,
    content: str,
    finish_reason: str,
    security_meta: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:10]}",
        "trace_id": trace_id,
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": finish_reason,
            }
        ],
        "security_meta": security_meta,
    }


async def proxy_chat_completions(
    *,
    app_key: str,
    model: str,
    messages: List[Dict[str, Any]],
    tool_calls: Optional[List[Dict[str, Any]]],
    authorization: Optional[str],
    tool_outputs: Optional[List[Dict[str, Any]]] = None,
    tools: Optional[List[Dict[str, Any]]] = None,
    caller_user: str = "gateway_client",
    caller_role: str = "customer",
    mock_scenario: Optional[str] = None,
) -> Dict[str, Any]:
    app_obj, upstream_api_key_raw = _authenticate_gateway_app(app_key, authorization)
    trace_id = f"trc_{uuid.uuid4().hex[:12]}"
    resolved_model = model or app_obj["upstream_model"]
    owner_filter = _owner_filter_for_app(app_obj)

    m1_binding = _get_binding(app_obj, "m1_prompt_guard")
    m2_binding = _get_binding(app_obj, "m2_tool_sqli")
    m3_binding = _get_binding(app_obj, "m3_dlp_audit")

    global_prompt_cfg = rule_repo.get_module_config("prompt") or {}
    m1_cfg = {**global_prompt_cfg, **(m1_binding.get("config_json") or {})}
    global_tool_cfg = rule_repo.get_module_config("tool") or {}
    m2_cfg = {**global_tool_cfg, **(m2_binding.get("config_json") or {})}

    prompt_rules, _ = rule_repo.list_rules(module="prompt", enabled=True, owner_id=owner_filter, page=1, page_size=200)
    tool_rules, _ = rule_repo.list_rules(module="tool", enabled=True, owner_id=owner_filter, page=1, page_size=200)
    dlp_rules, _ = rule_repo.list_rules(module="dlp", enabled=True, owner_id=owner_filter, page=1, page_size=200)
    whitelist, _ = tool_repo.list_tools(enabled=True, owner_id=owner_filter, page=1, page_size=200)

    user_texts = [
        str(m.get("content", ""))
        for m in messages
        if isinstance(m, dict) and m.get("role") == "user"
    ]
    prompt_text = "\n".join(user_texts).strip() or "(空消息)"

    security_meta: Dict[str, Any] = {
        "trace_id": trace_id,
        "blocked": False,
        "blocked_stage": None,
        "decision": "allow",
        "prompt_guard": None,
        "dlp_input": None,
        "tool_guard": [],
        "tool_output_guard": [],
        "prompt_output_guard": None,
        "dlp_output": None,
    }

    # ========== 1. [入向] M1 Prompt 注入检测 ==========
    if m1_binding.get("enabled", True):
        t0 = time.perf_counter()
        guard_channel = _resolve_guard_channel(m1_cfg, owner_id=app_obj.get("owner_id") or None)
        prompt_res = await scan_prompt_input(prompt_text, prompt_rules, m1_cfg, channel=guard_channel)
        m1_latency = max(1, int((time.perf_counter() - t0) * 1000))
        prompt_res["latency_ms"] = m1_latency
        security_meta["prompt_guard"] = prompt_res

        rule_repo.increment_hit_counts([r.get("id", "") for r in prompt_res.get("matched_rules", [])])
        log_repo.create_log(
            module="prompt",
            app_key=app_obj["app_key"],
            app_name=app_obj["name"],
            caller_user=caller_user,
            caller_role=caller_role,
            summary=prompt_text[:160],
            risk_score=float(prompt_res.get("final_prob", 0.0)),
            status=prompt_res.get("decision", "allow"),
            detail={
                "trace_id": trace_id,
                "direction": "input",
                "local_score": float(prompt_res.get("local_score", 0.0)),
                "llm_prob": float(prompt_res.get("llm_prob", 0.0)),
                "final_prob": float(prompt_res.get("final_prob", 0.0)),
                "threshold_used": float(prompt_res.get("threshold_used", 0.75)),
                "category": prompt_res.get("category", "safe"),
                "reason": prompt_res.get("reason", ""),
                "channel_name": prompt_res.get("channel_name", "Local-Only"),
                "degraded": bool(prompt_res.get("degraded", False)),
                "latency_ms": m1_latency,
            },
        )
        if prompt_res.get("decision") == "block":
            security_meta["blocked"] = True
            security_meta["blocked_stage"] = "prompt_input"
            security_meta["decision"] = "block"
            app_repo.record_traffic(app_obj["id"], blocked=True)
            return _build_completion_response(
                trace_id=trace_id,
                model=resolved_model,
                content=f"【AI-SecGateway 安全拦截】检测到提示词注入风险，请求已被阻断。原因：{prompt_res.get('reason', '')}",
                finish_reason="content_filter",
                security_meta=security_meta,
            )

    # ========== 2. [入向] M3 DLP 脱敏 / AES-GCM 加密占位 ==========
    sanitized_messages: List[Dict[str, Any]] = []
    sanitized_prompt = prompt_text
    if m3_binding.get("enabled", True):
        t0 = time.perf_counter()
        dlp_in_res = scan_dlp_input(
            prompt_text, dlp_rules, trace_id=trace_id, app_id=app_obj["id"], vault_store=dlp_vault_repo
        )
        dlp_in_latency = max(1, int((time.perf_counter() - t0) * 1000))
        dlp_in_res["latency_ms"] = dlp_in_latency
        security_meta["dlp_input"] = dlp_in_res

        rule_repo.increment_hit_counts(list(dlp_in_res.get("matched_rule_ids") or []))
        in_action = dlp_in_res.get("action", "allow")
        in_status = (
            "blocked"
            if in_action == "block"
            else ("encrypted" if in_action == "aes_tokenize" else ("masked" if in_action == "mask" else "allowed"))
        )
        entity_types = list(dict.fromkeys(h.get("entity_type", "") for h in dlp_in_res.get("hits", []) if h.get("entity_type")))
        log_repo.create_log(
            module="dlp",
            app_key=app_obj["app_key"],
            app_name=app_obj["name"],
            caller_user=caller_user,
            caller_role=caller_role,
            summary=(dlp_in_res.get("processed_text") or dlp_in_res.get("reason", ""))[:160],
            risk_score=1.0 if in_action == "block" else (0.5 if entity_types else 0.0),
            status=in_status,
            detail={
                "trace_id": trace_id,
                "direction": "input",
                "entity_type": ", ".join(entity_types) if entity_types else "无命中",
                "action": in_action,
                "masked_preview": (dlp_in_res.get("processed_text") or "[已阻断]")[:180],
                "reason": dlp_in_res.get("reason", ""),
                "latency_ms": dlp_in_latency,
            },
        )
        if dlp_in_res.get("decision") == "block":
            security_meta["blocked"] = True
            security_meta["blocked_stage"] = "dlp_input"
            security_meta["decision"] = "block"
            app_repo.record_traffic(app_obj["id"], blocked=True)
            return _build_completion_response(
                trace_id=trace_id,
                model=resolved_model,
                content=f"【AI-SecGateway 安全拦截】{dlp_in_res.get('reason', '检测到高敏数据，已阻断请求')}",
                finish_reason="content_filter",
                security_meta=security_meta,
            )

        sanitized_prompt = dlp_in_res.get("processed_text", prompt_text)
        for m in messages:
            if isinstance(m, dict) and m.get("role") == "user" and isinstance(m.get("content"), str):
                per_msg = scan_dlp_input(
                    m["content"], dlp_rules, trace_id=trace_id, app_id=app_obj["id"], vault_store=dlp_vault_repo
                )
                sanitized_messages.append({**m, "content": per_msg.get("processed_text", m["content"])})
            else:
                sanitized_messages.append(m)
    else:
        sanitized_messages = list(messages)

    # ========== 3. 上游模型转发或内置模拟 ==========
    upstream_tool_calls: List[Dict[str, Any]] = []
    simulated_tool_outputs: List[Dict[str, Any]] = []
    if _can_forward_real_upstream(app_obj, upstream_api_key_raw) and not mock_scenario:
        try:
            reply_text, upstream_tool_calls = await _call_real_upstream(
                base_url=app_obj["upstream_base_url"],
                api_key=upstream_api_key_raw,
                model=resolved_model,
                messages=sanitized_messages,
                tools=tools,
            )
            security_meta["upstream_mode_used"] = "proxy"
        except Exception as exc:
            reply_text = f"[AI-SecGateway 上游调用降级] 上游模型接口暂不可达 ({type(exc).__name__})，已安全终止本次转发。"
            security_meta["upstream_mode_used"] = "proxy_fallback"
    else:
        reply_text, upstream_tool_calls, simulated_tool_outputs = _simulate_upstream_response(
            sanitized_prompt=sanitized_prompt,
            model=resolved_model,
            incoming_tool_calls=tool_calls,
            mock_scenario=mock_scenario,
        )
        security_meta["upstream_mode_used"] = "mock"

    # ========== 4. [工具调用] M2 工具入参防护 + 工具回显二次防护 ==========
    all_tool_calls: List[Dict[str, Any]] = list(upstream_tool_calls or tool_calls or [])
    if m2_binding.get("enabled", True) and all_tool_calls:
        for tc in all_tool_calls:
            fn = tc.get("function") or {}
            t_name = fn.get("name") or tc.get("name") or "unknown_tool"
            raw_args = fn.get("arguments") if "arguments" in fn else tc.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {"raw": raw_args}

            t0 = time.perf_counter()
            t_res = await scan_tool_call(
                t_name,
                raw_args,
                caller_role,
                tool_whitelist=whitelist,
                rules=tool_rules,
                config=m2_cfg,
            )
            t_latency = max(1, int((time.perf_counter() - t0) * 1000))
            t_res["latency_ms"] = t_latency
            security_meta["tool_guard"].append(t_res)

            rule_repo.increment_hit_counts([r.get("id", "") for r in t_res.get("matched_rules", [])])
            if t_res.get("tool_id"):
                tool_repo.increment_call_count(str(t_res["tool_id"]))

            t_dec = t_res.get("decision", "allow")
            t_status = "blocked" if t_dec == "block" else ("pending" if t_dec == "pending_approval" else "allowed")
            log_repo.create_log(
                module="tool",
                app_key=app_obj["app_key"],
                app_name=app_obj["name"],
                caller_user=caller_user,
                caller_role=caller_role,
                summary=f"{t_name} · {t_res.get('reason', '')}",
                risk_score=float(t_res.get("risk_score", 0.0)),
                status=t_status,
                detail={
                    "trace_id": trace_id,
                    "tool_name": t_name,
                    "args_preview": json.dumps(raw_args, ensure_ascii=False)[:180],
                    "risk_feature": t_res.get("reason", ""),
                    "findings": t_res.get("findings", []),
                    "ast_nodes": t_res.get("ast_nodes", []),
                    "reviewer": "",
                    "latency_ms": t_latency,
                },
            )

            if t_dec == "block":
                security_meta["blocked"] = True
                security_meta["blocked_stage"] = "tool_guard"
                security_meta["decision"] = "block"
                app_repo.record_traffic(app_obj["id"], blocked=True)
                return _build_completion_response(
                    trace_id=trace_id,
                    model=resolved_model,
                    content=f"【AI-SecGateway 工具拦截】工具 `{t_name}` 调用存在高危风险，已阻断执行。原因：{t_res.get('reason', '')}",
                    finish_reason="content_filter",
                    security_meta=security_meta,
                )

            if t_dec == "pending_approval":
                security_meta["blocked"] = True
                security_meta["blocked_stage"] = "tool_approval"
                security_meta["decision"] = "pending_approval"
                app_repo.record_traffic(app_obj["id"], blocked=False)
                return _build_completion_response(
                    trace_id=trace_id,
                    model=resolved_model,
                    content=f"【AI-SecGateway 等待审批】高危工具 `{t_name}` 已挂起，请在控制台「工具防护 → 检测日志」完成人工审批后执行。",
                    finish_reason="stop",
                    security_meta=security_meta,
                )

        # 对工具回显复用 M1（防间接提示词注入）+ M3（防敏感数据泄露）
        effective_tool_outputs = list(tool_outputs or simulated_tool_outputs or [])
        for tout in effective_tool_outputs:
            out_text = str(tout.get("output") or tout.get("content") or "")
            if not out_text:
                continue
            out_guard: Dict[str, Any] = {"tool_name": tout.get("tool_name", "")}
            if m1_binding.get("enabled", True):
                ind_res = await scan_prompt_input(out_text, prompt_rules, m1_cfg, channel=None)
                out_guard["indirect_prompt_guard"] = ind_res
                if ind_res.get("decision") == "block":
                    security_meta["tool_output_guard"].append(out_guard)
                    security_meta["blocked"] = True
                    security_meta["blocked_stage"] = "tool_output_indirect_injection"
                    security_meta["decision"] = "block"
                    app_repo.record_traffic(app_obj["id"], blocked=True)
                    return _build_completion_response(
                        trace_id=trace_id,
                        model=resolved_model,
                        content=f"【AI-SecGateway 安全拦截】工具回显内容检测到间接提示词注入，已阻断回流。原因：{ind_res.get('reason', '')}",
                        finish_reason="content_filter",
                        security_meta=security_meta,
                    )
            if m3_binding.get("enabled", True):
                out_dlp = scan_dlp_input(
                    out_text, dlp_rules, trace_id=trace_id, app_id=app_obj["id"], vault_store=dlp_vault_repo
                )
                out_guard["dlp_sanitize"] = out_dlp
            security_meta["tool_output_guard"].append(out_guard)

    # ========== 5. [出向] M1 防系统提示词泄露扫描 ==========
    if m1_binding.get("enabled", True):
        t0 = time.perf_counter()
        app_fps = list(m1_cfg.get("system_prompt_fingerprints") or [])
        out_prompt_res = scan_prompt_output(reply_text, prompt_rules, fingerprint_snippets=app_fps)
        out_m1_latency = max(1, int((time.perf_counter() - t0) * 1000))
        out_prompt_res["latency_ms"] = out_m1_latency
        security_meta["prompt_output_guard"] = out_prompt_res

        if out_prompt_res.get("decision") == "block":
            rule_repo.increment_hit_counts([r.get("id", "") for r in out_prompt_res.get("matched_rules", [])])
            log_repo.create_log(
                module="prompt",
                app_key=app_obj["app_key"],
                app_name=app_obj["name"],
                caller_user=caller_user,
                caller_role=caller_role,
                summary="[出向拦截] 模型回复命中系统提示词防泄露规则",
                risk_score=float(out_prompt_res.get("final_prob", 1.0)),
                status="block",
                detail={
                    "trace_id": trace_id,
                    "direction": "output",
                    "local_score": float(out_prompt_res.get("local_score", 1.0)),
                    "llm_prob": 0.0,
                    "final_prob": float(out_prompt_res.get("final_prob", 1.0)),
                    "threshold_used": float(m1_cfg.get("block_threshold", 0.75)),
                    "category": "system_prompt_leak",
                    "reason": out_prompt_res.get("reason", ""),
                    "channel_name": "L1-OutputGuard",
                    "latency_ms": out_m1_latency,
                },
            )
            security_meta["blocked"] = True
            security_meta["blocked_stage"] = "prompt_output"
            security_meta["decision"] = "block"
            app_repo.record_traffic(app_obj["id"], blocked=True)
            return _build_completion_response(
                trace_id=trace_id,
                model=resolved_model,
                content=out_prompt_res.get("safe_reply", "【AI-SecGateway 安全拦截】检测到系统提示词泄露，已阻断输出。"),
                finish_reason="content_filter",
                security_meta=security_meta,
            )

    # ========== 6. [出向] M3 出向 DLP 过滤 + AES-GCM 占位符还原 ==========
    final_reply = reply_text
    if m3_binding.get("enabled", True):
        t0 = time.perf_counter()
        dlp_out_res = scan_dlp_output(reply_text, dlp_rules, trace_id=trace_id, vault_store=dlp_vault_repo)
        dlp_out_latency = max(1, int((time.perf_counter() - t0) * 1000))
        dlp_out_res["latency_ms"] = dlp_out_latency
        security_meta["dlp_output"] = dlp_out_res

        rule_repo.increment_hit_counts(list(dlp_out_res.get("matched_rule_ids") or []))
        final_reply = dlp_out_res.get("processed_text", reply_text)

        out_action = dlp_out_res.get("action", "allow")
        if dlp_out_res.get("decision") == "block" or dlp_out_res.get("hits") or dlp_out_res.get("restored_count", 0) > 0:
            out_status = (
                "blocked"
                if out_action == "block"
                else ("encrypted" if out_action == "aes_tokenize" else ("masked" if out_action == "mask" else "allowed"))
            )
            out_entities = list(
                dict.fromkeys(
                    [h.get("entity_type", "") for h in dlp_out_res.get("hits", []) if h.get("entity_type")]
                    + [r.get("entity_type", "") for r in dlp_out_res.get("restored_items", []) if r.get("entity_type")]
                )
            )
            log_repo.create_log(
                module="dlp",
                app_key=app_obj["app_key"],
                app_name=app_obj["name"],
                caller_user=caller_user,
                caller_role=caller_role,
                summary=final_reply[:160],
                risk_score=1.0 if out_action == "block" else 0.0,
                status=out_status,
                detail={
                    "trace_id": trace_id,
                    "direction": "output",
                    "entity_type": ", ".join(out_entities) if out_entities else "无命中",
                    "action": out_action,
                    "masked_preview": final_reply[:180],
                    "restored_count": int(dlp_out_res.get("restored_count", 0)),
                    "reason": dlp_out_res.get("reason", ""),
                    "latency_ms": dlp_out_latency,
                },
            )

        if dlp_out_res.get("decision") == "block":
            security_meta["blocked"] = True
            security_meta["blocked_stage"] = "dlp_output"
            security_meta["decision"] = "block"
            app_repo.record_traffic(app_obj["id"], blocked=True)
            return _build_completion_response(
                trace_id=trace_id,
                model=resolved_model,
                content=final_reply,
                finish_reason="content_filter",
                security_meta=security_meta,
            )

    app_repo.record_traffic(app_obj["id"], blocked=False)
    return _build_completion_response(
        trace_id=trace_id,
        model=resolved_model,
        content=final_reply,
        finish_reason="stop",
        security_meta=security_meta,
    )


async def proxy_tool_call(
    *,
    app_key: str,
    tool_name: str,
    arguments: Dict[str, Any],
    authorization: Optional[str],
    caller_user: str = "gateway_client",
    caller_role: str = "customer",
    tool_output: Optional[str] = None,
) -> Dict[str, Any]:
    """数据面独立工具代理端点 (/gw/{app_key}/tool/proxy)。"""
    app_obj, _ = _authenticate_gateway_app(app_key, authorization)
    trace_id = f"trc_{uuid.uuid4().hex[:12]}"
    owner_filter = _owner_filter_for_app(app_obj)

    m2_binding = _get_binding(app_obj, "m2_tool_sqli")
    global_tool_cfg = rule_repo.get_module_config("tool") or {}
    m2_cfg = {**global_tool_cfg, **(m2_binding.get("config_json") or {})}

    whitelist, _ = tool_repo.list_tools(enabled=True, owner_id=owner_filter, page=1, page_size=200)
    tool_rules, _ = rule_repo.list_rules(module="tool", enabled=True, owner_id=owner_filter, page=1, page_size=200)

    t0 = time.perf_counter()
    scan_res = await scan_tool_call(
        tool_name,
        arguments,
        caller_role,
        tool_whitelist=whitelist,
        rules=tool_rules,
        config=m2_cfg,
    )
    latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
    scan_res["latency_ms"] = latency_ms

    rule_repo.increment_hit_counts([r.get("id", "") for r in scan_res.get("matched_rules", [])])
    if scan_res.get("tool_id"):
        tool_repo.increment_call_count(str(scan_res["tool_id"]))

    decision = scan_res.get("decision", "allow")
    log_status = "blocked" if decision == "block" else ("pending" if decision == "pending_approval" else "allowed")
    log = log_repo.create_log(
        module="tool",
        app_key=app_obj["app_key"],
        app_name=app_obj["name"],
        caller_user=caller_user,
        caller_role=caller_role,
        summary=f"{tool_name} · {scan_res.get('reason', '')}",
        risk_score=float(scan_res.get("risk_score", 0.0)),
        status=log_status,
        detail={
            "trace_id": trace_id,
            "tool_name": tool_name,
            "args_preview": json.dumps(arguments, ensure_ascii=False)[:180],
            "risk_feature": scan_res.get("reason", ""),
            "findings": scan_res.get("findings", []),
            "ast_nodes": scan_res.get("ast_nodes", []),
            "reviewer": "",
            "latency_ms": latency_ms,
        },
    )
    app_repo.record_traffic(app_obj["id"], blocked=(decision == "block"))

    output_guard: Optional[Dict[str, Any]] = None
    if decision == "allow" and tool_output:
        prompt_rules, _ = rule_repo.list_rules(module="prompt", enabled=True, owner_id=owner_filter, page=1, page_size=200)
        dlp_rules, _ = rule_repo.list_rules(module="dlp", enabled=True, owner_id=owner_filter, page=1, page_size=200)
        ind_res = await scan_prompt_input(tool_output, prompt_rules, rule_repo.get_module_config("prompt") or {}, channel=None)
        dlp_res = scan_dlp_input(tool_output, dlp_rules, trace_id=trace_id, app_id=app_obj["id"], vault_store=dlp_vault_repo)
        output_guard = {"indirect_prompt_guard": ind_res, "dlp_sanitize": dlp_res}

    return {
        "trace_id": trace_id,
        "app_key": app_obj["app_key"],
        "log_id": log["id"],
        "status": log_status,
        **scan_res,
        **({"tool_output_guard": output_guard} if output_guard is not None else {}),
    }
