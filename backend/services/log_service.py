"""检测日志、高危审批流转与三大核心安全模块快速测试服务。"""

import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from core.exceptions import BadRequestError, ForbiddenError, NotFoundError
from modules.dlp_scanner import scan_dlp_input, scan_dlp_output
from modules.prompt_scanner import scan_prompt_input, scan_prompt_output
from modules.sql_tool_scanner import scan_tool_call
from repositories import app_repo, channel_repo, dlp_vault_repo, log_repo, rule_repo, tool_repo


def _check_log_access(log_obj: Dict[str, Any], current_user: Dict[str, Any], action: str = "访问") -> None:
    if current_user.get("role") == "admin":
        return
    pair = app_repo.get_by_key(log_obj["app_key"])
    if not pair or pair[0].get("owner_id") != current_user.get("id"):
        raise ForbiddenError(f"无权{action}其他客户的检测日志")


def _resolve_app_context(
    app_id: Optional[str],
    app_key: Optional[str],
    fallback_key: str,
    current_user: Dict[str, Any],
) -> Tuple[str, str, str, Optional[str], Optional[Dict[str, Any]]]:
    """返回 (app_id_str, app_key, app_name, rule_owner_filter, app_obj)。"""
    is_admin = current_user.get("role") == "admin"

    if app_id:
        app_obj = app_repo.get_by_id(app_id)
        if not app_obj:
            raise NotFoundError("指定的应用不存在")
        if not is_admin and app_obj.get("owner_id") != current_user.get("id"):
            raise ForbiddenError("无权使用其他客户的应用执行测试")
        owner_filter = None if (is_admin and app_obj.get("owner_id") == current_user["id"]) else (app_obj.get("owner_id") or None)
        return app_obj["id"], app_obj["app_key"], app_obj["name"], owner_filter, app_obj

    if app_key:
        pair = app_repo.get_by_key(app_key)
        if pair:
            app_obj = pair[0]
            if not is_admin and app_obj.get("owner_id") != current_user.get("id"):
                raise ForbiddenError("无权使用其他客户的应用执行测试")
            owner_filter = None if (is_admin and app_obj.get("owner_id") == current_user["id"]) else (app_obj.get("owner_id") or None)
            return app_obj["id"], app_obj["app_key"], app_obj["name"], owner_filter, app_obj
        if is_admin:
            return "", app_key, "快速测试台", None, None

    if not is_admin:
        owned_apps, _ = app_repo.list_apps(owner_id=current_user["id"], page=1, page_size=1)
        if owned_apps:
            app_obj = owned_apps[0]
            return app_obj["id"], app_obj["app_key"], app_obj["name"], current_user["id"], app_obj
        return "", f"sandbox_{current_user['username']}", "快速测试台", current_user["id"], None

    pair = app_repo.get_by_key(fallback_key)
    if pair:
        app_obj = pair[0]
        return app_obj["id"], app_obj["app_key"], app_obj["name"], None, app_obj
    return "", fallback_key, "快速测试台", None, None


def _resolve_guard_channel(cfg: Dict[str, Any], app_obj: Optional[Dict[str, Any]] = None, owner_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    ch_id = ""
    if app_obj:
        m1 = next((b for b in app_obj.get("bindings", []) if b.get("module_code") == "m1_prompt_guard"), None)
        if m1 and m1.get("config_json", {}).get("guard_channel_id"):
            ch_id = str(m1["config_json"]["guard_channel_id"])
    if not ch_id:
        ch_id = str(cfg.get("default_channel_id") or "")
    target_owner = owner_id or (app_obj.get("owner_id") if app_obj else None) or None
    if ch_id:
        ch = channel_repo.get_by_id_with_secret(ch_id)
        if ch and ch.get("enabled") and (not ch.get("owner_id") or ch.get("owner_id") == target_owner or not target_owner):
            return ch
    enabled_channels = channel_repo.list_enabled_with_secrets(owner_id=target_owner)
    return enabled_channels[0] if enabled_channels else None


def list_logs(
    *,
    current_user: Dict[str, Any],
    module: str = "",
    app_id: str = "",
    app_key: str = "",
    status: str = "",
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    is_admin = current_user.get("role") == "admin"
    resolved_app_key = app_key

    if app_id and app_id != "all":
        app_obj = app_repo.get_by_id(app_id)
        if app_obj:
            if not is_admin and app_obj.get("owner_id") != current_user.get("id"):
                raise ForbiddenError("无权查询其他客户的应用日志")
            resolved_app_key = app_obj["app_key"]
        else:
            pair = app_repo.get_by_key(app_id)
            if pair and not is_admin and pair[0].get("owner_id") != current_user.get("id"):
                raise ForbiddenError("无权查询其他客户的应用日志")
            resolved_app_key = app_id

    if resolved_app_key and resolved_app_key != "all" and not is_admin:
        pair = app_repo.get_by_key(resolved_app_key)
        if pair and pair[0].get("owner_id") != current_user.get("id"):
            raise ForbiddenError("无权查询其他客户的应用日志")

    owner_filter = None if is_admin else current_user["id"]
    items, total = log_repo.list_logs(
        module=module,
        app_key=resolved_app_key,
        status=status,
        owner_id=owner_filter,
        page=page,
        page_size=page_size,
    )
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def get_log(log_id: str, current_user: Dict[str, Any]) -> Dict[str, Any]:
    item = log_repo.get_by_id(log_id)
    if not item:
        raise NotFoundError("检测日志不存在")
    _check_log_access(item, current_user, action="查看")
    return item


def review_log(log_id: str, status: str, current_user: Dict[str, Any]) -> Dict[str, Any]:
    if status not in ("approved", "rejected"):
        raise BadRequestError("审批状态仅支持 approved 或 rejected")
    existing = log_repo.get_by_id(log_id)
    if not existing:
        raise NotFoundError("检测日志不存在")
    _check_log_access(existing, current_user, action="审批")
    updated = log_repo.update_review_status(log_id, status=status, reviewer=current_user["username"])
    if not updated:
        raise NotFoundError("检测日志不存在")
    return updated


async def run_module_test(module: str, payload: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    if module == "prompt":
        text = (payload.get("text") or "").strip()
        if not text:
            raise BadRequestError("测试文本 text 不能为空")

        _, app_key, app_name, owner_filter, app_obj = _resolve_app_context(
            payload.get("app_id"), payload.get("app_key"), "app_dify_cs01", current_user
        )
        cfg = dict(rule_repo.get_module_config("prompt") or {"block_threshold": 0.75, "warn_threshold": 0.45})
        if app_obj:
            m1 = next((b for b in app_obj.get("bindings", []) if b.get("module_code") == "m1_prompt_guard"), None)
            if m1 and m1.get("config_json"):
                cfg.update(m1["config_json"])

        prompt_rules, _ = rule_repo.list_rules(
            module="prompt", enabled=True, owner_id=owner_filter, page=1, page_size=200
        )
        direction = str(payload.get("direction") or "input").lower()

        started = time.perf_counter()
        if direction == "output":
            app_fps: List[str] = list(cfg.get("system_prompt_fingerprints") or [])
            extra_fps: List[str] = list(payload.get("fingerprint_snippets") or [])
            scan_res = scan_prompt_output(text, prompt_rules, fingerprint_snippets=app_fps + extra_fps)
        else:
            channel = _resolve_guard_channel(cfg, app_obj, owner_id=owner_filter)
            scan_res = await scan_prompt_input(text, prompt_rules, cfg, channel=channel)
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))

        rule_repo.increment_hit_counts([r.get("id", "") for r in scan_res.get("matched_rules", [])])

        log = log_repo.create_log(
            module="prompt",
            app_key=app_key,
            app_name=app_name,
            caller_user=current_user["username"],
            caller_role=current_user["role"],
            summary=text[:160],
            risk_score=float(scan_res.get("final_prob", 0.0)),
            status=scan_res.get("decision", "allow"),
            detail={
                "direction": scan_res.get("direction", direction),
                "local_score": float(scan_res.get("local_score", 0.0)),
                "llm_prob": float(scan_res.get("llm_prob", 0.0)),
                "final_prob": float(scan_res.get("final_prob", 0.0)),
                "threshold_used": float(scan_res.get("threshold_used", cfg.get("block_threshold", 0.75))),
                "category": scan_res.get("category", "safe"),
                "reason": scan_res.get("reason", ""),
                "channel_name": scan_res.get("channel_name", "Local-Only"),
                "degraded": bool(scan_res.get("degraded", False)),
                "degrade_reason": scan_res.get("degrade_reason", ""),
                "short_circuited": bool(scan_res.get("short_circuited", False)),
                "matched_rules": scan_res.get("matched_rules", []),
                "latency_ms": latency_ms,
            },
        )
        return {"result": {**scan_res, "latency_ms": latency_ms}, "log": log}

    if module == "tool":
        tool_name = (payload.get("tool_name") or "").strip()
        if not tool_name:
            raise BadRequestError("工具名称 tool_name 不能为空")
        arguments = payload.get("arguments") or {}
        caller_role = payload.get("caller_role") or "customer"

        _, app_key, app_name, owner_filter, app_obj = _resolve_app_context(
            payload.get("app_id"), payload.get("app_key"), "app_lc_bi02", current_user
        )
        tool_cfg = dict(rule_repo.get_module_config("tool") or {})
        if app_obj:
            m2 = next((b for b in app_obj.get("bindings", []) if b.get("module_code") == "m2_tool_sqli"), None)
            if m2 and m2.get("config_json"):
                tool_cfg.update(m2["config_json"])

        whitelist, _ = tool_repo.list_tools(enabled=True, owner_id=owner_filter, page=1, page_size=200)
        tool_rules, _ = rule_repo.list_rules(
            module="tool", enabled=True, owner_id=owner_filter, page=1, page_size=200
        )

        started = time.perf_counter()
        scan_res = await scan_tool_call(
            tool_name,
            arguments,
            caller_role,
            tool_whitelist=whitelist,
            rules=tool_rules,
            config=tool_cfg,
        )
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))

        rule_repo.increment_hit_counts([r.get("id", "") for r in scan_res.get("matched_rules", [])])
        if scan_res.get("tool_id"):
            tool_repo.increment_call_count(str(scan_res["tool_id"]))

        decision = scan_res.get("decision", "allow")
        log_status = (
            "blocked"
            if decision == "block"
            else ("pending" if decision == "pending_approval" else "allowed")
        )
        args_preview = json.dumps(arguments, ensure_ascii=False)[:180]

        log = log_repo.create_log(
            module="tool",
            app_key=app_key,
            app_name=app_name,
            caller_user=current_user["username"],
            caller_role=caller_role,
            summary=f"{tool_name} · {scan_res.get('reason', '')}",
            risk_score=float(scan_res.get("risk_score", 0.0)),
            status=log_status,
            detail={
                "tool_name": tool_name,
                "args_preview": args_preview,
                "risk_feature": scan_res.get("reason", ""),
                "findings": scan_res.get("findings", []),
                "ast_nodes": scan_res.get("ast_nodes", []),
                "reviewer": "",
                "latency_ms": latency_ms,
            },
        )
        return {"result": {**scan_res, "latency_ms": latency_ms}, "log": log}

    if module == "dlp":
        text = (payload.get("text") or "").strip()
        if not text:
            raise BadRequestError("测试文本 text 不能为空")
        direction = str(payload.get("direction") or "input").lower()

        app_id_str, app_key, app_name, owner_filter, _ = _resolve_app_context(
            payload.get("app_id"), payload.get("app_key"), "app_dify_cs01", current_user
        )
        dlp_rules, _ = rule_repo.list_rules(
            module="dlp", enabled=True, owner_id=owner_filter, page=1, page_size=200
        )
        trace_id = (payload.get("trace_id") or "").strip() or f"test_{uuid.uuid4().hex[:10]}"

        started = time.perf_counter()
        if direction == "output":
            scan_res = scan_dlp_output(text, dlp_rules, trace_id=trace_id, vault_store=dlp_vault_repo)
        else:
            scan_res = scan_dlp_input(
                text, dlp_rules, trace_id=trace_id, app_id=app_id_str, vault_store=dlp_vault_repo
            )
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))

        rule_repo.increment_hit_counts(list(scan_res.get("matched_rule_ids") or []))

        processed = scan_res.get("processed_text", text)
        action = scan_res.get("action", "allow")
        log_status = (
            "blocked"
            if action == "block"
            else ("encrypted" if action == "aes_tokenize" else ("masked" if action == "mask" else "allowed"))
        )
        entity_types = list(dict.fromkeys(h.get("entity_type", "") for h in scan_res.get("hits", []) if h.get("entity_type")))
        if not entity_types and scan_res.get("restored_count", 0) > 0:
            entity_types = list(dict.fromkeys(r.get("entity_type", "") for r in scan_res.get("restored_items", []) if r.get("entity_type")))
        entity_summary = ", ".join(entity_types) if entity_types else "无命中"

        log = log_repo.create_log(
            module="dlp",
            app_key=app_key,
            app_name=app_name,
            caller_user=current_user["username"],
            caller_role=current_user["role"],
            summary=(processed or scan_res.get("reason", ""))[:160],
            risk_score=1.0 if action == "block" else (0.5 if entity_types else 0.0),
            status=log_status,
            detail={
                "trace_id": trace_id,
                "entity_type": entity_summary,
                "action": action,
                "masked_preview": (processed or "[已阻断]")[:180],
                "direction": direction,
                "reason": scan_res.get("reason", ""),
                "hits_count": len(scan_res.get("hits", [])),
                "restored_count": int(scan_res.get("restored_count", 0)),
                "latency_ms": latency_ms,
            },
        )
        return {"result": {**scan_res, "latency_ms": latency_ms}, "log": log}

    raise BadRequestError(f"不支持的安全模块: {module}，可选值为 prompt / tool / dlp")
