"""检测日志、高危审批流转与三大安全模块快速测试占位服务。"""

import json
import time
from typing import Any, Dict, Optional

from core.exceptions import BadRequestError, NotFoundError
from modules.dlp_scanner import scan_dlp
from modules.prompt_scanner import scan_prompt
from modules.sql_tool_scanner import scan_tool_call
from repositories import app_repo, log_repo, rule_repo


def _resolve_app_identity(app_id: Optional[str], app_key: Optional[str], fallback_key: str) -> tuple[str, str]:
    if app_id:
        app_obj = app_repo.get_by_id(app_id)
        if app_obj:
            return app_obj["app_key"], app_obj["name"]
    target_key = app_key or fallback_key
    pair = app_repo.get_by_key(target_key)
    if pair:
        return pair[0]["app_key"], pair[0]["name"]
    return target_key, "快速测试台"


def list_logs(
    *,
    module: str = "",
    app_id: str = "",
    app_key: str = "",
    status: str = "",
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    resolved_app_key = app_key
    if app_id and app_id != "all":
        app_obj = app_repo.get_by_id(app_id)
        resolved_app_key = app_obj["app_key"] if app_obj else app_id

    items, total = log_repo.list_logs(
        module=module,
        app_key=resolved_app_key,
        status=status,
        page=page,
        page_size=page_size,
    )
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def get_log(log_id: str) -> Dict[str, Any]:
    item = log_repo.get_by_id(log_id)
    if not item:
        raise NotFoundError("检测日志不存在")
    return item


def review_log(log_id: str, status: str, reviewer: str) -> Dict[str, Any]:
    if status not in ("approved", "rejected"):
        raise BadRequestError("审批状态仅支持 approved 或 rejected")
    existing = log_repo.get_by_id(log_id)
    if not existing:
        raise NotFoundError("检测日志不存在")
    updated = log_repo.update_review_status(log_id, status=status, reviewer=reviewer)
    if not updated:
        raise NotFoundError("检测日志不存在")
    return updated


async def run_module_test(module: str, payload: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    if module == "prompt":
        text = (payload.get("text") or "").strip()
        if not text:
            raise BadRequestError("测试文本 text 不能为空")
        cfg = rule_repo.get_module_config("prompt") or {"block_threshold": 0.75}
        started = time.perf_counter()
        scan_res = await scan_prompt(text, cfg)
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))
        app_key, app_name = _resolve_app_identity(payload.get("app_id"), payload.get("app_key"), "app_dify_cs01")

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

    if module == "tool":
        tool_name = (payload.get("tool_name") or "").strip()
        if not tool_name:
            raise BadRequestError("工具名称 tool_name 不能为空")
        arguments = payload.get("arguments") or {}
        caller_role = payload.get("caller_role") or "employee"
        started = time.perf_counter()
        scan_res = await scan_tool_call(tool_name, arguments, caller_role)
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))

        decision = scan_res.get("decision", "allow")
        log_status = (
            "blocked"
            if decision == "block"
            else ("pending" if decision == "pending_approval" else "allowed")
        )
        args_preview = json.dumps(arguments, ensure_ascii=False)[:180]
        app_key, app_name = _resolve_app_identity(payload.get("app_id"), payload.get("app_key"), "app_lc_bi02")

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
                "risk_feature": scan_res.get("reason", "扫描逻辑待接入（当前默认放行）"),
                "reviewer": "",
                "latency_ms": latency_ms,
            },
        )
        return {"result": {**scan_res, "latency_ms": latency_ms}, "log": log}

    if module == "dlp":
        text = (payload.get("text") or "").strip()
        if not text:
            raise BadRequestError("测试文本 text 不能为空")
        direction = payload.get("direction") or "both"
        started = time.perf_counter()
        scan_res = await scan_dlp(text, direction)
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))

        processed = scan_res.get("processed_text", text)
        action = scan_res.get("action", "allow")
        log_status = (
            "blocked"
            if action == "block"
            else ("encrypted" if action == "aes_tokenize" else ("masked" if action == "mask" else "allowed"))
        )
        app_key, app_name = _resolve_app_identity(payload.get("app_id"), payload.get("app_key"), "app_dify_cs01")

        log = log_repo.create_log(
            module="dlp",
            app_key=app_key,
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
                "direction": direction,
                "reason": scan_res.get("reason", "扫描逻辑待接入（当前默认放行）"),
                "latency_ms": latency_ms,
            },
        )
        return {"result": {**scan_res, "latency_ms": latency_ms}, "log": log}

    raise BadRequestError(f"不支持的安全模块: {module}，可选值为 prompt / tool / dlp")
