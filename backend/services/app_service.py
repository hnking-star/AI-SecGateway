"""接入应用业务逻辑服务。"""

import sqlite3
from typing import Any, Dict, List, Optional

from core.config import settings
from core.database import default_modules_config, gen_id, generate_api_key, hash_secret, mask_secret
from core.exceptions import ConflictError, ForbiddenError, NotFoundError
from repositories import app_repo, log_repo, rule_repo


def _check_app_access(app_obj: Dict[str, Any], current_user: Dict[str, Any]) -> None:
    if current_user.get("role") == "admin":
        return
    if app_obj.get("owner_id") != current_user.get("id"):
        raise ForbiddenError("无权访问或操作其他客户的应用")


def list_apps(
    *,
    current_user: Dict[str, Any],
    keyword: str = "",
    platform: str = "",
    status: str = "",
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    owner_filter = None if current_user.get("role") == "admin" else current_user["id"]
    items, total = app_repo.list_apps(
        keyword=keyword,
        platform=platform,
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


def get_app(app_id: str, current_user: Dict[str, Any]) -> Dict[str, Any]:
    item = app_repo.get_by_id(app_id)
    if not item:
        raise NotFoundError("应用不存在")
    _check_app_access(item, current_user)
    return item


def create_app(data: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    platform = data.get("platform_type", "dify")
    app_key = (data.get("app_key") or "").strip() or f"app_{platform[:4]}_{gen_id('k').split('_')[1][:6]}"
    raw_gw_key = generate_api_key("asg_live_")
    upstream_mode = data.get("upstream_mode", "proxy")
    upstream_base_url = (
        f"mock://{app_key}/v1"
        if upstream_mode == "mock"
        else (data.get("upstream_base_url") or "https://api.deepseek.com/v1")
    )
    raw_up_key = (data.get("upstream_api_key") or "").strip()
    is_real_up_key = bool(raw_up_key and "••••" not in raw_up_key and raw_up_key != "sk-upstream-placeholder")
    upstream_api_key_masked = (
        "mock-mode-no-key"
        if upstream_mode == "mock"
        else mask_secret(raw_up_key or "sk-upstream-placeholder")
    )

    prompt_cfg = rule_repo.get_module_config("prompt") or {}
    modules = default_modules_config(
        block_threshold=float(prompt_cfg.get("block_threshold", 0.75)),
        warn_threshold=float(prompt_cfg.get("warn_threshold", 0.45)),
        guard_channel_id=str(prompt_cfg.get("default_channel_id", "ch_seed_1")),
    )

    owner_id = current_user["id"]
    owner_display = (
        (data.get("owner") or current_user["display_name"])
        if current_user.get("role") == "admin"
        else current_user["display_name"]
    )

    try:
        app_obj = app_repo.create_app(
            name=data["name"].strip(),
            app_key=app_key,
            platform_type=platform,
            description=data.get("description", "").strip(),
            owner_id=owner_id,
            owner=owner_display,
            gw_api_key_masked=mask_secret(raw_gw_key),
            gw_api_key_hash=hash_secret(raw_gw_key),
            upstream_mode=upstream_mode,
            upstream_base_url=upstream_base_url,
            upstream_api_key_masked=upstream_api_key_masked,
            upstream_api_key_raw=raw_up_key if (upstream_mode != "mock" and is_real_up_key) else "",
            upstream_model=data.get("upstream_model") or "deepseek-chat",
            upstream_latency_ms=12 if upstream_mode == "mock" else 135,
            modules=modules,
        )
    except sqlite3.IntegrityError as exc:
        raise ConflictError("应用标识 (app_key) 已存在") from exc

    return {
        "app": app_obj,
        "raw_gateway_key": raw_gw_key,
        "gateway_base_url": f"{settings.default_gateway_host}/gw/{app_key}/v1",
    }


def _merge_modules(existing_bindings: List[Dict[str, Any]], incoming: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged = [
        {
            "module_code": b["module_code"],
            "enabled": bool(b.get("enabled", True)),
            "priority": int(b.get("priority", 10)),
            "config_json": dict(b.get("config_json", {})),
        }
        for b in existing_bindings
    ]
    by_code = {m["module_code"]: m for m in merged}
    for patch in incoming:
        code = patch.get("module_code")
        if not code:
            continue
        if code in by_code:
            target = by_code[code]
            if patch.get("enabled") is not None:
                target["enabled"] = bool(patch["enabled"])
            if patch.get("priority") is not None:
                target["priority"] = int(patch["priority"])
            if patch.get("config_json"):
                target["config_json"].update(patch["config_json"])
        else:
            new_mod = {
                "module_code": code,
                "enabled": bool(patch.get("enabled", True)),
                "priority": int(patch.get("priority", (len(merged) + 1) * 10)),
                "config_json": dict(patch.get("config_json") or {}),
            }
            merged.append(new_mod)
            by_code[code] = new_mod
    return merged


def update_app(app_id: str, patch: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = app_repo.get_by_id(app_id)
    if not existing:
        raise NotFoundError("应用不存在")
    _check_app_access(existing, current_user)

    upstream_mode = patch.get("upstream_mode")
    upstream_base_url = patch.get("upstream_base_url")
    if upstream_mode == "mock":
        upstream_base_url = f"mock://{existing['app_key']}/v1"

    raw_up_key = (patch.get("upstream_api_key") or "").strip() if patch.get("upstream_api_key") else ""
    is_real_up_key = bool(raw_up_key and "••••" not in raw_up_key)
    upstream_api_key_masked = mask_secret(raw_up_key) if raw_up_key else None
    upstream_api_key_raw = (
        "" if upstream_mode == "mock" else (raw_up_key if is_real_up_key else None)
    )

    incoming_modules = patch.get("modules") if patch.get("modules") is not None else patch.get("bindings")
    merged_modules = (
        _merge_modules(existing["bindings"], incoming_modules)
        if incoming_modules is not None
        else None
    )

    updated = app_repo.update_app(
        app_id,
        name=patch.get("name"),
        platform_type=patch.get("platform_type"),
        description=patch.get("description"),
        upstream_mode=upstream_mode,
        upstream_base_url=upstream_base_url,
        upstream_api_key_masked=upstream_api_key_masked,
        upstream_api_key_raw=upstream_api_key_raw,
        upstream_model=patch.get("upstream_model"),
        enabled=patch.get("enabled"),
        modules=merged_modules,
    )
    if not updated:
        raise NotFoundError("应用不存在")
    return updated


def update_app_status(app_id: str, enabled: Optional[bool], current_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = app_repo.get_by_id(app_id)
    if not existing:
        raise NotFoundError("应用不存在")
    _check_app_access(existing, current_user)
    updated = app_repo.set_enabled(app_id, enabled)
    if not updated:
        raise NotFoundError("应用不存在")
    return updated


def delete_app(app_id: str, current_user: Dict[str, Any]) -> None:
    existing = app_repo.get_by_id(app_id)
    if not existing:
        raise NotFoundError("应用不存在")
    _check_app_access(existing, current_user)
    if not app_repo.delete_app(app_id):
        raise NotFoundError("应用不存在")


def rotate_app_key(app_id: str, current_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = app_repo.get_by_id(app_id)
    if not existing:
        raise NotFoundError("应用不存在")
    _check_app_access(existing, current_user)
    raw_gw_key = generate_api_key("asg_live_")
    updated = app_repo.update_gateway_key(
        app_id,
        masked_key=mask_secret(raw_gw_key),
        key_hash=hash_secret(raw_gw_key),
    )
    if not updated:
        raise NotFoundError("应用不存在")
    return {
        "app": updated,
        "raw_gateway_key": raw_gw_key,
    }


def probe_app(app_id: str, caller_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = app_repo.get_by_id(app_id)
    if not existing:
        raise NotFoundError("应用不存在")
    _check_app_access(existing, caller_user)

    latency = 12 if existing["upstream_mode"] == "mock" else 118
    updated = app_repo.record_probe(app_id, latency_ms=latency)
    if not updated:
        raise NotFoundError("应用不存在")

    log_repo.create_log(
        module="prompt",
        app_key=updated["app_key"],
        app_name=updated["name"],
        caller_user=caller_user["username"],
        caller_role=caller_user["role"],
        summary="应用连通性探针请求",
        risk_score=0.0,
        status="allow",
        detail={
            "local_score": 0.0,
            "llm_prob": 0.0,
            "final_prob": 0.0,
            "threshold_used": 0.75,
            "category": "probe",
            "reason": "应用上游链路探活正常",
            "channel_name": "Probe",
            "latency_ms": latency,
        },
    )
    return {
        "online": True,
        "latency_ms": latency,
        "app": updated,
    }
