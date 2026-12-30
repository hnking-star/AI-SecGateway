"""统一防护规则与全局模块配置业务逻辑服务。"""

from typing import Any, Dict, Optional

from core.exceptions import BadRequestError, ForbiddenError, NotFoundError
from repositories import rule_repo


def _check_rule_access(rule_obj: Dict[str, Any], current_user: Dict[str, Any]) -> None:
    if current_user.get("role") == "admin":
        return
    if rule_obj.get("owner_id") != current_user.get("id"):
        raise ForbiddenError("无权访问或操作其他客户的防护规则")

VALID_MODULES = ("prompt", "tool", "dlp")

DEFAULT_MODULE_CONFIGS: Dict[str, Dict[str, Any]] = {
    "prompt": {
        "warn_threshold": 0.45,
        "block_threshold": 0.75,
        "fast_block_local_score": 0.90,
        "local_weight": 0.35,
        "llm_weight": 0.65,
        "high_llm_override": 0.85,
        "default_channel_id": "ch_seed_1",
        "degrade_policy": "fail_open_local",
        "mode": "short_circuit",
    },
    "tool": {
        "strict_readonly_sql": True,
        "ast_enabled": True,
        "ssrf_dns_rebind_check": True,
        "high_risk_require_approval": True,
    },
    "dlp": {
        "default_direction": "both",
        "default_action": "aes_tokenize",
        "aes_reversible_enabled": True,
        "watermark_enabled": True,
    },
}


def _validate_module(module: str) -> str:
    if module not in VALID_MODULES:
        raise BadRequestError(f"不支持的安全模块: {module}，可选值为 prompt / tool / dlp")
    return module


def _extract_rule_config(module: str, data: Dict[str, Any], is_create: bool) -> Dict[str, Any]:
    if module == "prompt":
        if is_create:
            return {
                "scope": data.get("scope") or "global",
                "direction": data.get("direction") or "input",
                "match_type": data.get("match_type") or "regex",
                "category": data.get("category") or "jailbreak",
                "weight": float(data["weight"]) if data.get("weight") is not None else 0.75,
            }
        return {
            k: (float(data[k]) if k == "weight" else data[k])
            for k in ("scope", "direction", "match_type", "category", "weight")
            if k in data and data[k] is not None
        }
    if module == "tool":
        if is_create:
            return {
                "attack_type": data.get("attack_type") or "sqli",
                "engine": data.get("engine") or "ast_policy",
                "risk_score": float(data["risk_score"]) if data.get("risk_score") is not None else 0.90,
            }
        return {
            k: (float(data[k]) if k == "risk_score" else data[k])
            for k in ("attack_type", "engine", "risk_score")
            if k in data and data[k] is not None
        }
    # dlp
    if is_create:
        return {
            "entity_type": data.get("entity_type") or "phone",
            "action": data.get("action") or "aes_tokenize",
            "direction": data.get("direction") or "both",
            "mask_template": data.get("mask_template") if data.get("mask_template") is not None else "",
        }
    return {
        k: data[k]
        for k in ("entity_type", "action", "direction", "mask_template")
        if k in data and data[k] is not None
    }


def list_rules(
    *,
    current_user: Dict[str, Any],
    module: Optional[str] = None,
    keyword: str = "",
    enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    if module and module != "all":
        _validate_module(module)
    owner_filter = None if current_user.get("role") == "admin" else current_user["id"]
    items, total = rule_repo.list_rules(
        module=module,
        keyword=keyword,
        enabled=enabled,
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


def get_rule(rule_id: str, current_user: Dict[str, Any]) -> Dict[str, Any]:
    item = rule_repo.get_by_id(rule_id)
    if not item:
        raise NotFoundError("规则不存在")
    _check_rule_access(item, current_user)
    return item


def create_rule(data: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    module = _validate_module(data["module"])
    config = _extract_rule_config(module, data, is_create=True)
    return rule_repo.create_rule(
        module=module,
        owner_id=current_user["id"],
        name=data["name"].strip(),
        pattern=data["pattern"].strip(),
        enabled=bool(data.get("enabled", True)),
        description=(data.get("description") or "").strip(),
        config=config,
    )


def update_rule(rule_id: str, patch: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = rule_repo.get_by_id(rule_id)
    if not existing:
        raise NotFoundError("规则不存在")
    _check_rule_access(existing, current_user)

    config_patch = _extract_rule_config(existing["module"], patch, is_create=False)
    updated = rule_repo.update_rule(
        rule_id,
        name=patch["name"].strip() if isinstance(patch.get("name"), str) else None,
        pattern=patch["pattern"].strip() if isinstance(patch.get("pattern"), str) else None,
        enabled=patch.get("enabled"),
        description=patch.get("description"),
        config_patch=config_patch,
    )
    if not updated:
        raise NotFoundError("规则不存在")
    return updated


def update_rule_status(rule_id: str, enabled: Optional[bool], current_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = rule_repo.get_by_id(rule_id)
    if not existing:
        raise NotFoundError("规则不存在")
    _check_rule_access(existing, current_user)
    updated = rule_repo.set_enabled(rule_id, enabled)
    if not updated:
        raise NotFoundError("规则不存在")
    return updated


def delete_rule(rule_id: str, current_user: Dict[str, Any]) -> None:
    existing = rule_repo.get_by_id(rule_id)
    if not existing:
        raise NotFoundError("规则不存在")
    _check_rule_access(existing, current_user)
    if not rule_repo.delete_rule(rule_id):
        raise NotFoundError("规则不存在")


def get_module_config(module: str) -> Dict[str, Any]:
    mod = _validate_module(module)
    cfg = rule_repo.get_module_config(mod)
    if cfg is None:
        cfg = dict(DEFAULT_MODULE_CONFIGS[mod])
    return {"module": mod, "config": cfg, **cfg}


def update_module_config(module: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    mod = _validate_module(module)
    cfg = rule_repo.get_module_config(mod)
    if cfg is None:
        cfg = dict(DEFAULT_MODULE_CONFIGS[mod])
    cfg.update({k: v for k, v in patch.items() if v is not None})
    saved = rule_repo.save_module_config(mod, cfg)
    return {"module": mod, "config": saved, **saved}
