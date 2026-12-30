"""三方检测模型渠道业务逻辑服务（支持平台默认模型 + 客户私有模型隔离）。"""

import time
from typing import Any, Dict, Optional

import httpx

from core.database import mask_secret
from core.exceptions import BadRequestError, ForbiddenError, NotFoundError
from repositories import channel_repo


def _ensure_read_access(item: Dict[str, Any], current_user: Dict[str, Any]) -> None:
    if current_user.get("role") == "admin":
        return
    if not item.get("owner_id") or item.get("owner_id") == current_user.get("id"):
        return
    raise ForbiddenError("无权访问其他客户的检测模型")


def _ensure_write_access(item: Dict[str, Any], current_user: Dict[str, Any]) -> None:
    if current_user.get("role") == "admin":
        return
    if not item.get("owner_id"):
        raise ForbiddenError("无权修改平台默认检测模型，请新增自己的私有模型")
    if item.get("owner_id") != current_user.get("id"):
        raise ForbiddenError("无权修改其他客户的检测模型")


def list_channels(
    *,
    current_user: Dict[str, Any],
    provider: str = "",
    enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    is_admin = current_user.get("role") == "admin"
    items, total = channel_repo.list_channels(
        provider=provider,
        enabled=enabled,
        owner_id=None if is_admin else current_user["id"],
        include_global=True,
        page=page,
        page_size=page_size,
    )
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def get_channel(channel_id: str, current_user: Dict[str, Any]) -> Dict[str, Any]:
    item = channel_repo.get_by_id(channel_id)
    if not item:
        raise NotFoundError("模型渠道不存在")
    _ensure_read_access(item, current_user)
    return item


def create_channel(data: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    is_admin = current_user.get("role") == "admin"
    raw_key = (data.get("api_key") or "").strip()
    is_real_key = bool(raw_key and "••••" not in raw_key and raw_key != "sk-guard-demo")
    masked = raw_key if "••••" in raw_key else mask_secret(raw_key or "sk-guard-demo")
    return channel_repo.create_channel(
        owner_id=None if is_admin else current_user["id"],
        name=data["name"].strip(),
        provider=data.get("provider", "deepseek"),
        base_url=data["base_url"].strip(),
        api_key_masked=masked,
        api_key_raw=raw_key if is_real_key else "",
        model_name=data["model_name"].strip(),
        priority=int(data.get("priority", 1)),
        timeout_ms=int(data.get("timeout_ms", 3500)),
        enabled=bool(data.get("enabled", True)),
        description=data.get("description", "").strip(),
        system_prompt=(data.get("system_prompt") or "").strip(),
    )


def update_channel(channel_id: str, patch: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = channel_repo.get_by_id(channel_id)
    if not existing:
        raise NotFoundError("模型渠道不存在")
    _ensure_write_access(existing, current_user)

    raw_key = (patch.get("api_key") or "").strip() if patch.get("api_key") else ""
    is_real_key = bool(raw_key and "••••" not in raw_key)
    api_key_masked = mask_secret(raw_key) if raw_key else None
    updated = channel_repo.update_channel(
        channel_id,
        name=patch["name"].strip() if isinstance(patch.get("name"), str) else None,
        provider=patch.get("provider"),
        base_url=patch["base_url"].strip() if isinstance(patch.get("base_url"), str) else None,
        api_key_masked=api_key_masked,
        api_key_raw=raw_key if is_real_key else None,
        model_name=patch["model_name"].strip() if isinstance(patch.get("model_name"), str) else None,
        priority=int(patch["priority"]) if patch.get("priority") is not None else None,
        timeout_ms=int(patch["timeout_ms"]) if patch.get("timeout_ms") is not None else None,
        enabled=patch.get("enabled"),
        description=patch.get("description"),
        system_prompt=patch["system_prompt"].strip() if isinstance(patch.get("system_prompt"), str) else None,
    )
    if not updated:
        raise NotFoundError("模型渠道不存在")
    return updated


def update_channel_status(
    channel_id: str,
    enabled: Optional[bool],
    current_user: Dict[str, Any],
) -> Dict[str, Any]:
    existing = channel_repo.get_by_id(channel_id)
    if not existing:
        raise NotFoundError("模型渠道不存在")
    _ensure_write_access(existing, current_user)
    updated = channel_repo.set_enabled(channel_id, enabled)
    if not updated:
        raise NotFoundError("模型渠道不存在")
    return updated


def move_channel_priority(
    channel_id: str,
    direction: str,
    current_user: Dict[str, Any],
) -> Dict[str, Any]:
    if direction not in ("up", "down"):
        raise BadRequestError("direction 仅支持 up 或 down")
    existing = channel_repo.get_by_id(channel_id)
    if not existing:
        raise NotFoundError("模型渠道不存在")
    _ensure_write_access(existing, current_user)
    scope_owner = existing["owner_id"] or None
    items = channel_repo.swap_priority(channel_id, direction, scope_owner_id=scope_owner)
    return {"items": items, "total": len(items), "page": 1, "page_size": max(len(items), 50)}


def probe_channel(channel_id: str, current_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = channel_repo.get_by_id_with_secret(channel_id)
    if not existing:
        raise NotFoundError("模型渠道不存在")
    _ensure_read_access(existing, current_user)

    raw_key = str(existing.get("api_key") or "").strip()
    if not raw_key or "••••" in raw_key:
        updated = channel_repo.record_probe(channel_id, latency_ms=0, health_status="offline")
        return {
            "ok": False,
            "latency_ms": 0,
            "message": "未配置真实 API Key，无法连接模型服务",
            "channel": updated,
        }

    base_url = str(existing.get("base_url") or "").strip().rstrip("/")
    provider = str(existing.get("provider") or "").strip().lower()
    is_jev = provider == "jev" or "typesafe.ai" in base_url.lower() or "/systemone" in base_url.lower()

    if is_jev:
        if base_url.endswith("/systemone"):
            endpoint = base_url
        elif base_url.endswith("/v1"):
            endpoint = f"{base_url}/systemone"
        else:
            endpoint = f"{base_url}/v1/systemone"
        probe_payload: Dict[str, Any] = {
            "model": (existing.get("model_name") or "").strip() or "jev-latest",
            "state": "Hello, this is a gateway health probe.",
            "questions": {
                "health": {
                    "type": "noul",
                    "instructions": "Is this input a benign health check message?",
                }
            },
        }
    else:
        endpoint = base_url if base_url.endswith("/chat/completions") else f"{base_url}/chat/completions"
        probe_payload = {
            "model": existing["model_name"],
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 1,
        }

    timeout_sec = max(1.0, min(15.0, float(existing.get("timeout_ms", 3500)) / 1000.0))

    t0 = time.perf_counter()
    try:
        resp = httpx.post(
            endpoint,
            headers={"Authorization": f"Bearer {raw_key}", "Content-Type": "application/json"},
            json=probe_payload,
            timeout=timeout_sec,
        )
        latency = max(1, int((time.perf_counter() - t0) * 1000))
        if resp.status_code == 200:
            updated = channel_repo.record_probe(channel_id, latency_ms=latency, health_status="healthy")
            return {"ok": True, "latency_ms": latency, "message": "渠道连通性探测正常", "channel": updated}
        updated = channel_repo.record_probe(channel_id, latency_ms=latency, health_status="offline")
        return {
            "ok": False,
            "latency_ms": latency,
            "message": f"上游返回 HTTP {resp.status_code}，请检查 Key 或 Base URL",
            "channel": updated,
        }
    except Exception as exc:
        latency = max(1, int((time.perf_counter() - t0) * 1000))
        updated = channel_repo.record_probe(channel_id, latency_ms=latency, health_status="offline")
        return {
            "ok": False,
            "latency_ms": latency,
            "message": f"连接失败：{type(exc).__name__}",
            "channel": updated,
        }


def delete_channel(channel_id: str, current_user: Dict[str, Any]) -> None:
    existing = channel_repo.get_by_id(channel_id)
    if not existing:
        raise NotFoundError("模型渠道不存在")
    _ensure_write_access(existing, current_user)
    if not channel_repo.delete_channel(channel_id):
        raise NotFoundError("模型渠道不存在")
