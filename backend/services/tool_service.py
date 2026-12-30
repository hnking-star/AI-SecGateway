"""工具白名单业务逻辑服务。"""

import sqlite3
from typing import Any, Dict, Optional

from core.exceptions import ConflictError, ForbiddenError, NotFoundError
from repositories import tool_repo


def _check_tool_access(tool_obj: Dict[str, Any], current_user: Dict[str, Any]) -> None:
    if current_user.get("role") == "admin":
        return
    if tool_obj.get("owner_id") != current_user.get("id"):
        raise ForbiddenError("无权访问或操作其他客户的工具白名单")


def list_tools(
    *,
    current_user: Dict[str, Any],
    keyword: str = "",
    category: str = "",
    enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    owner_filter = None if current_user.get("role") == "admin" else current_user["id"]
    items, total = tool_repo.list_tools(
        keyword=keyword,
        category=category,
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


def get_tool(tool_id: str, current_user: Dict[str, Any]) -> Dict[str, Any]:
    item = tool_repo.get_by_id(tool_id)
    if not item:
        raise NotFoundError("工具不存在")
    _check_tool_access(item, current_user)
    return item


def create_tool(data: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return tool_repo.create_tool(
            owner_id=current_user["id"],
            tool_name=data["tool_name"].strip(),
            display_name=data["display_name"].strip(),
            category=data.get("category", "database"),
            description=data.get("description", "").strip(),
            allowed_roles=data.get("allowed_roles", ["admin", "customer"]),
            risk_level=data.get("risk_level", "high"),
            require_approval=bool(data.get("require_approval", False)),
            enabled=bool(data.get("enabled", True)),
        )
    except sqlite3.IntegrityError as exc:
        raise ConflictError("工具标识 (tool_name) 已存在") from exc


def update_tool(tool_id: str, patch: Dict[str, Any], current_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = tool_repo.get_by_id(tool_id)
    if not existing:
        raise NotFoundError("工具不存在")
    _check_tool_access(existing, current_user)
    try:
        updated = tool_repo.update_tool(
            tool_id,
            tool_name=patch["tool_name"].strip() if isinstance(patch.get("tool_name"), str) else None,
            display_name=patch["display_name"].strip() if isinstance(patch.get("display_name"), str) else None,
            category=patch.get("category"),
            description=patch.get("description"),
            allowed_roles=patch.get("allowed_roles"),
            risk_level=patch.get("risk_level"),
            require_approval=patch.get("require_approval"),
            enabled=patch.get("enabled"),
        )
    except sqlite3.IntegrityError as exc:
        raise ConflictError("工具标识 (tool_name) 已存在") from exc
    if not updated:
        raise NotFoundError("工具不存在")
    return updated


def update_tool_status(tool_id: str, enabled: Optional[bool], current_user: Dict[str, Any]) -> Dict[str, Any]:
    existing = tool_repo.get_by_id(tool_id)
    if not existing:
        raise NotFoundError("工具不存在")
    _check_tool_access(existing, current_user)
    updated = tool_repo.set_enabled(tool_id, enabled)
    if not updated:
        raise NotFoundError("工具不存在")
    return updated


def delete_tool(tool_id: str, current_user: Dict[str, Any]) -> None:
    existing = tool_repo.get_by_id(tool_id)
    if not existing:
        raise NotFoundError("工具不存在")
    _check_tool_access(existing, current_user)
    if not tool_repo.delete_tool(tool_id):
        raise NotFoundError("工具不存在")
