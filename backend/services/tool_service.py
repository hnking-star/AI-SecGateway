"""工具白名单业务逻辑服务。"""

import sqlite3
from typing import Any, Dict, Optional

from core.exceptions import ConflictError, NotFoundError
from repositories import tool_repo


def list_tools(
    *,
    keyword: str = "",
    category: str = "",
    enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    items, total = tool_repo.list_tools(
        keyword=keyword,
        category=category,
        enabled=enabled,
        page=page,
        page_size=page_size,
    )
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def get_tool(tool_id: str) -> Dict[str, Any]:
    item = tool_repo.get_by_id(tool_id)
    if not item:
        raise NotFoundError("工具不存在")
    return item


def create_tool(data: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return tool_repo.create_tool(
            tool_name=data["tool_name"].strip(),
            display_name=data["display_name"].strip(),
            category=data.get("category", "database"),
            description=data.get("description", "").strip(),
            allowed_roles=data.get("allowed_roles", ["admin", "employee"]),
            risk_level=data.get("risk_level", "high"),
            require_approval=bool(data.get("require_approval", False)),
            enabled=bool(data.get("enabled", True)),
        )
    except sqlite3.IntegrityError as exc:
        raise ConflictError("工具标识 (tool_name) 已存在") from exc


def update_tool(tool_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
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


def update_tool_status(tool_id: str, enabled: Optional[bool]) -> Dict[str, Any]:
    updated = tool_repo.set_enabled(tool_id, enabled)
    if not updated:
        raise NotFoundError("工具不存在")
    return updated


def delete_tool(tool_id: str) -> None:
    if not tool_repo.delete_tool(tool_id):
        raise NotFoundError("工具不存在")
