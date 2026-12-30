"""用户账号业务逻辑服务。"""

import sqlite3
from typing import Any, Dict, Optional

from core.database import BASELINE_TOOL_RULES, hash_pwd
from core.exceptions import BadRequestError, ConflictError, NotFoundError
from repositories import rule_repo, user_repo


def list_users(
    *,
    keyword: str = "",
    role: str = "",
    enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    items, total = user_repo.list_users(
        keyword=keyword,
        role=role,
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


def get_user(user_id: str) -> Dict[str, Any]:
    item = user_repo.get_by_id(user_id)
    if not item:
        raise NotFoundError("账号不存在")
    return item


def create_user(data: Dict[str, Any]) -> Dict[str, Any]:
    raw_pwd = data.get("password") or "123456"
    try:
        user = user_repo.create_user(
            username=data["username"].strip(),
            password_hash=hash_pwd(raw_pwd),
            display_name=data["display_name"].strip(),
            email=data.get("email", "").strip(),
            department=data.get("department", "").strip(),
            role=data.get("role", "customer"),
            enabled=bool(data.get("enabled", True)),
        )
    except sqlite3.IntegrityError as exc:
        raise ConflictError("登录账号已存在") from exc

    if user.get("role") == "customer":
        for _, name, pattern, desc, cfg in BASELINE_TOOL_RULES:
            rule_repo.create_rule(
                module="tool",
                owner_id=user["id"],
                name=name,
                pattern=pattern,
                enabled=True,
                description=desc,
                config=dict(cfg),
            )
    return user


def update_user(user_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    password_hash = hash_pwd(patch["password"]) if patch.get("password") else None
    updated = user_repo.update_user(
        user_id,
        display_name=patch["display_name"].strip() if isinstance(patch.get("display_name"), str) else None,
        email=patch["email"].strip() if isinstance(patch.get("email"), str) else None,
        department=patch["department"].strip() if isinstance(patch.get("department"), str) else None,
        role=patch.get("role"),
        enabled=patch.get("enabled"),
        password_hash=password_hash,
    )
    if not updated:
        raise NotFoundError("账号不存在")
    return updated


def update_user_status(user_id: str, enabled: Optional[bool]) -> Dict[str, Any]:
    updated = user_repo.set_enabled(user_id, enabled)
    if not updated:
        raise NotFoundError("账号不存在")
    return updated


def delete_user(user_id: str, operator_id: str) -> None:
    if user_id == operator_id:
        raise BadRequestError("不能删除当前登录账号")
    if not user_repo.delete_user(user_id):
        raise NotFoundError("账号不存在")
