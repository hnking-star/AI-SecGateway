"""认证业务逻辑服务。"""

from typing import Any, Dict

from core.exceptions import UnauthorizedError
from core.security import create_access_token, hash_pwd
from repositories import user_repo


def login(username: str, password: str) -> Dict[str, Any]:
    record = user_repo.get_auth_record_by_username(username.strip())
    if not record:
        raise UnauthorizedError("账号或密码错误，或账号已停用")
    user, password_hash = record
    if not user["enabled"] or password_hash != hash_pwd(password):
        raise UnauthorizedError("账号或密码错误，或账号已停用")

    updated_user = user_repo.update_last_login(user["id"]) or user
    token = create_access_token(updated_user)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": updated_user,
    }
