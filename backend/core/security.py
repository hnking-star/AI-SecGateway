"""密码哈希、JWT 签发校验与 FastAPI 鉴权依赖。"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import Depends, Header
import jwt

from core.config import settings
from core.database import generate_api_key, hash_pwd, hash_secret, mask_secret
from core.exceptions import ForbiddenError, UnauthorizedError

__all__ = [
    "hash_pwd",
    "hash_secret",
    "mask_secret",
    "generate_api_key",
    "create_access_token",
    "decode_access_token",
    "get_current_user",
    "require_admin",
    "require_operator",
]


def create_access_token(user: Dict[str, Any]) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user["username"],
        "uid": user["id"],
        "role": user["role"],
        "display_name": user["display_name"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=settings.jwt_expire_hours)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> Dict[str, Any]:
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.ExpiredSignatureError as exc:
        raise UnauthorizedError("登录已过期，请重新登录") from exc
    except jwt.InvalidTokenError as exc:
        raise UnauthorizedError("无效的认证令牌") from exc


def get_current_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise UnauthorizedError("未登录或缺少 Bearer Token")
    token = authorization[7:].strip()
    claims = decode_access_token(token)

    from repositories import user_repo

    user = user_repo.get_by_username(claims.get("sub", ""))
    if not user or not user["enabled"]:
        raise UnauthorizedError("账号不存在或已停用")
    return user


def require_admin(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if current_user.get("role") != "admin":
        raise ForbiddenError("需要管理员权限")
    return current_user


def require_operator(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if current_user.get("role") not in ("admin", "employee"):
        raise ForbiddenError("访客账号仅允许只读访问，无权执行变更操作")
    return current_user
