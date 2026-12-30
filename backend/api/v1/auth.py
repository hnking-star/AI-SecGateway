"""认证资源控制器 (/api/v1/auth)。"""

from typing import Any, Dict

from fastapi import APIRouter, Depends

from core.security import get_current_user
from schemas.auth import CurrentUserResponse, LoginRequest, TokenResponse
from services import auth_service

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post("/login", response_model=TokenResponse)
def login(req: LoginRequest) -> Dict[str, Any]:
    return auth_service.login(req.username, req.password)


@router.get("/me", response_model=CurrentUserResponse)
def get_me(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    return {"user": current_user}
