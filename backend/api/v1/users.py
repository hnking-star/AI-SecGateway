"""用户账号资源控制器 (/api/v1/users)。"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, Query, Response, status

from core.security import get_current_user, require_admin
from schemas.common import PaginatedResponse, StatusUpdateRequest
from schemas.user import UserCreateRequest, UserResponse, UserUpdateRequest
from services import user_service

router = APIRouter(prefix="/users", tags=["Users"])


@router.get("", response_model=PaginatedResponse[UserResponse])
def list_users(
    keyword: str = Query(default=""),
    role: str = Query(default=""),
    enabled: Optional[bool] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return user_service.list_users(
        keyword=keyword,
        role=role,
        enabled=enabled,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    req: UserCreateRequest,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    return user_service.create_user(req.model_dump())


@router.get("/{user_id}", response_model=UserResponse)
def get_user(
    user_id: str,
    _: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return user_service.get_user(user_id)


@router.put("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: str,
    req: UserUpdateRequest,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    return user_service.update_user(user_id, req.model_dump(exclude_unset=True))


@router.patch("/{user_id}/status", response_model=UserResponse)
def update_user_status(
    user_id: str,
    req: StatusUpdateRequest = Body(default_factory=StatusUpdateRequest),
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    return user_service.update_user_status(user_id, req.enabled)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: str,
    current_user: Dict[str, Any] = Depends(require_admin),
) -> Response:
    user_service.delete_user(user_id, operator_id=current_user["id"])
    return Response(status_code=status.HTTP_204_NO_CONTENT)
