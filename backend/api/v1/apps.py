"""接入应用资源控制器 (/api/v1/apps)。"""

from typing import Any, Dict

from fastapi import APIRouter, Body, Depends, Query, Response, status

from core.security import get_current_user
from schemas.app import (
    AppCreateRequest,
    AppCreateResponse,
    AppProbeResponse,
    AppResponse,
    AppRotateKeyResponse,
    AppUpdateRequest,
)
from schemas.common import PaginatedResponse, StatusUpdateRequest
from services import app_service

router = APIRouter(prefix="/apps", tags=["Applications"])


@router.get("", response_model=PaginatedResponse[AppResponse])
def list_apps(
    keyword: str = Query(default=""),
    platform: str = Query(default=""),
    app_status: str = Query(default="", alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return app_service.list_apps(
        current_user=current_user,
        keyword=keyword,
        platform=platform,
        status=app_status,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=AppCreateResponse, status_code=status.HTTP_201_CREATED)
def create_app(
    req: AppCreateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return app_service.create_app(req.model_dump(), current_user=current_user)


@router.get("/{app_id}", response_model=AppResponse)
def get_app(
    app_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return app_service.get_app(app_id, current_user=current_user)


@router.put("/{app_id}", response_model=AppResponse)
def update_app(
    app_id: str,
    req: AppUpdateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return app_service.update_app(app_id, req.model_dump(exclude_unset=True), current_user=current_user)


@router.patch("/{app_id}/status", response_model=AppResponse)
def update_app_status(
    app_id: str,
    req: StatusUpdateRequest = Body(default_factory=StatusUpdateRequest),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return app_service.update_app_status(app_id, req.enabled, current_user=current_user)


@router.delete("/{app_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_app(
    app_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Response:
    app_service.delete_app(app_id, current_user=current_user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{app_id}/rotate-key", response_model=AppRotateKeyResponse)
def rotate_app_key(
    app_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return app_service.rotate_app_key(app_id, current_user=current_user)


@router.post("/{app_id}/probe", response_model=AppProbeResponse)
def probe_app(
    app_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return app_service.probe_app(app_id, caller_user=current_user)
