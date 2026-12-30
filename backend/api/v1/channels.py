"""三方检测模型渠道资源控制器 (/api/v1/channels)。"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, Query, Response, status

from core.security import get_current_user, require_admin
from schemas.channel import (
    ChannelCreateRequest,
    ChannelPriorityRequest,
    ChannelProbeResponse,
    ChannelResponse,
    ChannelUpdateRequest,
)
from schemas.common import PaginatedResponse, StatusUpdateRequest
from services import channel_service

router = APIRouter(prefix="/channels", tags=["Guard Channels"])


@router.get("", response_model=PaginatedResponse[ChannelResponse])
def list_channels(
    provider: str = Query(default=""),
    enabled: Optional[bool] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return channel_service.list_channels(
        provider=provider,
        enabled=enabled,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=ChannelResponse, status_code=status.HTTP_201_CREATED)
def create_channel(
    req: ChannelCreateRequest,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    return channel_service.create_channel(req.model_dump())


@router.get("/{channel_id}", response_model=ChannelResponse)
def get_channel(
    channel_id: str,
    _: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return channel_service.get_channel(channel_id)


@router.put("/{channel_id}", response_model=ChannelResponse)
def update_channel(
    channel_id: str,
    req: ChannelUpdateRequest,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    return channel_service.update_channel(channel_id, req.model_dump(exclude_unset=True))


@router.patch("/{channel_id}/status", response_model=ChannelResponse)
def update_channel_status(
    channel_id: str,
    req: StatusUpdateRequest = Body(default_factory=StatusUpdateRequest),
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    return channel_service.update_channel_status(channel_id, req.enabled)


@router.patch("/{channel_id}/priority", response_model=PaginatedResponse[ChannelResponse])
def move_channel_priority(
    channel_id: str,
    req: ChannelPriorityRequest,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    return channel_service.move_channel_priority(channel_id, req.direction)


@router.post("/{channel_id}/probe", response_model=ChannelProbeResponse)
def probe_channel(
    channel_id: str,
    _: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return channel_service.probe_channel(channel_id)


@router.delete("/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_channel(
    channel_id: str,
    _: Dict[str, Any] = Depends(require_admin),
) -> Response:
    channel_service.delete_channel(channel_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
