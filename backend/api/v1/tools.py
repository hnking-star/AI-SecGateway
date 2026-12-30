"""工具白名单资源控制器 (/api/v1/tools)。"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, Query, Response, status

from core.security import get_current_user, require_operator
from schemas.common import PaginatedResponse, StatusUpdateRequest
from schemas.tool import ToolCreateRequest, ToolResponse, ToolUpdateRequest
from services import tool_service

router = APIRouter(prefix="/tools", tags=["Tools"])


@router.get("", response_model=PaginatedResponse[ToolResponse])
def list_tools(
    keyword: str = Query(default=""),
    category: str = Query(default=""),
    enabled: Optional[bool] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return tool_service.list_tools(
        keyword=keyword,
        category=category,
        enabled=enabled,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=ToolResponse, status_code=status.HTTP_201_CREATED)
def create_tool(
    req: ToolCreateRequest,
    _: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    return tool_service.create_tool(req.model_dump())


@router.get("/{tool_id}", response_model=ToolResponse)
def get_tool(
    tool_id: str,
    _: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return tool_service.get_tool(tool_id)


@router.put("/{tool_id}", response_model=ToolResponse)
def update_tool(
    tool_id: str,
    req: ToolUpdateRequest,
    _: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    return tool_service.update_tool(tool_id, req.model_dump(exclude_unset=True))


@router.patch("/{tool_id}/status", response_model=ToolResponse)
def update_tool_status(
    tool_id: str,
    req: StatusUpdateRequest = Body(default_factory=StatusUpdateRequest),
    _: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    return tool_service.update_tool_status(tool_id, req.enabled)


@router.delete("/{tool_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_tool(
    tool_id: str,
    _: Dict[str, Any] = Depends(require_operator),
) -> Response:
    tool_service.delete_tool(tool_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
