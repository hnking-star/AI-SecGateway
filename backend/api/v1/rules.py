"""防护规则与全局模块配置控制器 (/api/v1/rules, /api/v1/modules/{module}/config)。"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, Query, Response, status

from core.security import get_current_user, require_admin
from schemas.common import PaginatedResponse, StatusUpdateRequest
from schemas.rule import (
    ModuleConfigResponse,
    ModuleConfigUpdateRequest,
    RuleCreateRequest,
    RuleResponse,
    RuleUpdateRequest,
)
from services import rule_service

router = APIRouter(tags=["Rules & Module Config"])


@router.get("/rules", response_model=PaginatedResponse[RuleResponse])
def list_rules(
    module: Optional[str] = Query(default=None),
    keyword: str = Query(default=""),
    enabled: Optional[bool] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return rule_service.list_rules(
        current_user=current_user,
        module=module,
        keyword=keyword,
        enabled=enabled,
        page=page,
        page_size=page_size,
    )


@router.post("/rules", response_model=RuleResponse, status_code=status.HTTP_201_CREATED)
def create_rule(
    req: RuleCreateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return rule_service.create_rule(req.model_dump(), current_user=current_user)


@router.get("/rules/{rule_id}", response_model=RuleResponse)
def get_rule(
    rule_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return rule_service.get_rule(rule_id, current_user=current_user)


@router.put("/rules/{rule_id}", response_model=RuleResponse)
def update_rule(
    rule_id: str,
    req: RuleUpdateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return rule_service.update_rule(rule_id, req.model_dump(exclude_unset=True), current_user=current_user)


@router.patch("/rules/{rule_id}/status", response_model=RuleResponse)
def update_rule_status(
    rule_id: str,
    req: StatusUpdateRequest = Body(default_factory=StatusUpdateRequest),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return rule_service.update_rule_status(rule_id, req.enabled, current_user=current_user)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Response:
    rule_service.delete_rule(rule_id, current_user=current_user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/modules/{module}/config", response_model=ModuleConfigResponse)
def get_module_config(
    module: str,
    _: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return rule_service.get_module_config(module)


@router.put("/modules/{module}/config", response_model=ModuleConfigResponse)
def update_module_config(
    module: str,
    req: ModuleConfigUpdateRequest,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    return rule_service.update_module_config(module, req.model_dump(exclude_unset=True))
