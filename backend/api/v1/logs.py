"""检测日志、高危审批与模块快速测试控制器 (/api/v1/logs, /api/v1/modules/{module}/test)。"""

from typing import Any, Dict

from fastapi import APIRouter, Depends, Query

from core.security import get_current_user
from schemas.common import PaginatedResponse
from schemas.log import LogResponse, LogReviewRequest, ModuleTestRequest, ModuleTestResponse
from services import log_service

router = APIRouter(tags=["Logs & Module Test"])


@router.get("/logs", response_model=PaginatedResponse[LogResponse])
def list_logs(
    module: str = Query(default=""),
    app_id: str = Query(default=""),
    app_key: str = Query(default=""),
    log_status: str = Query(default="", alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return log_service.list_logs(
        current_user=current_user,
        module=module,
        app_id=app_id,
        app_key=app_key,
        status=log_status,
        page=page,
        page_size=page_size,
    )


@router.get("/logs/{log_id}", response_model=LogResponse)
def get_log(
    log_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return log_service.get_log(log_id, current_user=current_user)


@router.patch("/logs/{log_id}/review", response_model=LogResponse)
def review_log(
    log_id: str,
    req: LogReviewRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return log_service.review_log(log_id, status=req.status, current_user=current_user)


@router.post("/modules/{module}/test", response_model=ModuleTestResponse)
async def test_module(
    module: str,
    req: ModuleTestRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return await log_service.run_module_test(module, req.model_dump(), current_user=current_user)
