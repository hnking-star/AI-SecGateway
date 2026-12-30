"""通用分页与状态切换响应/请求模型。"""

from typing import Generic, List, Optional, TypeVar
from pydantic import BaseModel

T = TypeVar("T")


class PaginatedResponse(BaseModel, Generic[T]):
    items: List[T]
    total: int
    page: int = 1
    page_size: int = 50


class StatusUpdateRequest(BaseModel):
    enabled: Optional[bool] = None


class HealthResponse(BaseModel):
    status: str = "ok"
    service: str = "AI-SecGateway"
