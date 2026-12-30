"""工具白名单资源 DTO。"""

from typing import List, Optional
from pydantic import BaseModel, Field


class ToolCreateRequest(BaseModel):
    tool_name: str = Field(..., min_length=1)
    display_name: str = Field(..., min_length=1)
    category: str = "database"
    description: str = ""
    allowed_roles: List[str] = Field(default_factory=lambda: ["admin", "customer"])
    risk_level: str = "high"
    require_approval: bool = False
    enabled: bool = True


class ToolUpdateRequest(BaseModel):
    tool_name: Optional[str] = None
    display_name: Optional[str] = None
    category: Optional[str] = None
    description: Optional[str] = None
    allowed_roles: Optional[List[str]] = None
    risk_level: Optional[str] = None
    require_approval: Optional[bool] = None
    enabled: Optional[bool] = None


class ToolResponse(BaseModel):
    id: str
    owner_id: str = ""
    owner_username: str = ""
    owner: str = ""
    tool_name: str
    display_name: str
    category: str
    description: str
    allowed_roles: List[str]
    risk_level: str
    require_approval: bool
    enabled: bool
    call_count_24h: int
