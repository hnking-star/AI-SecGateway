"""三方检测模型渠道资源 DTO。"""

from typing import Literal, Optional
from pydantic import BaseModel, Field


class ChannelCreateRequest(BaseModel):
    name: str = Field(..., min_length=1)
    provider: str = "deepseek"
    base_url: str = Field(..., min_length=1)
    api_key: str = ""
    model_name: str = Field(..., min_length=1)
    priority: int = 1
    timeout_ms: int = 3500
    enabled: bool = True
    description: str = ""
    system_prompt: str = ""


class ChannelUpdateRequest(BaseModel):
    name: Optional[str] = None
    provider: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    model_name: Optional[str] = None
    priority: Optional[int] = None
    timeout_ms: Optional[int] = None
    enabled: Optional[bool] = None
    description: Optional[str] = None
    system_prompt: Optional[str] = None


class ChannelPriorityRequest(BaseModel):
    direction: Literal["up", "down"]


class ChannelResponse(BaseModel):
    id: str
    owner_id: str = ""
    owner_username: str = ""
    owner: str = ""
    is_global: bool = True
    name: str
    provider: str
    base_url: str
    api_key_masked: str
    model_name: str
    priority: int
    timeout_ms: int
    enabled: bool
    health_status: str
    last_latency_ms: int
    last_tested_at: str
    description: str
    system_prompt: str = ""


class ChannelProbeResponse(BaseModel):
    ok: bool
    latency_ms: int
    message: str
    channel: ChannelResponse
