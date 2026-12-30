"""接入应用资源 DTO。"""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AppModuleBindingOut(BaseModel):
    id: str
    app_id: str
    module_code: str
    enabled: bool
    priority: int
    config_json: Dict[str, Any] = Field(default_factory=dict)


class AppModulePatch(BaseModel):
    module_code: str
    enabled: Optional[bool] = None
    priority: Optional[int] = None
    config_json: Optional[Dict[str, Any]] = None


class AppCreateRequest(BaseModel):
    name: str = Field(..., min_length=1)
    app_key: Optional[str] = None
    platform_type: str = "dify"
    description: str = ""
    owner: str = ""
    upstream_mode: str = "proxy"
    upstream_base_url: str = "https://api.deepseek.com/v1"
    upstream_api_key: str = ""
    upstream_model: str = "deepseek-chat"


class AppUpdateRequest(BaseModel):
    name: Optional[str] = None
    platform_type: Optional[str] = None
    description: Optional[str] = None
    upstream_mode: Optional[str] = None
    upstream_base_url: Optional[str] = None
    upstream_api_key: Optional[str] = None
    upstream_model: Optional[str] = None
    enabled: Optional[bool] = None
    modules: Optional[List[AppModulePatch]] = None
    bindings: Optional[List[AppModulePatch]] = None


class AppResponse(BaseModel):
    id: str
    name: str
    app_key: str
    platform_type: str
    description: str
    owner_id: str = ""
    owner_username: str = ""
    owner: str
    gw_api_key_masked: str
    upstream_mode: str
    upstream_base_url: str
    upstream_api_key_masked: str
    upstream_model: str
    upstream_status: str
    upstream_latency_ms: int
    integration_status: str
    last_traffic_at: Optional[str] = None
    enabled: bool
    today_requests: int
    today_blocked: int
    avg_latency_ms: int
    created_at: str
    bindings: List[AppModuleBindingOut] = Field(default_factory=list)


class AppCreateResponse(BaseModel):
    app: AppResponse
    raw_gateway_key: str
    gateway_base_url: str


class AppRotateKeyResponse(BaseModel):
    app: AppResponse
    raw_gateway_key: str


class AppProbeResponse(BaseModel):
    online: bool
    latency_ms: int
    app: AppResponse
