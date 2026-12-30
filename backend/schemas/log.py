"""检测日志、审批流转与模块快速测试及数据面网关请求 DTO。"""

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class LogResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    module: str
    app_key: str
    app_name: str
    caller_user: str
    caller_role: str
    summary: str
    risk_score: float
    status: str
    created_at: str
    detail: Dict[str, Any] = Field(default_factory=dict)


class LogReviewRequest(BaseModel):
    status: Literal["approved", "rejected"]


class ModuleTestRequest(BaseModel):
    text: Optional[str] = None
    direction: str = "input"
    trace_id: Optional[str] = None
    fingerprint_snippets: Optional[List[str]] = None
    tool_name: Optional[str] = None
    arguments: Dict[str, Any] = Field(default_factory=dict)
    caller_role: str = "customer"
    app_key: Optional[str] = None
    app_id: Optional[str] = None


class ModuleTestResponse(BaseModel):
    result: Dict[str, Any]
    log: LogResponse


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    model: str = "deepseek-chat"
    messages: List[Dict[str, Any]] = Field(default_factory=list)
    tool_calls: Optional[List[Dict[str, Any]]] = None
    tool_outputs: Optional[List[Dict[str, Any]]] = None
    tools: Optional[List[Dict[str, Any]]] = None
    caller_user: str = "gateway_client"
    caller_role: str = "customer"
    mock_scenario: Optional[str] = None


class ToolProxyRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    tool_name: str = Field(..., min_length=1)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    caller_user: str = "gateway_client"
    caller_role: str = "customer"
    tool_output: Optional[str] = None
