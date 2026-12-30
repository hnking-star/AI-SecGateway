"""统一防护规则与全局模块配置 DTO（覆盖 prompt / tool / dlp 三大模块）。"""

from typing import Any, Dict, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field

RuleModule = Literal["prompt", "tool", "dlp"]


class RuleCreateRequest(BaseModel):
    module: RuleModule
    name: str = Field(..., min_length=1)
    pattern: str = Field(..., min_length=1)
    enabled: bool = True
    description: str = ""

    # Prompt module fields
    scope: Optional[str] = None
    match_type: Optional[str] = None
    category: Optional[str] = None
    weight: Optional[float] = None

    # Tool module fields
    attack_type: Optional[str] = None
    engine: Optional[str] = None
    risk_score: Optional[float] = None

    # DLP module fields
    entity_type: Optional[str] = None
    action: Optional[str] = None
    direction: Optional[str] = None
    mask_template: Optional[str] = None


class RuleUpdateRequest(BaseModel):
    name: Optional[str] = None
    pattern: Optional[str] = None
    enabled: Optional[bool] = None
    description: Optional[str] = None

    # Prompt module fields
    scope: Optional[str] = None
    match_type: Optional[str] = None
    category: Optional[str] = None
    weight: Optional[float] = None

    # Tool module fields
    attack_type: Optional[str] = None
    engine: Optional[str] = None
    risk_score: Optional[float] = None

    # DLP module fields
    entity_type: Optional[str] = None
    action: Optional[str] = None
    direction: Optional[str] = None
    mask_template: Optional[str] = None


class RuleResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    module: RuleModule
    owner_id: str = ""
    owner_username: str = ""
    owner: str = ""
    name: str
    pattern: str
    enabled: bool
    hit_count: int
    description: str
    updated_at: str


class ModuleConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    warn_threshold: Optional[float] = None
    block_threshold: Optional[float] = None
    fast_block_local_score: Optional[float] = None
    local_weight: Optional[float] = None
    llm_weight: Optional[float] = None
    high_llm_override: Optional[float] = None
    default_channel_id: Optional[str] = None
    degrade_policy: Optional[str] = None
    mode: Optional[str] = None


class ModuleConfigResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    module: RuleModule
    config: Dict[str, Any] = Field(default_factory=dict)
