export type UserRole = 'admin' | 'customer';

export interface User {
  id: string;
  username: string;
  display_name: string;
  email: string;
  department: string;
  role: UserRole;
  enabled: boolean;
  last_login_at: string;
  created_at: string;
}

export type PlatformType = 'dify' | 'langchain' | 'openai_sdk' | 'custom';
export type UpstreamMode = 'proxy' | 'mock';
export type UpstreamStatus = 'online' | 'degraded' | 'offline' | 'unknown';
export type IntegrationStatus = 'connected' | 'waiting_traffic' | 'disabled';
export type ModuleCode = 'm1_prompt_guard' | 'm2_tool_sqli' | 'm3_dlp_audit';
export type DegradePolicy = 'fail_open_local' | 'fail_closed' | 'allow_passthrough';

export interface GuardChannel {
  id: string;
  owner_id?: string;
  owner_username?: string;
  owner?: string;
  is_global?: boolean;
  name: string;
  provider: 'deepseek' | 'siliconflow' | 'openai' | 'ollama' | 'qwen' | 'jev';
  base_url: string;
  api_key_masked: string;
  model_name: string;
  priority: number;
  timeout_ms: number;
  enabled: boolean;
  health_status: 'healthy' | 'degraded' | 'offline';
  last_latency_ms: number;
  last_tested_at: string;
  description: string;
  system_prompt?: string;
}

export interface AppModuleBinding {
  id: string;
  app_id: string;
  module_code: ModuleCode;
  enabled: boolean;
  priority: number;
  config_json: {
    warn_threshold?: number;
    block_threshold?: number;
    guard_channel_id?: string;
    degrade_policy?: DegradePolicy;
    short_circuit_enabled?: boolean;
    ast_enabled?: boolean;
    strict_readonly_sql?: boolean;
    ssrf_dns_rebind_check?: boolean;
    whitelist_enabled?: boolean;
    identity_override_enabled?: boolean;
    dlp_direction?: 'input' | 'output' | 'both';
    dlp_action?: 'aes' | 'mask' | 'block';
    aes_reversible_enabled?: boolean;
    watermark_enabled?: boolean;
  };
}

export interface Application {
  id: string;
  name: string;
  app_key: string;
  platform_type: PlatformType;
  description: string;
  owner_id: string;
  owner_username: string;
  owner: string;
  gw_api_key_masked: string;
  upstream_mode: UpstreamMode;
  upstream_base_url: string;
  upstream_api_key_masked: string;
  upstream_model: string;
  upstream_status: UpstreamStatus;
  upstream_latency_ms: number;
  integration_status: IntegrationStatus;
  last_traffic_at: string | null;
  enabled: boolean;
  today_requests: number;
  today_blocked: number;
  avg_latency_ms: number;
  created_at: string;
  bindings: AppModuleBinding[];
}

export interface PromptRule {
  id: string;
  owner_id?: string;
  owner_username?: string;
  owner?: string;
  name: string;
  scope: string;
  direction?: 'input' | 'output' | 'both';
  match_type: 'regex' | 'keyword';
  pattern: string;
  category: 'jailbreak' | 'prompt_leak' | 'indirect_injection' | 'role_play' | 'delimiter_escape';
  weight: number;
  enabled: boolean;
  hit_count: number;
  description: string;
  updated_at: string;
}

export interface PromptGlobalConfig {
  warn_threshold: number;
  block_threshold: number;
  fast_block_threshold?: number;
  fast_block_local_score?: number;
  local_weight?: number;
  llm_weight?: number;
  high_llm_override?: number;
  default_channel_id?: string;
  degrade_policy?: DegradePolicy;
  mode?: 'short_circuit' | 'dual_full';
}

export interface PromptTestResult {
  direction?: 'input' | 'output';
  local_score: number;
  llm_prob: number;
  final_prob: number;
  decision: 'allow' | 'warn' | 'block';
  category: string;
  reason: string;
  matched_rules: { id?: string; name: string; weight?: number; matched_text?: string }[];
  matched_fingerprints?: string[];
  llm_called?: boolean;
  short_circuited?: boolean;
  degraded?: boolean;
  degrade_reason?: string;
  channel_name?: string;
  safe_reply?: string;
  latency_ms?: number;
  stub?: boolean;
}

export interface MatchedPromptRuleDetail {
  id?: string;
  name: string;
  category?: string;
  match_type?: string;
  pattern?: string;
  weight?: number;
  matched_text?: string;
  matched_context?: string;
  offset?: string;
}

export interface ToolFindingDetail {
  type?: string;
  rule_name?: string;
  field?: string;
  risk_score?: number;
  detail?: string;
}

export interface DlpHitDetail {
  rule_id?: string;
  rule_name?: string;
  entity_type?: string;
  action?: string;
  original?: string;
  replacement?: string;
}

export interface PromptDetectionLog {
  id: string;
  app_key: string;
  app_name: string;
  user_id: string;
  prompt_preview: string;
  clean_user_text?: string;
  full_text?: string;
  direction?: 'input' | 'output';
  input_source?: 'user' | 'tool_result' | 'output';
  response_preview?: string;
  local_score: number;
  llm_prob: number;
  final_prob: number;
  threshold_used: number;
  decision: 'allow' | 'warn' | 'block';
  category: string;
  reason: string;
  matched_rules?: MatchedPromptRuleDetail[];
  matched_fingerprints?: string[];
  channel_name: string;
  latency_ms: number;
  created_at: string;
  detail?: Record<string, unknown>;
}

export interface ToolDetectionLog {
  id: string;
  created_at: string;
  app_key: string;
  app_name: string;
  tool_name: string;
  caller_user: string;
  caller_role: UserRole;
  args_preview: string;
  risk_feature: string;
  findings?: ToolFindingDetail[];
  matched_rules?: { id?: string; name?: string; pattern?: string; match_type?: string }[];
  ast_nodes?: { rule_name?: string; expression?: string }[];
  risk_score: number;
  status: 'blocked' | 'allowed' | 'pending' | 'approved' | 'rejected';
  reviewer?: string;
  detail?: Record<string, unknown>;
}

export interface DlpDetectionLog {
  id: string;
  created_at: string;
  app_key: string;
  app_name: string;
  entity_type: string;
  action: 'mask' | 'aes_tokenize' | 'block' | 'allow';
  direction?: 'input' | 'output';
  hits?: DlpHitDetail[];
  reason?: string;
  masked_preview: string;
  clean_processed_text?: string;
  latency_ms?: number;
  status: 'masked' | 'encrypted' | 'blocked' | 'allowed';
  detail?: Record<string, unknown>;
}

export interface ToolRegistryItem {
  id: string;
  owner_id?: string;
  owner_username?: string;
  owner?: string;
  tool_name: string;
  display_name: string;
  category: 'database' | 'network' | 'filesystem' | 'crm' | 'system';
  description: string;
  allowed_roles: UserRole[];
  risk_level: 'low' | 'medium' | 'high' | 'critical';
  require_approval: boolean;
  enabled: boolean;
  call_count_24h: number;
}

export interface SqliToolRule {
  id: string;
  owner_id?: string;
  owner_username?: string;
  owner?: string;
  name: string;
  attack_type: 'sqli' | 'cmdi' | 'ssrf' | 'path_traversal';
  engine: 'ast_policy' | 'regex' | 'host_blocklist';
  pattern: string;
  risk_score: number;
  enabled: boolean;
  hit_count: number;
  description: string;
  updated_at?: string;
}

export interface ToolFinding {
  type: string;
  rule_name: string;
  field: string;
  risk_score: number;
  detail: string;
}

export interface ToolTestResult {
  tool_name?: string;
  whitelisted?: boolean;
  risk_level?: string;
  require_approval?: boolean;
  risk_score: number;
  decision: 'allow' | 'pending_approval' | 'block';
  reason: string;
  findings?: ToolFinding[];
  matched_rules: { id?: string; name: string }[];
  ast_nodes: { rule_name: string; expression: string }[];
  latency_ms?: number;
  stub?: boolean;
}

export interface DlpRule {
  id: string;
  owner_id?: string;
  owner_username?: string;
  owner?: string;
  name: string;
  entity_type: 'phone' | 'id_card' | 'bank_card' | 'api_key' | 'email' | 'internal_ip' | 'custom';
  pattern: string;
  action: 'mask' | 'aes_tokenize' | 'block';
  direction: 'input' | 'output' | 'both';
  mask_template: string;
  enabled: boolean;
  hit_count: number;
  updated_at?: string;
}

export interface DlpTestResult {
  direction?: string;
  trace_id?: string;
  processed_text: string;
  decision: string;
  action: string;
  hits: {
    rule_name?: string;
    entity_type?: string;
    entityType: string;
    action?: string;
    original: string;
    replacement: string;
    placeholder?: string;
  }[];
  vault_entries_count?: number;
  restored_count?: number;
  restored_items?: {
    placeholder: string;
    entity_type: string;
    occurrences: number;
    restored_preview: string;
  }[];
  reason: string;
  latency_ms?: number;
  stub?: boolean;
}
