export type UserRole = 'admin' | 'employee' | 'guest';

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
  name: string;
  provider: 'deepseek' | 'siliconflow' | 'openai' | 'ollama' | 'qwen';
  base_url: string;
  api_key_masked: string;
  model_name: string;
  priority: number;
  timeout_ms: number;
  enabled: boolean;
  health_status: 'healthy' | 'degraded' | 'offline';
  last_latency_ms: number;
  json_schema_verified: boolean;
  last_tested_at: string;
  description: string;
}

export interface AppModuleBinding {
  id: string;
  app_id: string;
  module_code: ModuleCode;
  enabled: boolean;
  priority: number;
  config_json: {
    // M1
    warn_threshold?: number;
    block_threshold?: number;
    guard_channel_id?: string;
    degrade_policy?: DegradePolicy;
    short_circuit_enabled?: boolean;
    // M2
    ast_enabled?: boolean;
    strict_readonly_sql?: boolean;
    ssrf_dns_rebind_check?: boolean;
    identity_override_enabled?: boolean;
    auto_approval_threshold?: number;
    // M3
    dlp_direction?: 'input' | 'output' | 'both';
    aes_reversible_enabled?: boolean;
    watermark_enabled?: boolean;
    hash_chain_audit?: boolean;
  };
}

export interface Application {
  id: string;
  name: string;
  app_key: string;
  platform_type: PlatformType;
  description: string;
  owner: string;
  gw_api_key_masked: string;
  gw_api_key_hash: string;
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
  name: string;
  scope: 'global' | string; // 'global' or app_key
  match_type: 'regex' | 'keyword';
  pattern: string;
  category: 'jailbreak' | 'prompt_leak' | 'indirect_injection' | 'role_play' | 'delimiter_escape';
  weight: number; // 0.0 - 1.0
  enabled: boolean;
  hit_count: number;
  description: string;
  updated_at: string;
}

export interface PromptGlobalConfig {
  warn_threshold: number;
  block_threshold: number;
  fast_block_local_score: number;
  local_weight: number;
  llm_weight: number;
  high_llm_override: number;
  default_channel_id: string;
  degrade_policy: DegradePolicy;
  mode: 'short_circuit' | 'dual_full';
}

export interface PromptTestResult {
  id: string;
  text: string;
  mode: 'short_circuit' | 'dual_full';
  local_score: number;
  matched_rules: { id: string; name: string; weight: number; category: string }[];
  llm_called: boolean;
  short_circuited: boolean;
  llm_prob: number;
  llm_category: string;
  llm_reason: string;
  channel_name: string;
  degraded: boolean;
  final_prob: number;
  warn_threshold: number;
  block_threshold: number;
  decision: 'allow' | 'warn' | 'block';
  local_latency_ms: number;
  llm_latency_ms: number;
  total_latency_ms: number;
  timestamp: string;
}

export interface PromptDetectionLog {
  id: string;
  app_key: string;
  app_name: string;
  user_id: string;
  prompt_preview: string;
  local_score: number;
  llm_prob: number;
  final_prob: number;
  threshold_used: number;
  decision: 'allow' | 'warn' | 'block';
  category: string;
  reason: string;
  channel_name: string;
  degraded: boolean;
  latency_ms: number;
  created_at: string;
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
  risk_score: number;
  status: 'blocked' | 'allowed' | 'pending' | 'approved' | 'rejected';
  reviewer?: string;
}

export interface DlpDetectionLog {
  id: string;
  created_at: string;
  app_key: string;
  app_name: string;
  entity_type: string;
  action: 'mask' | 'aes_tokenize' | 'block';
  masked_preview: string;
  status: 'masked' | 'encrypted' | 'blocked';
}

export interface ToolRegistryItem {
  id: string;
  tool_name: string;
  display_name: string;
  category: 'database' | 'network' | 'filesystem' | 'crm' | 'system';
  description: string;
  allowed_roles: UserRole[];
  risk_level: 'low' | 'medium' | 'high' | 'critical';
  require_approval: boolean;
  identity_fields: string[];
  arg_schema_json: string;
  enabled: boolean;
  call_count_24h: number;
}

export interface SqliToolRule {
  id: string;
  name: string;
  attack_type: 'sqli' | 'cmdi' | 'ssrf' | 'path_traversal';
  engine: 'ast_policy' | 'regex' | 'host_blocklist';
  pattern: string;
  risk_score: number;
  enabled: boolean;
  hit_count: number;
  description: string;
}

export interface AstHitNode {
  node_type: string;
  expression: string;
  severity: 'high' | 'critical' | 'medium';
  rule_name: string;
  detail: string;
}

export interface ToolTestResult {
  tool_name: string;
  caller_role: UserRole;
  caller_user_id: string;
  rbac_passed: boolean;
  rbac_detail: string;
  identity_overridden: boolean;
  override_detail: string | null;
  sanitized_args: Record<string, unknown>;
  ast_nodes: AstHitNode[];
  matched_rules: { id: string; name: string; attack_type: string; risk_score: number }[];
  risk_score: number;
  decision: 'allow' | 'pending_approval' | 'block';
  summary: string;
  latency_ms: number;
}

export interface ToolApproval {
  id: string;
  app_key: string;
  app_name: string;
  tool_name: string;
  caller_user: string;
  caller_role: UserRole;
  args_json: string;
  risk_level: 'high' | 'critical';
  risk_score: number;
  trigger_reason: string;
  status: 'pending' | 'approved' | 'rejected' | 'expired';
  reviewer?: string;
  review_comment?: string;
  execution_result?: string;
  created_at: string;
  reviewed_at?: string;
}

export interface DlpRule {
  id: string;
  name: string;
  entity_type: 'phone' | 'id_card' | 'bank_card' | 'api_key' | 'email' | 'internal_ip' | 'custom';
  pattern: string;
  action: 'mask' | 'aes_tokenize' | 'block';
  direction: 'input' | 'output' | 'both';
  mask_template: string;
  enabled: boolean;
  hit_count: number;
}

export interface DlpVaultItem {
  token: string;
  entity_type: string;
  plaintext: string;
  ciphertext_b64: string;
  iv_hex: string;
  created_at: string;
}

export interface WatermarkTask {
  id: string;
  case_name: string;
  app_key: string;
  leaked_user: string;
  embedded_timestamp: string;
  crc16_hex: string;
  crc_valid: boolean;
  sample_excerpt: string;
  zero_width_bits: number;
  status: 'verified' | 'suspicious' | 'not_found';
  created_at: string;
}

export interface AuditLog {
  id: string;
  seq: number;
  timestamp: string;
  app_key: string;
  app_name: string;
  module_code: ModuleCode | 'control_plane';
  action: 'allow' | 'warn' | 'block' | 'approval_pending' | 'config_change';
  risk_level: 'low' | 'medium' | 'high' | 'critical';
  actor: string;
  summary: string;
  detail_json: string;
  prev_hash: string;
  curr_hash: string;
  tampered_original_summary?: string;
}

export interface PluginItem {
  code: string;
  name: string;
  version: string;
  author: string;
  hook_points: string[];
  slot_status: 'mounted' | 'available';
  enabled: boolean;
  description: string;
  metrics_summary: string;
}

export interface ChainVerifyResult {
  valid: boolean;
  total_blocks: number;
  verified_blocks: number;
  broken_seq: number | null;
  broken_log_id: string | null;
  expected_hash: string | null;
  actual_hash: string | null;
  checked_at: string;
}
