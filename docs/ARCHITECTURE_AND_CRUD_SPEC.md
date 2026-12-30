# AI-SecGateway 企业级架构与全量 CRUD 技术方案

## 0. 核心架构决策

1. **逻辑分离、单体部署**：控制面（`/api/v1/admin/*`）与数据面（`/gw/{app_key}/*`）按路由前缀、鉴权方式、缓存层严格解耦，运行于同一 FastAPI 进程 + SQLite(WAL) 内；配置变更通过进程内 `PolicyCache`（写时主动失效 + 30s TTL 兜底）实时同步给数据面。
2. **三大模块职责清晰解耦**：
   - **模块一 (`m1_prompt_guard`)**：专攻「Prompt 提示词注入双层概率检测（本地规则概率并集 + 云端 Guard LLM `0.0~1.0` 结构化概率 + 阈值/短路/降级）」；
   - **模块二 (`m2_tool_sqli`)**：专攻「Tool 工具调用 RBAC + `sqlglot` SQL 注入 AST 语法树/规则双检 + CMDi/SSRF 防护 + 高危操作人工审批流」；
   - **模块三 (`m3_dlp_audit`，插件化 `SecurityPlugin` 槽位)**：承载「DLP 敏感数据脱敏 & AES-GCM 可逆加密还原 + 零宽隐形数字水印溯源任务 + SHA-256 链式防篡改审计」，支持热插拔替换。
3. **应用「已接入状态」双维闭环**：拆分为 `upstream_status`（主动探活上游连通态）与 `integration_status`（真实代理流量接入态 `last_traffic_at`），拒绝假绿灯。
4. **凭证安全存储**：上游 API Key 与 Guard 渠道 Key 全部经 `MASTER_KEY` Fernet 加密落库；网关签发的 `gw_api_key` 仅存 SHA-256 哈希与掩码前缀。

---

## 1. 前端路由与页面清单（React 18 + Vite + TypeScript + Ant Design 5 + ECharts）

- `/login`：控制台登录（签发 JWT）
- `/dashboard`：全局安全态势总览（QPS/拦截率趋势、各接入应用健康矩阵、待审批提醒、哈希链完整性状态）
- `/apps`：接入应用列表（卡片/表格 CRUD、新建防护应用向导、启停、接入状态筛选）
- `/apps/:appId`：**应用专属管理详情页**（上游连通 + 下游已接入双状态徽章、专属 `/gw/{app_key}/v1` 地址与密钥旋转、Dify/LangChain/cURL 接入代码一键复制、三大防护模块独立开关与阈值覆写、一键探活与联调发包、应用专属统计与拦截明细）
- `/guard-channels`：三方检测大模型渠道池（CRUD、优先级排序、启停、连通性与 JSON 概率输出探测）
- `/modules/prompt-guard`：**专页一：Prompt 双层概率检测**（本地规则 CRUD、全局阈值/权重/降级配置、双层概率演练台、检测明细日志）
- `/modules/tool-guard`：**专页二：SQLi & Tool 安全防护**（工具注册表与 RBAC 矩阵 CRUD、SQLi/CMDi/SSRF 规则 CRUD、高危工具人工审批工作台、AST 演练台）
- `/modules/dlp-audit`：**专页三：插件槽位、DLP、隐形水印与链式审计**（插件热插拔管理、DLP/AES 规则 CRUD、零宽水印溯源任务 CRUD、SHA-256 哈希链校验与篡改演示）
- `/audit-logs`：全局链式审计日志多维检索中心
- `/settings/users`：用户与 RBAC 角色管理 CRUD

---

## 2. 数据库 Schema（14 张核心表，SQLite WAL + SQLAlchemy 2.0）

1. `users`：平台账号、密码哈希（bcrypt/pbkdf2）、RBAC 角色（`admin/employee/guest`）、启停状态
2. `guard_channels`：三方 Guard 模型渠道池（`base_url`、Fernet 加密 Key、`model_name`、`priority`、`timeout_ms`、`health_status`、`last_latency_ms`）
3. `applications`：多平台接入应用（`app_key`、`gw_api_key_hash`、`upstream_mode[proxy|mock]`、`upstream_base_url`、加密 Key、`upstream_status`、`integration_status`、`last_traffic_at`）
4. `app_module_bindings`：应用与三大模块的开关、优先级及策略覆写 `config_json`
5. `prompt_rules`：本地提示词注入规则库（全局或应用级、正则/关键词、`weight 0.0~1.0`、启停）
6. `prompt_detection_logs`：Prompt 双层检测明细（`local_score`、`llm_prob`、`final_prob`、`threshold_used`、`decision`、`channel_id`、`degraded`、`latency_ms`）
7. `tool_registry`：工具白名单与 RBAC 权限矩阵（`allowed_roles_json`、`risk_level`、`require_approval`、`arg_schema_json`）
8. `sqli_tool_rules`：SQLi / CMDi / SSRF / 路径穿越规则库（`regex` / `ast_policy` / `host_blocklist`、`risk_score`）
9. `tool_approvals`：高危工具人工审批单状态机（`pending` / `approved` / `rejected` / `expired`、回调执行结果）
10. `dlp_rules`：敏感数据规则库（`mask` / `aes_tokenize` / `block`、生效方向 `input/output/both`）
11. `dlp_vault`：AES-GCM 可逆加密占位符密文映射表
12. `watermark_tasks`：零宽隐形水印溯源取证任务记录表
13. `audit_logs`：全局 SHA-256 链式防篡改审计日志表（`prev_hash`、`curr_hash`）
14. `plugin_registry`：安全插件槽位元数据与挂载点注册表

---

## 3. API 契约汇总

### 3.1 控制面 CRUD API (`/api/v1/admin/*`)
- **Auth & Users**: `POST /auth/login`, `GET /auth/me`, `GET|POST|PUT|DELETE /users[/{id}]`, `PATCH /users/{id}/toggle`
- **Applications**: `GET|POST|PUT|DELETE /apps[/{id}]`, `PATCH /apps/{id}/toggle`, `POST /apps/{id}/rotate-key`, `POST /apps/{id}/test-upstream`, `POST /apps/{id}/test-traffic`, `PUT /apps/{id}/modules/{module_code}`, `GET /apps/{id}/stats`
- **Guard Channels**: `GET|POST|PUT|DELETE /guard-channels[/{id}]`, `PATCH /guard-channels/{id}/toggle`, `POST /guard-channels/{id}/test`
- **Module 1 (Prompt Guard)**: `GET|POST|PUT|DELETE /prompt-guard/rules[/{id}]`, `PATCH /prompt-guard/rules/{id}/toggle`, `GET|PUT /prompt-guard/config`, `POST /prompt-guard/test`, `GET /prompt-guard/logs`
- **Module 2 (Tool & SQLi Guard)**: `GET|POST|PUT|DELETE /tool-guard/tools[/{id}]`, `PATCH /tool-guard/tools/{id}/toggle`, `GET|POST|PUT|DELETE /tool-guard/rules[/{id}]`, `PATCH /tool-guard/rules/{id}/toggle`, `POST /tool-guard/test`, `GET /tool-guard/approvals`, `POST /tool-guard/approvals/{id}/review`, `DELETE /tool-guard/approvals/{id}`
- **Module 3 (Plugins, DLP, Watermark & Audit)**: `GET /plugins`, `PATCH /plugins/{code}/toggle`, `GET|POST|PUT|DELETE /dlp-audit/rules[/{id}]`, `POST /dlp-audit/dlp/test`, `POST /dlp-audit/dlp/decrypt`, `GET|POST|DELETE /dlp-audit/watermarks[/{id}]`, `POST /dlp-audit/watermarks/embed`, `GET /audit/logs`, `GET /audit/verify`, `POST /audit/demo-tamper`, `POST /audit/demo-repair`, `GET /dashboard/overview`

### 3.2 数据面网关代理 API (`/gw/{app_key}/*`)
- `GET /gw/{app_key}/v1/models`
- `POST /gw/{app_key}/v1/chat/completions`（兼容流式/非流式与 `tool_calls` 实时拦截）
- `POST /gw/{app_key}/tool/proxy`
- `POST /gw/{app_key}/guardrail/check`

---

## 4. 核心检测算法

- **Prompt 双层概率融合**：
  - 本地规则并集得分：`local_score = 1 - Π(1 - w_i)`；若 `local_score >= fast_block_local_score (0.90)` 直接高危短路拦截；
  - 云端 Guard LLM 结构化输出 `{"attack_prob": 0.0~1.0, "category": "...", "reason": "..."}`（随机定界符包裹防二次注入）；
  - 融合得分：`final_prob = max(0.4 * local_score + 0.6 * llm_prob, llm_prob if llm_prob >= 0.85 else 0)`；
  - 异常/超时按应用 `degrade_policy`（默认 `fail_open_local`）平滑退化为本地分数。
- **SQLi AST + 规则双检**：基于 `sqlglot` 解析 SQL 语法树，精准识别多语句堆叠、只读越界 DDL/DML、`UNION` 注入、`OR 1=1` 恒真条件、危险函数与系统表探测，配合 DNS 解析后二次 IP 校验阻断 SSRF 重绑定。
