# AI-SecGateway（大模型与智能体安全防护网关）

《信息安全实践（Ⅳ）》课程小组项目，已完成 **React 控制台 + 标准五层 FastAPI 控制面/数据面 + 三大核心安全扫描引擎 + SQLite (WAL) 持久化** 全链路闭环实现，支持 `admin / customer` 两角色多租户隔离、**“只换 Domain、保留原接口路径”的透明反向代理**以及 **TypeSafe Jev (`/v1/systemone`) 判别式检测模型**。

## 技术栈

- **后端**：Python 3.12 + FastAPI + Uvicorn + SQLite (WAL) + PyJWT + Pydantic v2 + `sqlglot` + `cryptography` (AES-256-GCM) + `httpx`
- **前端**：React 19 + TypeScript + Vite 8 + Ant Design 6 + React Router 7
- **鉴权与数据面**：控制面采用标准资源导向 RESTful `/api/v1/*` 接口 + Bearer JWT 鉴权；数据面提供双模式透明反向代理（主推纯换 Domain `http://<gateway>:8090/{full_path}`，兼容前缀 `/gw/{app_key}/{full_path}`），保留原 HTTP Method、任意自定义路径与 Query 参数。

## 核心安全防护能力（三大扫描引擎）

1. **模块一：Prompt 注入双向检测（`backend/modules/prompt_scanner.py`）**
   - **入向 `scan_prompt_input`**：L1 本地规则引擎（正则 / 关键词，`local_score = 1 - Π(1 - w_i)`）+ 高危短路（`>= 0.90` 直接阻断，跳过云端调用）+ L2 云端检测模型语义打分（随机定界符 `<UNTRUSTED_INPUT_{rand}>` 防二次注入，融合公式 `max(0.4 * local + 0.6 * llm, llm if llm >= 0.85 else 0.0)`）+ 无有效 Key/超时/异常平滑降级。
   - **原生支持 TypeSafe `Jev` 判别式模型**：在检测模型渠道中选择服务商 **`Jev (TypeSafe)`**（默认 `https://api.typesafe.ai/v1` / `jev-latest`），自动按 TypeSafe 协议请求 `POST /v1/systemone`，以 `noul`（`prompt_injection`）与 `choice`（`category`）获取高精度判别概率与中文风险归因，并支持真实 `/v1/systemone` 连通性探针。
   - **出向 `scan_prompt_output`**：毫秒级输出防系统提示词泄露扫描，支持 `direction='output'` 泄露特征正则与应用/规则级暗桩指纹（Canary）精确匹配。
2. **模块二：通用工具入参防护（`backend/modules/sql_tool_scanner.py`）**
   - **零业务耦合**：严格不硬编码覆写 `user_id` 等任何客户业务字段，在代理响应的 `tool_calls`（兼容 OpenAI `choices[].message.tool_calls`、Anthropic `content[type=="tool_use"]` 与顶层 `tool_calls`）及控制台快速测试 `/api/v1/modules/tool/test` 中统一执行。
   - **全参数递归扫描**：工具白名单校验（未注册默认拒绝）→ 递归扫描全部参数值（`sqlglot` AST 多语句堆叠 / 越界写操作 / `UNION` / `WHERE` 恒真条件 / 危险函数与系统表 + SSRF 协议白名单/内网黑名单/DNS 解析二次校验防 DNS Rebinding + 命令注入 + 路径穿越 + 客户自定义规则）。
3. **模块三：双向数据脱敏与 AES-256-GCM 加密还原（`backend/modules/dlp_scanner.py`）**
   - **两级自适应原位替换**：兼容标准协议（OpenAI/Anthropic `messages`、Dify `query`/`inputs`、常见 `prompt`/`input`）与任意自定义 JSON（递归提取字符串叶子字段），在请求侧原位执行 `mask` / `aes_tokenize`（AES-256-GCM 加密落库 `dlp_vault`，替换为 `<<ENC_{ENTITY}_{short_id}>>`）/ `block`，在响应侧原位过滤泄露敏感信息并自动 AES-GCM 解密还原。

## 透明反向代理接入方式（只换 Domain，保留原接口路径）

1. **方式 A（推荐 · 纯换 Domain）**：将业务原请求域名直接替换为网关根域名 `http://<gateway>:8090`，原接口路径、HTTP Method 与 Query 参数保持不变：
   - **OpenAI SDK / Dify**：`base_url="http://127.0.0.1:8090/v1"`，`api_key="asg_live_<你的网关密钥>"`（网关按密钥哈希自动识别归属应用，并在转发上游时自动替换为真实上游 `Authorization`）。
   - **任意自定义接口（如 `POST /api/chat`）**：请求 `http://127.0.0.1:8090/api/chat`，通过 `X-Gateway-Key: asg_live_<你的网关密钥>` 识别应用（若应用未配置上游 Key 且客户端自带 `Authorization`，自动透传客户端原 `Authorization`）。
2. **方式 B（兼容路径前缀）**：支持 `http://<gateway>:8090/gw/{app_key}/{full_path}` 任意子路径透传，自动去除 `upstream_base_url` 与 `full_path` 重叠段（避免 `/v1/v1` 重复拼接）。

## 分层目录结构

后端严格遵循 **Controller (`api/`) → Service (`services/`) → Repository (`repositories/`) → Core (`core/`)** 五层架构，`modules/` 为纯检测引擎（无 Web 框架与 SQL 耦合），可独立单元测试：

```text
AI-SecGateway/
├── backend/                          # FastAPI 标准五层后端服务
│   ├── main.py                       # 应用装配入口（FastAPI、CORS、全局异常处理、路由注册、lifespan init_db）
│   ├── app.py                        # 兼容薄垫片（`from main import app`，兼容旧启动命令）
│   ├── requirements.txt              # Python 依赖清单（含 sqlglot / cryptography / httpx）
│   ├── core/                         # 核心基础设施层
│   │   ├── config.py                 # 集中配置（DB 路径、JWT 密钥、AES MASTER_KEY 等）
│   │   ├── database.py               # SQLite (WAL) 建表（含 dlp_vault）与幂等种子初始化
│   │   ├── security.py               # 密码哈希、JWT 签发校验、get_current_user / require_admin
│   │   └── exceptions.py             # 统一业务异常类与全局 ExceptionHandler
│   ├── schemas/                      # Pydantic v2 请求/响应 DTO（按资源拆文件）
│   ├── repositories/                 # DAO / 数据访问层（唯一允许出现 SQL 的层）
│   │   └── user_repo.py / app_repo.py / rule_repo.py / tool_repo.py / log_repo.py / channel_repo.py / dlp_vault_repo.py
│   ├── services/                     # 业务逻辑层（协调 Repo 与三大 Scanner，串联双向透明代理流水线）
│   ├── api/                          # Controller / HTTP 路由层
│   │   ├── v1/                       # /api/v1 资源控制器（router / auth / apps / rules / tools / logs / channels / users）
│   │   └── gateway.py                # 数据面双模式透明代理控制器 (`/{full_path:path}` & `/gw/{app_key}/{full_path:path}`)
│   ├── modules/                      # 三大核心安全检测引擎（纯检测逻辑，可独立单测）
│   │   ├── prompt_scanner.py         # 模块一：scan_prompt_input（含 TypeSafe Jev）/ scan_prompt_output
│   │   ├── sql_tool_scanner.py       # 模块二：scan_tool_call（白名单 + sqlglot AST + SSRF/DNS + CMDi/路径穿越）
│   │   └── dlp_scanner.py            # 模块三：scan_dlp_input / scan_dlp_output（掩码 + AES-GCM 占位与还原）
│   └── tests/
│       └── verify_api.py             # 全量分层架构、扫描器单测、Jev 协议、两角色隔离与透明代理端到端自动化验收脚本
├── frontend/                         # 管理控制台前端（/login、接入应用、三大防护专页及真实快速测试抽屉、系统设置）
└── docs/                             # 架构方案与文档
```

## RESTful API & 数据面概览

| 资源 | 接口路径 | 方法与状态码 |
| :--- | :--- | :--- |
| 健康检查 | `/api/v1/health` | `GET` (200) |
| 认证 | `/api/v1/auth/login`、`/api/v1/auth/me` | `POST` (200) / `GET` (200) |
| 接入应用 | `/api/v1/apps`、`/{app_id}`、`/{app_id}/status`、`/{app_id}/rotate-key`、`/{app_id}/probe` | `GET` / `POST` (201) / `PUT` / `PATCH` / `DELETE` (204) |
| 统一防护规则 | `/api/v1/rules?module=prompt\|tool\|dlp`、`/{rule_id}`、`/{rule_id}/status` | `GET` / `POST` (201) / `PUT` / `PATCH` / `DELETE` (204) |
| 模块全局配置 | `/api/v1/modules/{module}/config` | `GET` / `PUT` (200) |
| 工具白名单 | `/api/v1/tools`、`/{tool_id}`、`/{tool_id}/status` | `GET` / `POST` (201) / `PUT` / `PATCH` / `DELETE` (204) |
| 检测日志与审批 | `/api/v1/logs?module=&app_id=&status=`、`/{log_id}/review` | `GET` (200) / `PATCH` (200) |
| 模块快速测试 | `/api/v1/modules/{module}/test` | `POST` (200) |
| 检测模型渠道 | `/api/v1/channels`、`/{channel_id}`、`/{channel_id}/status`、`/{channel_id}/priority`、`/{channel_id}/probe` | `GET` / `POST` (201) / `PUT` / `PATCH` / `DELETE` (204) |
| 用户账号 | `/api/v1/users`、`/{user_id}`、`/{user_id}/status` | `GET` / `POST` (201) / `PUT` / `PATCH` / `DELETE` (204) |
| 数据面透明代理（主推） | `/{full_path:path}` | `GET` / `POST` / `PUT` / `PATCH` / `DELETE` / `HEAD` |
| 数据面透明代理（兼容） | `/gw/{app_key}/{full_path:path}` | `GET` / `POST` / `PUT` / `PATCH` / `DELETE` / `HEAD` |

## 快速启动与自动化验收

### 一键启动前后端（推荐）

- **macOS / Linux**：在根目录执行 `./start.sh`（按 `Ctrl+C` 同时停止前后端）
- **Windows**：直接双击根目录 `start.bat`

### 手动启动与全量验收

```bash
# 1. 安装后端依赖并运行全量攻防自动化验收
cd backend
pip install -r requirements.txt
python3 tests/verify_api.py

# 启动后端（端口 8090）
uvicorn main:app --host 127.0.0.1 --port 8090 --reload

# 2. 启动前端（端口 5173，已配置 /api 与 /gw 代理转发至 8090）
cd ../frontend
npm install
npm run dev
```

## 默认登录账号（两角色多租户隔离）

系统采用 **平台管理员 (`admin`) + 接入客户 (`customer`)** 两角色多租户模型：客户仅可见并管理各自名下的应用、检测模型、防护规则（Prompt / 工具 / 脱敏）、工具白名单与检测日志，跨客户越权请求由后端强制拦截并返回 `403 Forbidden`；管理员可查看并全量管理所有客户资源及系统设置。

| 角色 | 展示名 | 账号 | 密码 | 预置归属示例应用 |
| :--- | :--- | :--- | :--- | :--- |
| 平台管理员 (`admin`) | 平台管理员 | `sec_admin` | `admin123` | 全部应用 / 规则 / 工具 / 日志 / 系统设置 |
| 接入客户 (`customer`) | 客户A（电商客服） | `customer_a` | `cust123` | `app_dify_cs01`（企业智能客服助手） |
| 接入客户 (`customer`) | 客户B（金融分析） | `customer_b` | `cust123` | `app_lc_bi02`（数据分析 BI Agent） |
