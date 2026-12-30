# AI-SecGateway（大模型与智能体安全防护网关）

《信息安全实践（Ⅳ）》课程小组项目基础工程骨架，已完成 **React 控制台 + 标准分层 FastAPI 控制面/数据面骨架 + SQLite 持久化** 全链路打通。具体安全扫描检测算法已抽离为干净的占位模块（Stub），供小组成员按模块并行开发接入。

## 技术栈

- **后端**：Python 3.12 + FastAPI + Uvicorn + SQLite (WAL) + PyJWT + Pydantic v2
- **前端**：React 19 + TypeScript + Vite 8 + Ant Design 6 + React Router 7
- **鉴权与代理**：控制面采用标准资源导向 RESTful `/api/v1/*` 接口 + Bearer JWT 鉴权；数据面 `/gw/{app_key}/v1/chat/completions` 提供 OpenAI 兼容代理骨架。

## 分层目录结构与 3 人模块分工

后端严格遵循 **Controller (`api/`) → Service (`services/`) → Repository (`repositories/`) → Core (`core/`)** 分层架构，禁止跨层耦合（`api/` 层零 SQL，`repositories/` 层零 FastAPI 依赖）：

```text
AI-SecGateway/
├── backend/                          # FastAPI 标准分层后端服务
│   ├── main.py                       # 应用装配入口（FastAPI、CORS、全局异常处理、路由注册、lifespan init_db）
│   ├── app.py                        # 兼容薄垫片（`from main import app`，兼容旧启动命令）
│   ├── requirements.txt              # Python 依赖清单
│   ├── core/                         # 核心基础设施层
│   │   ├── config.py                 # 集中配置（DB 路径、JWT 密钥、过期时间等）
│   │   ├── database.py               # SQLite (WAL) 连接管理、建表与幂等种子初始化
│   │   ├── security.py               # 密码哈希、JWT 签发校验、get_current_user / require_admin
│   │   └── exceptions.py             # 统一业务异常类与全局 ExceptionHandler
│   ├── schemas/                      # Pydantic v2 请求/响应 DTO（按资源拆文件）
│   │   ├── common.py                 # 统一分页响应与状态更新模型
│   │   ├── auth.py / app.py / rule.py / tool.py / log.py / channel.py / user.py
│   ├── repositories/                 # DAO / 数据访问层（唯一允许出现 SQL 的层）
│   │   └── user_repo.py / app_repo.py / rule_repo.py / tool_repo.py / log_repo.py / channel_repo.py
│   ├── services/                     # 业务逻辑层（协调 Repo 与 Scanner，纯 Python 业务对象）
│   │   └── auth_service.py / app_service.py / rule_service.py / tool_service.py / log_service.py / channel_service.py / user_service.py / gateway_service.py
│   ├── api/                          # Controller / HTTP 路由层
│   │   ├── v1/                       # /api/v1 资源控制器（router / auth / apps / rules / tools / logs / channels / users）
│   │   └── gateway.py                # 数据面代理控制器 (/gw/{app_key}/v1/chat/completions)
│   └── modules/                      # 三大安全检测模块占位 Stub（3 人并行开发入口）
│       ├── prompt_scanner.py         # 模块一：scan_prompt(text, app_config) —— Prompt 注入扫描占位
│       ├── sql_tool_scanner.py       # 模块二：scan_tool_call(tool_name, arguments, caller_role) —— 工具/SQL 扫描占位
│       └── dlp_scanner.py            # 模块三：scan_dlp(text, direction) —— 敏感数据识别与脱敏占位
├── frontend/                         # 管理控制台前端（/login、接入应用、三大防护专页、系统设置）
└── docs/                             # 架构方案与文档
```

## RESTful API 概览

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
| 数据面代理 | `/gw/{app_key}/v1/chat/completions` | `POST` (200) |

## 快速启动

### 一键启动前后端（推荐）

- **macOS / Linux**：在根目录执行 `./start.sh`（按 `Ctrl+C` 同时停止前后端）
- **Windows**：直接双击根目录 `start.bat`

### 手动分别启动

#### 1. 启动后端（端口 `8090`）

首次启动会自动创建 `gateway.db` 并初始化默认账号、演示应用与示例规则：

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8090 --reload
```

> 仍保留 `app.py` 兼容薄垫片，旧命令 `uvicorn app:app` 同样可用。

接口文档地址：`http://127.0.0.1:8090/docs`

#### 2. 启动前端（端口 `5173`）

Vite 已配置 `/api` 与 `/gw` 开发代理自动转发至 `http://127.0.0.1:8090`：

```bash
cd frontend
npm install
npm run dev
```

浏览器访问：`http://127.0.0.1:5173`

## 默认登录账号（两角色多租户隔离）

系统采用 **平台管理员 (`admin`) + 接入客户 (`customer`)** 两角色多租户模型：客户仅可见并管理各自名下的应用、防护规则（Prompt / 工具 / 脱敏）、工具白名单与检测日志，跨客户越权请求由后端强制拦截并返回 `403 Forbidden`；管理员可查看并全量管理所有客户资源及系统设置。

| 角色 | 展示名 | 账号 | 密码 | 预置归属示例应用 |
| :--- | :--- | :--- | :--- | :--- |
| 平台管理员 (`admin`) | 平台管理员 | `sec_admin` | `admin123` | 全部应用 / 规则 / 工具 / 日志 / 系统设置 |
| 接入客户 (`customer`) | 客户A（电商客服） | `customer_a` | `cust123` | `app_dify_cs01`（企业智能客服助手） |
| 接入客户 (`customer`) | 客户B（金融分析） | `customer_b` | `cust123` | `app_lc_bi02`（数据分析 BI Agent） |
