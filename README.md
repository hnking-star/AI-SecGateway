# AI-SecGateway（大模型与智能体安全防护网关）

《信息安全实践（Ⅳ）》课程小组项目基础工程骨架，已完成 **React 控制台 + FastAPI 控制面/数据面骨架 + SQLite 持久化** 全链路打通。具体安全扫描检测算法已抽离为干净的占位模块（Stub），供小组成员按模块并行开发接入。

## 技术栈

- **后端**：Python 3.12 + FastAPI + Uvicorn + SQLite (WAL) + PyJWT + Pydantic
- **前端**：React 19 + TypeScript + Vite 8 + Ant Design 6 + React Router 7
- **鉴权与代理**：后台控制面 `/api/v1/admin/*` 使用 Bearer JWT 鉴权；数据面 `/gw/{app_key}/v1/chat/completions` 提供 OpenAI 兼容代理骨架。

## 目录结构与 3 人模块分工

```text
AI-SecGateway/
├── backend/                    # FastAPI 后端服务
│   ├── app.py                  # 统一入口（登录鉴权、后台 CRUD API、数据面代理骨架）
│   ├── database.py             # SQLite 建表与首次启动自动种子数据初始化
│   ├── crud.py                 # 数据库持久化 CRUD 封装
│   ├── requirements.txt        # Python 依赖清单
│   └── modules/                # 三大安全检测模块占位 Stub（3 人并行开发入口）
│       ├── prompt_scanner.py   # 模块一：scan_prompt(text, app_config) —— Prompt 注入扫描占位
│       ├── sql_tool_scanner.py # 模块二：scan_tool_call(tool_name, arguments, caller_role) —— 工具/SQL 扫描占位
│       └── dlp_scanner.py      # 模块三：scan_dlp(text, direction) —— 敏感数据识别与脱敏占位
├── frontend/                   # 管理控制台前端（/login、接入应用、三大防护专页、系统设置）
└── docs/                       # 架构方案与文档
```

## 快速启动

### 一键启动前后端（推荐）

- **macOS / Linux**：在根目录执行 `./start.sh`（按 `Ctrl+C` 同时停止前后端）
- **Windows**：直接双击根目录 `start.bat`

### 手动分别启动

### 1. 启动后端（端口 `8090`）

首次启动会自动创建 `gateway.db` 并初始化默认账号、演示应用与示例规则：

```bash
cd backend
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8090 --reload
```

接口文档地址：`http://127.0.0.1:8090/docs`

### 2. 启动前端（端口 `5173`）

Vite 已配置 `/api` 与 `/gw` 开发代理自动转发至 `http://127.0.0.1:8090`：

```bash
cd frontend
npm install
npm run dev
```

浏览器访问：`http://127.0.0.1:5173`

## 默认登录账号

| 角色 | 账号 | 密码 |
| :--- | :--- | :--- |
| 管理员 (`admin`) | `sec_admin` | `admin123` |
| 研发 (`employee`) | `emp_chenhao` | `emp123` |
| 访客 (`guest`) | `guest_auditor` | `guest123` |
