# AI-SecGateway（大模型与智能体安全防护网关）

《信息安全实践（Ⅳ）》课程小组项目骨架。对外兼容 OpenAI `/v1/chat/completions` 反向代理与 `/api/tool/proxy` 工具安全网关，第三方 Agent 平台修改 `Base URL` 即可接入。

## 三大独立安全模块（对应 3 人分工）
- `modules/guardrail.py`：**模块一（输入/输出安全护栏）** —— 提示词注入/越狱检测、手机号/身份证/API Key 自动脱敏。
- `modules/tool_auth.py`：**模块二（工具调用鉴权与高危审批）** —— JWT + RBAC 权限隔离、工具参数防 SQLi/CMDi/SSRF/路径穿越校验、高危操作人工审批队列。
- `modules/audit_watermark.py`：**模块三（隐形水印溯源与防篡改审计）** —— 输出文本零宽字符隐形水印嵌入与提取溯源、SHA-256 链式哈希审计日志。

## 本地启动
```bash
uvicorn app:app --host 127.0.0.1 --port 8090 --reload
```
启动后访问 `http://127.0.0.1:8090/docs` 即可调试全部接口。
