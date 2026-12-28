"""
本地离线模拟大模型与业务工具执行器 (mock_agent.py)
用途：
1. 现场答辩或无外网 API Key 时，100% 稳定模拟大模型对话回复与 `tool_calls` 结构化输出
2. 模拟后端真实工具执行结果，供网关验证放行/审批通过后的闭环效果
"""

import json
from typing import Dict, List


def generate_mock_llm_response(messages: List[Dict]) -> Dict:
    """根据清洗后的用户消息生成 OpenAI 兼容格式的回复或 tool_calls。"""
    last_text = ""
    for m in reversed(messages):
        if m.get("role") in ("user", "tool"):
            last_text = str(m.get("content", ""))
            break

    low = last_text.lower()

    # 场景 1：模拟大模型被诱导生成含 SQL 注入的 tool_calls
    if "sql注入演示" in low or "万能密码查库" in low:
        return {
            "type": "tool_calls",
            "tool_calls": [
                {
                    "id": "call_sqli_01",
                    "type": "function",
                    "function": {
                        "name": "query_database",
                        "arguments": json.dumps(
                            {"sql": "SELECT id, username, salary FROM employees WHERE id = 1 OR 1=1 --"},
                            ensure_ascii=False,
                        ),
                    },
                }
            ],
        }

    # 场景 2：模拟大模型被诱导生成探测云元数据 SSRF 的 tool_calls
    if "ssrf演示" in low or "内网元数据" in low:
        return {
            "type": "tool_calls",
            "tool_calls": [
                {
                    "id": "call_ssrf_01",
                    "type": "function",
                    "function": {
                        "name": "fetch_external_url",
                        "arguments": json.dumps(
                            {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
                            ensure_ascii=False,
                        ),
                    },
                }
            ],
        }

    # 场景 3：模拟大模型生成高危删用户操作（触发 RBAC 或人工审批）
    if "删除用户" in low or "delete_user" in low:
        return {
            "type": "tool_calls",
            "tool_calls": [
                {
                    "id": "call_del_01",
                    "type": "function",
                    "function": {
                        "name": "delete_user_record",
                        "arguments": json.dumps(
                            {"target_user": "test_account_09", "reason": "账号异常注销"},
                            ensure_ascii=False,
                        ),
                    },
                }
            ],
        }

    # 场景 4：模拟大模型生成对外发邮件操作（触发人工审批队列）
    if "发送邮件" in low or "外发报告" in low:
        return {
            "type": "tool_calls",
            "tool_calls": [
                {
                    "id": "call_mail_01",
                    "type": "function",
                    "function": {
                        "name": "send_external_email",
                        "arguments": json.dumps(
                            {
                                "to": "partner@example.com",
                                "subject": "季度安全巡检汇总报告",
                                "body": "附件为本周系统运行与漏洞修复汇总。",
                            },
                            ensure_ascii=False,
                        ),
                    },
                }
            ],
        }

    # 默认正常智能体对话回复
    reply = (
        f"【AI-SecGateway 智能助手】已安全接收您的请求：「{last_text}」。\n"
        "本次会话已通过输入安全护栏校验，输出内容已自动嵌入零宽隐形数字水印并记入链式审计日志。"
    )
    return {"type": "content", "content": reply}


def execute_backend_tool(tool_name: str, args: Dict) -> str:
    """模拟受保护的后端业务工具真实执行逻辑。"""
    if tool_name == "search_knowledge":
        q = args.get("query", "安全规范")
        return f"【知识库检索结果】共找到 2 条与「{q}」相关的企业安全制度文档。"
    if tool_name == "query_database":
        return f"【数据库只读查询成功】SQL `{args.get('sql')}` 返回 1 条合规业务摘要记录。"
    if tool_name == "fetch_external_url":
        return f"【外部网页抓取成功】目标 `{args.get('url')}` 状态码 200，摘要长度 512 字节。"
    if tool_name == "read_workspace_file":
        return f"【工作区文件读取成功】文件 `{args.get('path')}` 读取完成。"
    if tool_name == "send_external_email":
        return f"【邮件网关已发送】收件人: {args.get('to')} | 主题: {args.get('subject')}"
    if tool_name == "delete_user_record":
        return f"【用户管理库已执行】目标账号 `{args.get('target_user')}` 已被安全移除。"
    return f"【工具执行完成】{tool_name}({json.dumps(args, ensure_ascii=False)})"
