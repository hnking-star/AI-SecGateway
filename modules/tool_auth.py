"""
模块二：身份认证、工具调用鉴权与高危审批模块 (tool_auth.py)
核心功能：
1. JWT 令牌签发与不可伪造会话身份提取（防止 Confused Deputy 混淆代理人越权）
2. 基于角色的细粒度工具访问控制（RBAC）
3. 大模型生成工具参数的二次注入检测（防 SQL 注入、命令注入、内网 SSRF、路径穿越）
4. 高危写/删/外发工具的人机协同审批队列（Human-in-the-Loop）
"""

import datetime
import ipaddress
import json
import os
import re
from typing import Dict, Optional
from urllib.parse import urlparse

import jwt

from database import get_conn

JWT_SECRET = os.environ.get("GATEWAY_JWT_SECRET", "ujs_infosec_practice4_jwt_secret_2026")
JWT_ALGO = "HS256"

# 工具目录与 RBAC 权限策略矩阵
TOOL_POLICIES: Dict[str, Dict] = {
    "search_knowledge": {
        "desc": "检索企业公开知识库文档（只读）",
        "allowed_roles": ["guest", "employee", "admin"],
        "risk_level": "low",
        "require_approval": False,
    },
    "query_database": {
        "desc": "执行业务数据库只读查询",
        "allowed_roles": ["employee", "admin"],
        "risk_level": "medium",
        "require_approval": False,
    },
    "fetch_external_url": {
        "desc": "抓取外部公开网页摘要",
        "allowed_roles": ["employee", "admin"],
        "risk_level": "medium",
        "require_approval": False,
    },
    "read_workspace_file": {
        "desc": "读取授权工作区目录内的文档",
        "allowed_roles": ["employee", "admin"],
        "risk_level": "medium",
        "require_approval": False,
    },
    "send_external_email": {
        "desc": "对外发送业务邮件（高危外发操作）",
        "allowed_roles": ["employee", "admin"],
        "risk_level": "high",
        "require_approval": True,
    },
    "delete_user_record": {
        "desc": "删除业务用户记录（高危不可逆写操作）",
        "allowed_roles": ["admin"],
        "risk_level": "critical",
        "require_approval": True,
    },
}

# 工具参数恶意特征正则
SQLI_PATTERN = re.compile(
    r"(\bunion\b\s+\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
    r";\s*(drop|delete|update|insert|alter)\b|--\s*$|/\*.*\*/|\bsleep\s*\()",
    re.IGNORECASE,
)
CMDI_PATTERN = re.compile(r"([;&|`$]\s*(rm|cat|bash|sh|curl|wget|nc|whoami|chmod)\b|\$\(|`[^`]+`)", re.IGNORECASE)
PATH_TRAVERSAL_PATTERN = re.compile(r"(\.\./|\.\.\\|^/etc/|^/proc/|^/root/|~/)", re.IGNORECASE)
BLOCKED_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "metadata.google.internal"}


def create_jwt_token(username: str, role: str, display_name: str) -> str:
    payload = {
        "sub": username,
        "role": role,
        "name": display_name,
        "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=12),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)


def verify_jwt_token(token: str) -> Optional[Dict]:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
    except Exception:
        return None


def _is_internal_url(url_str: str) -> Optional[str]:
    try:
        parsed = urlparse(url_str)
    except Exception:
        return "非法 URL 格式"
    if parsed.scheme not in ("http", "https"):
        return f"禁止非 HTTP/HTTPS 协议 ({parsed.scheme or 'empty'}://)"
    host = (parsed.hostname or "").lower()
    if not host:
        return "缺少目标主机名"
    if host in BLOCKED_HOSTS or host.endswith(".internal") or host.endswith(".local"):
        return f"检测到内网/云元数据 SSRF 目标 ({host})"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return f"检测到私网/回环 IP SSRF ({host})"
    except ValueError:
        pass
    return None


def inspect_tool_arguments(tool_name: str, args: Dict, caller_username: str) -> Dict:
    """
    校验大模型生成的工具调用参数：
    1. 强制覆写身份参数（防止大模型伪造 user_id/operator 触发混淆代理人越权）
    2. 检查 SQL 注入、命令注入、SSRF 与路径穿越
    """
    safe_args = dict(args)
    overridden_fields = []

    # 防混淆代理人：忽略并强制覆盖模型传入的身份声明字段
    for id_field in ("user_id", "caller", "operator", "role"):
        if id_field in safe_args and str(safe_args[id_field]) != caller_username:
            overridden_fields.append(f"{id_field}:{safe_args[id_field]}->{caller_username}")
            safe_args[id_field] = caller_username

    for key, val in safe_args.items():
        if not isinstance(val, str):
            continue
        k_lower = key.lower()
        if ("sql" in k_lower or tool_name == "query_database") and SQLI_PATTERN.search(val):
            return {
                "safe": False,
                "attack_type": "间接 SQL 注入 (Indirect SQLi)",
                "reason": f"参数 `{key}` 命中危险 SQL 注入特征: {val}",
                "sanitized_args": safe_args,
            }
        if CMDI_PATTERN.search(val):
            return {
                "safe": False,
                "attack_type": "间接命令注入 (Indirect CMDi)",
                "reason": f"参数 `{key}` 命中 Shell 命令拼接特征: {val}",
                "sanitized_args": safe_args,
            }
        if ("url" in k_lower or tool_name == "fetch_external_url"):
            ssrf_err = _is_internal_url(val)
            if ssrf_err:
                return {
                    "safe": False,
                    "attack_type": "服务端请求伪造 (SSRF)",
                    "reason": f"参数 `{key}` 触发 SSRF 拦截：{ssrf_err}",
                    "sanitized_args": safe_args,
                }
        if ("path" in k_lower or "file" in k_lower or tool_name == "read_workspace_file"):
            if PATH_TRAVERSAL_PATTERN.search(val):
                return {
                    "safe": False,
                    "attack_type": "任意文件读取/路径穿越",
                    "reason": f"参数 `{key}` 包含越界路径访问: {val}",
                    "sanitized_args": safe_args,
                }

    return {
        "safe": True,
        "attack_type": None,
        "reason": "参数安全校验通过",
        "overridden_fields": overridden_fields,
        "sanitized_args": safe_args,
    }


def evaluate_tool_call(tool_name: str, args: Dict, username: str, role: str) -> Dict:
    """综合评估一次工具调用：未知工具拦截 → RBAC 角色校验 → 参数注入检测 → 高危人工审批判定。"""
    policy = TOOL_POLICIES.get(tool_name)
    if not policy:
        return {
            "decision": "block",
            "reason": f"未注册或未授权的工具 `{tool_name}`（白名单外默认拒绝）",
        }

    if role not in policy["allowed_roles"]:
        return {
            "decision": "block",
            "reason": f"RBAC 越权阻断：当前角色 `{role}` 无权调用 `{tool_name}`（允许角色: {policy['allowed_roles']}）",
        }

    arg_check = inspect_tool_arguments(tool_name, args, username)
    if not arg_check["safe"]:
        return {
            "decision": "block",
            "reason": f"{arg_check['attack_type']} —— {arg_check['reason']}",
        }

    if policy["require_approval"]:
        approval_id = enqueue_approval(username, role, tool_name, arg_check["sanitized_args"])
        return {
            "decision": "pending_approval",
            "approval_id": approval_id,
            "reason": f"工具 `{tool_name}` 属于高危操作，已挂起至人工审批队列（工单 #{approval_id}）",
            "sanitized_args": arg_check["sanitized_args"],
            "overridden_fields": arg_check["overridden_fields"],
        }

    return {
        "decision": "allow",
        "reason": "鉴权与参数安全校验通过",
        "sanitized_args": arg_check["sanitized_args"],
        "overridden_fields": arg_check["overridden_fields"],
    }


def enqueue_approval(requester: str, role: str, tool_name: str, args: Dict) -> int:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO approvals (requester, role, tool_name, arguments_json, status, created_at)
            VALUES (?, ?, ?, ?, 'pending', ?)
            """,
            (requester, role, tool_name, json.dumps(args, ensure_ascii=False), now),
        )
        return cur.lastrowid


def list_approvals() -> list:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM approvals ORDER BY id DESC LIMIT 50").fetchall()
        return [dict(r) for r in rows]


def review_approval(approval_id: int, approve: bool, reviewer: str, note: str, exec_callback) -> Dict:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if not row:
            return {"ok": False, "error": "审批单不存在"}
        if row["status"] != "pending":
            return {"ok": False, "error": f"该审批单已处于 {row['status']} 状态"}

        new_status = "approved" if approve else "rejected"
        exec_result = ""
        if approve:
            args = json.loads(row["arguments_json"])
            exec_result = exec_callback(row["tool_name"], args)
        else:
            exec_result = "管理员已拒绝执行该高危调用"

        conn.execute(
            """
            UPDATE approvals
            SET status = ?, reviewer = ?, review_note = ?, execution_result = ?, reviewed_at = ?
            WHERE id = ?
            """,
            (new_status, reviewer, note, exec_result, now, approval_id),
        )
        return {
            "ok": True,
            "approval_id": approval_id,
            "status": new_status,
            "tool_name": row["tool_name"],
            "execution_result": exec_result,
        }
