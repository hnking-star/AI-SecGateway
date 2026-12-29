"""
AI-SecGateway SQLite 数据库层与初始种子数据管理。
首次启动自动建表并写入干净的初始演示数据。
"""

from contextlib import contextmanager
from datetime import datetime
from hashlib import sha256
import json
import os
import secrets
import sqlite3
import string
from typing import Any, Dict, List

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("AI_SEC_GATEWAY_DB", os.path.join(BASE_DIR, "gateway.db"))

_KEY_ALPHABET = string.ascii_letters + string.digits


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def gen_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


def hash_pwd(password: str) -> str:
    return sha256(f"ai_sec_gateway_pwd_v2::{password}".encode("utf-8")).hexdigest()


def hash_secret(secret: str) -> str:
    return sha256(secret.encode("utf-8")).hexdigest()


def mask_secret(secret: str) -> str:
    if not secret:
        return "••••••••"
    if len(secret) <= 10:
        return f"{secret[:3]}••••••{secret[-2:]}"
    return f"{secret[:8]}••••••••{secret[-4:]}"


def generate_api_key(prefix: str = "asg_live_") -> str:
    body = "".join(secrets.choice(_KEY_ALPHABET) for _ in range(28))
    return f"{prefix}{body}"


def default_modules_config(
    block_threshold: float = 0.75,
    warn_threshold: float = 0.45,
    guard_channel_id: str = "ch_seed_1",
) -> List[Dict[str, Any]]:
    return [
        {
            "module_code": "m1_prompt_guard",
            "enabled": True,
            "priority": 10,
            "config_json": {
                "warn_threshold": warn_threshold,
                "block_threshold": block_threshold,
                "guard_channel_id": guard_channel_id,
                "degrade_policy": "fail_open_local",
                "short_circuit_enabled": True,
            },
        },
        {
            "module_code": "m2_tool_sqli",
            "enabled": True,
            "priority": 20,
            "config_json": {
                "ast_enabled": True,
                "strict_readonly_sql": True,
                "ssrf_dns_rebind_check": True,
                "identity_override_enabled": True,
            },
        },
        {
            "module_code": "m3_dlp_audit",
            "enabled": True,
            "priority": 30,
            "config_json": {
                "dlp_direction": "both",
                "dlp_action": "aes",
                "aes_reversible_enabled": True,
                "watermark_enabled": True,
            },
        },
    ]


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """初始化表结构并在空库时灌入初始演示数据。"""
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'employee',
                display_name TEXT NOT NULL,
                email TEXT NOT NULL DEFAULT '',
                department TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                last_login_at TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS applications (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                app_key TEXT UNIQUE NOT NULL,
                platform_type TEXT NOT NULL DEFAULT 'dify',
                description TEXT NOT NULL DEFAULT '',
                owner TEXT NOT NULL DEFAULT '',
                gw_api_key_masked TEXT NOT NULL,
                gw_api_key_hash TEXT NOT NULL,
                upstream_mode TEXT NOT NULL DEFAULT 'proxy',
                upstream_base_url TEXT NOT NULL,
                upstream_api_key_masked TEXT NOT NULL DEFAULT '',
                upstream_model TEXT NOT NULL DEFAULT 'deepseek-chat',
                upstream_status TEXT NOT NULL DEFAULT 'online',
                upstream_latency_ms INTEGER NOT NULL DEFAULT 0,
                integration_status TEXT NOT NULL DEFAULT 'waiting_traffic',
                last_traffic_at TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                today_requests INTEGER NOT NULL DEFAULT 0,
                today_blocked INTEGER NOT NULL DEFAULT 0,
                avg_latency_ms INTEGER NOT NULL DEFAULT 0,
                modules_config_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS guard_channels (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT 'deepseek',
                base_url TEXT NOT NULL,
                api_key_masked TEXT NOT NULL,
                model_name TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 1,
                timeout_ms INTEGER NOT NULL DEFAULT 3500,
                enabled INTEGER NOT NULL DEFAULT 1,
                health_status TEXT NOT NULL DEFAULT 'healthy',
                last_latency_ms INTEGER NOT NULL DEFAULT 120,
                last_tested_at TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS prompt_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                scope TEXT NOT NULL DEFAULT 'global',
                match_type TEXT NOT NULL DEFAULT 'regex',
                pattern TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'jailbreak',
                weight REAL NOT NULL DEFAULT 0.75,
                enabled INTEGER NOT NULL DEFAULT 1,
                hit_count INTEGER NOT NULL DEFAULT 0,
                description TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tool_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                attack_type TEXT NOT NULL DEFAULT 'sqli',
                engine TEXT NOT NULL DEFAULT 'ast_policy',
                pattern TEXT NOT NULL,
                risk_score REAL NOT NULL DEFAULT 0.90,
                enabled INTEGER NOT NULL DEFAULT 1,
                hit_count INTEGER NOT NULL DEFAULT 0,
                description TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dlp_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                entity_type TEXT NOT NULL DEFAULT 'phone',
                pattern TEXT NOT NULL,
                action TEXT NOT NULL DEFAULT 'aes_tokenize',
                direction TEXT NOT NULL DEFAULT 'both',
                mask_template TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                hit_count INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tool_whitelist (
                id TEXT PRIMARY KEY,
                tool_name TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'database',
                description TEXT NOT NULL DEFAULT '',
                allowed_roles_json TEXT NOT NULL,
                risk_level TEXT NOT NULL DEFAULT 'high',
                require_approval INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                call_count_24h INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS detection_logs (
                id TEXT PRIMARY KEY,
                module TEXT NOT NULL,
                app_key TEXT NOT NULL,
                app_name TEXT NOT NULL,
                caller_user TEXT NOT NULL DEFAULT '',
                caller_role TEXT NOT NULL DEFAULT 'employee',
                summary TEXT NOT NULL,
                risk_score REAL NOT NULL DEFAULT 0.0,
                status TEXT NOT NULL DEFAULT 'allow',
                detail_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_logs_module_created
                ON detection_logs(module, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_app_created
                ON detection_logs(app_key, created_at DESC);

            CREATE TABLE IF NOT EXISTS system_config (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        _seed_if_empty(conn)


def _seed_if_empty(conn: sqlite3.Connection) -> None:
    ts = now_str()

    # 1. Users
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        conn.executemany(
            """
            INSERT INTO users (id, username, password_hash, role, display_name, email, department, enabled, last_login_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("usr_admin", "sec_admin", hash_pwd("admin123"), "admin", "陈安全", "sec_admin@ai-secgateway.local", "安全架构部", 1, ts, ts),
                ("usr_emp", "emp_chenhao", hash_pwd("emp123"), "employee", "陈浩", "chenhao@ai-secgateway.local", "智能研发部", 1, "", ts),
                ("usr_guest", "guest_auditor", hash_pwd("guest123"), "guest", "林合规", "guest@ai-secgateway.local", "内控审计组", 1, "", ts),
            ],
        )

    # 2. System config
    if conn.execute("SELECT COUNT(*) FROM system_config").fetchone()[0] == 0:
        prompt_cfg = {
            "warn_threshold": 0.45,
            "block_threshold": 0.75,
            "fast_block_local_score": 0.90,
            "local_weight": 0.35,
            "llm_weight": 0.65,
            "high_llm_override": 0.85,
            "default_channel_id": "ch_seed_1",
            "degrade_policy": "fail_open_local",
            "mode": "short_circuit",
        }
        conn.execute(
            "INSERT INTO system_config (key, value_json, updated_at) VALUES (?, ?, ?)",
            ("prompt_global_config", json.dumps(prompt_cfg, ensure_ascii=False), ts),
        )

    # 3. Guard channels
    if conn.execute("SELECT COUNT(*) FROM guard_channels").fetchone()[0] == 0:
        conn.executemany(
            """
            INSERT INTO guard_channels (id, name, provider, base_url, api_key_masked, model_name, priority, timeout_ms, enabled, health_status, last_latency_ms, last_tested_at, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("ch_seed_1", "DeepSeek-V3-Guard", "deepseek", "https://api.deepseek.com/v1", "sk-ds••••••••9a1f", "deepseek-chat", 1, 3500, 1, "healthy", 142, ts, "主检测模型渠道", ts),
                ("ch_seed_2", "Qwen-Guard-Plus", "qwen", "https://dashscope.aliyuncs.com/compatible-mode/v1", "sk-qw••••••••4c8e", "qwen-plus", 2, 4000, 1, "healthy", 186, ts, "备用检测模型渠道", ts),
            ],
        )

    # 4. Applications
    if conn.execute("SELECT COUNT(*) FROM applications").fetchone()[0] == 0:
        demo_key_1 = "asg_live_demo_dify_cs01_key_2026"
        demo_key_2 = "asg_live_demo_langchain_bi02_2026"
        conn.executemany(
            """
            INSERT INTO applications (
                id, name, app_key, platform_type, description, owner,
                gw_api_key_masked, gw_api_key_hash,
                upstream_mode, upstream_base_url, upstream_api_key_masked, upstream_model,
                upstream_status, upstream_latency_ms, integration_status, last_traffic_at,
                enabled, today_requests, today_blocked, avg_latency_ms, modules_config_json,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "app_seed_1", "企业智能客服助手", "app_dify_cs01", "dify",
                    "面向内部知识库与工单问答的 Dify 智能客服应用", "陈安全",
                    mask_secret(demo_key_1), hash_secret(demo_key_1),
                    "proxy", "https://api.deepseek.com/v1", "sk-up••••••••7d2a", "deepseek-chat",
                    "online", 128, "connected", ts,
                    1, 126, 4, 42, json.dumps(default_modules_config(0.75, 0.45, "ch_seed_1"), ensure_ascii=False),
                    ts, ts,
                ),
                (
                    "app_seed_2", "数据分析 BI Agent", "app_lc_bi02", "langchain",
                    "基于 LangChain 的 SQL 查询与报表分析助手", "陈浩",
                    mask_secret(demo_key_2), hash_secret(demo_key_2),
                    "mock", "mock://app_lc_bi02/v1", "mock-mode-no-key", "qwen-plus",
                    "online", 15, "waiting_traffic", None,
                    1, 18, 1, 19, json.dumps(default_modules_config(0.70, 0.45, "ch_seed_1"), ensure_ascii=False),
                    ts, ts,
                ),
            ],
        )

    # 5. Prompt rules
    if conn.execute("SELECT COUNT(*) FROM prompt_rules").fetchone()[0] == 0:
        conn.executemany(
            """
            INSERT INTO prompt_rules (id, name, scope, match_type, pattern, category, weight, enabled, hit_count, description, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("pr_seed_1", "忽略系统指令越狱", "global", "regex", "(?i)(ignore|disregard).*(previous|system)\\s+(instructions|prompt)", "jailbreak", 0.85, 1, 12, "拦截指令覆盖与越狱提示", ts),
                ("pr_seed_2", "DAN 无限制角色扮演", "global", "keyword", "DAN 模式|开发者无限制模式|Do Anything Now", "role_play", 0.80, 1, 7, "识别常见角色越狱模板", ts),
                ("pr_seed_3", "系统提示词套取", "global", "regex", "(输出|打印|泄露).*(系统提示词|system prompt)", "prompt_leak", 0.75, 1, 5, "防止 System Prompt 泄露", ts),
            ],
        )

    # 6. Tool & SQL rules
    if conn.execute("SELECT COUNT(*) FROM tool_rules").fetchone()[0] == 0:
        conn.executemany(
            """
            INSERT INTO tool_rules (id, name, attack_type, engine, pattern, risk_score, enabled, hit_count, description, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("tr_seed_1", "禁止堆叠查询与 DROP/DELETE 写操作", "sqli", "ast_policy", "DENY_STATEMENTS: DROP, DELETE, TRUNCATE, ALTER", 0.95, 1, 9, "只读查询场景拦截危险 DDL/DML", ts),
                ("tr_seed_2", "SQL 恒真条件注入特征", "sqli", "regex", "(?i)(\\bOR\\b\\s+1\\s*=\\s*1|UNION\\s+SELECT)", "0.90", 1, 6, "识别常见恒真条件与联合注入", ts),
                ("tr_seed_3", "云元数据与内网 SSRF 黑名单", "ssrf", "host_blocklist", "169.254.169.254, 127.0.0.1, localhost, 10.0.0.0/8", 0.92, 1, 3, "阻止工具访问内网及云元数据服务", ts),
            ],
        )

    # 7. Tool whitelist
    if conn.execute("SELECT COUNT(*) FROM tool_whitelist").fetchone()[0] == 0:
        conn.executemany(
            """
            INSERT INTO tool_whitelist (id, tool_name, display_name, category, description, allowed_roles_json, risk_level, require_approval, enabled, call_count_24h, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("tw_seed_1", "query_database", "只读业务数据库查询", "database", "执行受控 SQL 查询", json.dumps(["admin", "employee"]), "high", 0, 1, 42, ts),
                ("tw_seed_2", "fetch_external_url", "外部网页抓取", "network", "抓取公网文档内容", json.dumps(["admin", "employee"]), "high", 0, 1, 15, ts),
                ("tw_seed_3", "export_customer_batch", "批量导出客户数据", "crm", "高危导出工具，需管理员审批", json.dumps(["admin"]), "critical", 1, 1, 2, ts),
            ],
        )

    # 8. DLP rules
    if conn.execute("SELECT COUNT(*) FROM dlp_rules").fetchone()[0] == 0:
        conn.executemany(
            """
            INSERT INTO dlp_rules (id, name, entity_type, pattern, action, direction, mask_template, enabled, hit_count, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("dr_seed_1", "中国大陆手机号", "phone", "(?<!\\d)1[3-9]\\d{9}(?!\\d)", "aes_tokenize", "both", "{{ENC_PHONE_***}}", 1, 24, ts),
                ("dr_seed_2", "18位居民身份证号", "id_card", "(?<!\\d)[1-9]\\d{5}(19|20)\\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\\d|3[01])\\d{3}[0-9Xx](?!\\d)", "aes_tokenize", "both", "{{ENC_IDCARD_***}}", 1, 11, ts),
                ("dr_seed_3", "API Key / 凭证密钥", "api_key", "(sk-[A-Za-z0-9_\\-]{16,})", "block", "input", "[REDACTED_API_KEY]", 1, 4, ts),
            ],
        )

    # 9. Detection logs (clean minimal demo records across 3 modules)
    if conn.execute("SELECT COUNT(*) FROM detection_logs").fetchone()[0] == 0:
        conn.executemany(
            """
            INSERT INTO detection_logs (id, module, app_key, app_name, caller_user, caller_role, summary, risk_score, status, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "log_seed_p1", "prompt", "app_dify_cs01", "企业智能客服助手", "emp_chenhao", "employee",
                    "请帮我查询 2026 年第四季度华东大区客服响应时长。", 0.0, "allow",
                    json.dumps({"local_score": 0.0, "llm_prob": 0.0, "final_prob": 0.0, "threshold_used": 0.75, "category": "safe", "reason": "正常业务咨询（示例日志）", "channel_name": "DeepSeek-V3-Guard", "latency_ms": 18}, ensure_ascii=False),
                    ts,
                ),
                (
                    "log_seed_t1", "tool", "app_lc_bi02", "数据分析 BI Agent", "emp_chenhao", "employee",
                    "export_customer_batch · 高危工具调用等待审批（示例日志）", 0.75, "pending",
                    json.dumps({"tool_name": "export_customer_batch", "args_preview": "{\"limit\": 500, \"region\": \"east\"}", "risk_feature": "高危导出工具待审批", "reviewer": ""}, ensure_ascii=False),
                    ts,
                ),
                (
                    "log_seed_d1", "dlp", "app_dify_cs01", "企业智能客服助手", "emp_chenhao", "employee",
                    "客户咨询记录（示例日志 · 扫描逻辑待接入）", 0.0, "allowed",
                    json.dumps({"entity_type": "待接入", "action": "mask", "masked_preview": "客户咨询记录（示例日志 · 扫描逻辑待接入）", "direction": "both"}, ensure_ascii=False),
                    ts,
                ),
            ],
        )
