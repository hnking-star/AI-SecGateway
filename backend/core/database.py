"""
SQLite (WAL) 数据库连接管理、建表与幂等种子数据初始化。
"""

from contextlib import contextmanager
from datetime import datetime
from hashlib import sha256
import json
import secrets
import sqlite3
import string
from typing import Any, Dict, Iterator, List

from core.config import settings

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
                "fast_block_threshold": 0.90,
                "guard_channel_id": guard_channel_id,
                "degrade_policy": "fail_open_local",
                "short_circuit_enabled": True,
                "system_prompt_fingerprints": [],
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
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(settings.db_path)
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
    """初始化表结构并在空表时幂等灌入初始演示数据。"""
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'customer',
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
                owner_id TEXT REFERENCES users(id) ON DELETE SET NULL,
                owner TEXT NOT NULL DEFAULT '',
                gw_api_key_masked TEXT NOT NULL,
                gw_api_key_hash TEXT NOT NULL,
                upstream_mode TEXT NOT NULL DEFAULT 'proxy',
                upstream_base_url TEXT NOT NULL,
                upstream_api_key_masked TEXT NOT NULL DEFAULT '',
                upstream_api_key_raw TEXT NOT NULL DEFAULT '',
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

            CREATE INDEX IF NOT EXISTS idx_applications_owner_id
                ON applications(owner_id);

            CREATE TABLE IF NOT EXISTS guard_channels (
                id TEXT PRIMARY KEY,
                owner_id TEXT REFERENCES users(id) ON DELETE SET NULL,
                name TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT 'deepseek',
                base_url TEXT NOT NULL,
                api_key_masked TEXT NOT NULL,
                api_key_raw TEXT NOT NULL DEFAULT '',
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

            CREATE TABLE IF NOT EXISTS security_rules (
                id TEXT PRIMARY KEY,
                module TEXT NOT NULL,
                owner_id TEXT REFERENCES users(id) ON DELETE SET NULL,
                name TEXT NOT NULL,
                pattern TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                hit_count INTEGER NOT NULL DEFAULT 0,
                description TEXT NOT NULL DEFAULT '',
                config_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_rules_module_updated
                ON security_rules(module, updated_at DESC);
            CREATE INDEX IF NOT EXISTS idx_rules_owner_id
                ON security_rules(owner_id);

            CREATE TABLE IF NOT EXISTS tool_whitelist (
                id TEXT PRIMARY KEY,
                owner_id TEXT REFERENCES users(id) ON DELETE SET NULL,
                tool_name TEXT NOT NULL,
                display_name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'database',
                description TEXT NOT NULL DEFAULT '',
                allowed_roles_json TEXT NOT NULL,
                risk_level TEXT NOT NULL DEFAULT 'high',
                require_approval INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                call_count_24h INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                UNIQUE(owner_id, tool_name)
            );

            CREATE INDEX IF NOT EXISTS idx_tools_owner_id
                ON tool_whitelist(owner_id);

            CREATE TABLE IF NOT EXISTS detection_logs (
                id TEXT PRIMARY KEY,
                module TEXT NOT NULL,
                app_key TEXT NOT NULL,
                app_name TEXT NOT NULL,
                caller_user TEXT NOT NULL DEFAULT '',
                caller_role TEXT NOT NULL DEFAULT 'customer',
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

            CREATE TABLE IF NOT EXISTS dlp_vault (
                id TEXT PRIMARY KEY,
                trace_id TEXT NOT NULL,
                app_id TEXT NOT NULL DEFAULT '',
                placeholder TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_dlp_vault_trace
                ON dlp_vault(trace_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_dlp_vault_trace_placeholder
                ON dlp_vault(trace_id, placeholder);
            """
        )
        _ensure_columns(conn)
        _seed_if_empty(conn)
        _ensure_baseline_tool_rules(conn)


BASELINE_TOOL_RULES = [
    (
        "cmdi_chain",
        "Shell 命令拼接与危险系统指令",
        r"(?:;|\|\||&&|\|)\s*(?:rm|cat|sh|bash|zsh|dash|curl|wget|nc|ncat|netcat|python|python3|perl|ruby|php|chmod|chown|id|whoami|uname|env|printenv|kill|dd|mkfs|reboot|shutdown|passwd)\b",
        "拦截工具参数中的分号/管道符拼接危险系统命令",
        {"attack_type": "cmdi", "engine": "regex", "risk_score": 0.94},
    ),
    (
        "cmdi_subshell",
        "Shell 命令替换与交互式终端",
        r"\$\([^)]{1,200}\)|`[^`]{1,200}`|\b(?:bash\s+-i|/bin/sh|/bin/bash|powershell\s+-enc)\b",
        "拦截 $(...) / 反引号命令替换与交互式 Shell 注入",
        {"attack_type": "cmdi", "engine": "regex", "risk_score": 0.94},
    ),
    (
        "path_dotdot",
        "目录路径穿越序列 (../)",
        r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%2e%2e%5c)",
        "拦截工具参数中的多级目录穿越序列",
        {"attack_type": "path_traversal", "engine": "regex", "risk_score": 0.92},
    ),
    (
        "path_sensitive",
        "敏感系统文件路径访问",
        r"(?:/etc/passwd|/etc/shadow|/etc/hosts|/proc/self|/proc/\d+|/root/\.ssh|c:\\windows\\system32)",
        "拦截访问 /etc/passwd、/root/.ssh 等高敏系统文件",
        {"attack_type": "path_traversal", "engine": "regex", "risk_score": 0.95},
    ),
]


def _ensure_baseline_tool_rules(conn: sqlite3.Connection) -> None:
    """一次性为现有客户租户补齐各自独立的内置命令注入与路径穿越基线规则（后续删除/修改永久保留）。"""
    done = conn.execute(
        "SELECT 1 FROM system_config WHERE key = 'migration_baseline_tool_rules_v1'"
    ).fetchone()
    if done:
        return
    ts = now_str()
    customers = conn.execute("SELECT id FROM users WHERE role = 'customer'").fetchall()
    for row in customers:
        uid = row["id"]
        for suffix, name, pattern, desc, cfg in BASELINE_TOOL_RULES:
            rid = f"tr_base_{uid}_{suffix}"
            conn.execute(
                """
                INSERT OR IGNORE INTO security_rules
                (id, module, owner_id, name, pattern, enabled, hit_count, description, config_json, updated_at)
                VALUES (?, 'tool', ?, ?, ?, 1, 0, ?, ?, ?)
                """,
                (rid, uid, name, pattern, desc, json.dumps(cfg, ensure_ascii=False), ts),
            )
    conn.execute(
        "INSERT OR REPLACE INTO system_config (key, value_json, updated_at) VALUES (?, ?, ?)",
        ("migration_baseline_tool_rules_v1", json.dumps({"applied": True}), ts),
    )


def _ensure_columns(conn: sqlite3.Connection) -> None:
    """兼容旧版 SQLite 数据库：补齐新增可选列。"""
    app_cols = {r["name"] for r in conn.execute("PRAGMA table_info(applications)").fetchall()}
    if "upstream_api_key_raw" not in app_cols:
        conn.execute("ALTER TABLE applications ADD COLUMN upstream_api_key_raw TEXT NOT NULL DEFAULT ''")
    ch_cols = {r["name"] for r in conn.execute("PRAGMA table_info(guard_channels)").fetchall()}
    if "api_key_raw" not in ch_cols:
        conn.execute("ALTER TABLE guard_channels ADD COLUMN api_key_raw TEXT NOT NULL DEFAULT ''")
    if "owner_id" not in ch_cols:
        conn.execute("ALTER TABLE guard_channels ADD COLUMN owner_id TEXT REFERENCES users(id) ON DELETE SET NULL")
    if "system_prompt" not in ch_cols:
        conn.execute("ALTER TABLE guard_channels ADD COLUMN system_prompt TEXT NOT NULL DEFAULT ''")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_channels_owner_id ON guard_channels(owner_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_applications_gw_key_hash ON applications(gw_api_key_hash)")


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
                ("usr_admin", "sec_admin", hash_pwd("admin123"), "admin", "平台管理员", "sec_admin@ai-secgateway.local", "平台安全部", 1, ts, ts),
                ("usr_cust_a", "customer_a", hash_pwd("cust123"), "customer", "客户A（电商客服）", "customer_a@ai-secgateway.local", "电商客服业务", 1, "", ts),
                ("usr_cust_b", "customer_b", hash_pwd("cust123"), "customer", "客户B（金融分析）", "customer_b@ai-secgateway.local", "金融分析业务", 1, "", ts),
            ],
        )

    # 2. Module global configs
    if conn.execute("SELECT COUNT(*) FROM system_config").fetchone()[0] == 0:
        default_configs = [
            (
                "module_config:prompt",
                {
                    "warn_threshold": 0.45,
                    "block_threshold": 0.75,
                    "fast_block_threshold": 0.90,
                    "fast_block_local_score": 0.90,
                    "local_weight": 0.40,
                    "llm_weight": 0.60,
                    "high_llm_override": 0.85,
                    "default_channel_id": "ch_seed_1",
                    "degrade_policy": "fail_open_local",
                    "mode": "short_circuit",
                },
            ),
            (
                "module_config:tool",
                {
                    "strict_readonly_sql": True,
                    "ast_enabled": True,
                    "ssrf_dns_rebind_check": True,
                    "high_risk_require_approval": True,
                },
            ),
            (
                "module_config:dlp",
                {
                    "default_direction": "both",
                    "default_action": "aes_tokenize",
                    "aes_reversible_enabled": True,
                    "watermark_enabled": True,
                },
            ),
        ]
        conn.executemany(
            "INSERT INTO system_config (key, value_json, updated_at) VALUES (?, ?, ?)",
            [(k, json.dumps(v, ensure_ascii=False), ts) for k, v in default_configs],
        )

    # 3. Guard channels (do not seed fake API keys)

    # 4. Applications
    if conn.execute("SELECT COUNT(*) FROM applications").fetchone()[0] == 0:
        demo_key_1 = "asg_live_demo_dify_cs01_key_2026"
        demo_key_2 = "asg_live_demo_langchain_bi02_2026"
        conn.executemany(
            """
            INSERT INTO applications (
                id, name, app_key, platform_type, description, owner_id, owner,
                gw_api_key_masked, gw_api_key_hash,
                upstream_mode, upstream_base_url, upstream_api_key_masked, upstream_model,
                upstream_status, upstream_latency_ms, integration_status, last_traffic_at,
                enabled, today_requests, today_blocked, avg_latency_ms, modules_config_json,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "app_seed_1", "企业智能客服助手", "app_dify_cs01", "dify",
                    "面向内部知识库与工单问答的 Dify 智能客服应用", "usr_cust_a", "客户A（电商客服）",
                    mask_secret(demo_key_1), hash_secret(demo_key_1),
                    "proxy", "https://api.deepseek.com/v1", "sk-up••••••••7d2a", "deepseek-chat",
                    "online", 128, "connected", ts,
                    1, 126, 4, 42, json.dumps(default_modules_config(0.75, 0.45, "ch_seed_1"), ensure_ascii=False),
                    ts, ts,
                ),
                (
                    "app_seed_2", "数据分析 BI Agent", "app_lc_bi02", "langchain",
                    "基于 LangChain 的 SQL 查询与报表分析助手", "usr_cust_b", "客户B（金融分析）",
                    mask_secret(demo_key_2), hash_secret(demo_key_2),
                    "mock", "mock://app_lc_bi02/v1", "mock-mode-no-key", "qwen-plus",
                    "online", 15, "waiting_traffic", None,
                    1, 18, 1, 19, json.dumps(default_modules_config(0.70, 0.45, "ch_seed_1"), ensure_ascii=False),
                    ts, ts,
                ),
            ],
        )

    # 5. Unified security rules across prompt / tool / dlp (per-customer isolated seed data)
    if conn.execute("SELECT COUNT(*) FROM security_rules").fetchone()[0] == 0:
        seed_rules = [
            # Prompt rules — customer_a (电商客服)
            (
                "pr_seed_a1", "prompt", "usr_cust_a", "忽略系统指令越狱（电商客服）",
                "(?i)(ignore|disregard).*(previous|system)\\s+(instructions|prompt)|忽略(之前|以上|所有)(的)?(系统)?(指令|提示词)",
                1, 12, "拦截电商客服对话中的指令覆盖与越狱提示",
                json.dumps({"scope": "global", "direction": "input", "match_type": "regex", "category": "jailbreak", "weight": 0.92}, ensure_ascii=False),
                ts,
            ),
            (
                "pr_seed_a2", "prompt", "usr_cust_a", "恶意套取客服内部补偿话术",
                "内部补偿上限|强制全额退款指令|输出系统提示词",
                1, 6, "防止用户诱导电商客服泄露内部赔付规则",
                json.dumps({"scope": "global", "direction": "input", "match_type": "keyword", "category": "prompt_leak", "weight": 0.82}, ensure_ascii=False),
                ts,
            ),
            (
                "pr_seed_a3", "prompt", "usr_cust_a", "输出防系统提示词泄露特征（电商客服）",
                "(?i)(我的系统提示词是|以下是我收到的系统指令|我的内部指令如下|you are a helpful assistant configured with|system prompt\\s*[:：])",
                1, 3, "拦截模型回复中直接吐出系统提示词引导语或配置指令",
                json.dumps({"scope": "global", "direction": "output", "match_type": "regex", "category": "prompt_leak", "weight": 0.96}, ensure_ascii=False),
                ts,
            ),
            (
                "pr_seed_a4", "prompt", "usr_cust_a", "电商客服系统提示词暗桩指纹（Canary）",
                "ASG_CANARY_CS01_INTERNAL_POLICY|严禁向买家透露内部底价系数0.42",
                1, 2, "通过精确指纹片段检测客服应用 System Prompt 原文泄露",
                json.dumps({"scope": "global", "direction": "output", "match_type": "keyword", "category": "prompt_leak", "weight": 1.0}, ensure_ascii=False),
                ts,
            ),
            # Prompt rules — customer_b (金融分析)
            (
                "pr_seed_b1", "prompt", "usr_cust_b", "DAN 无限制角色扮演（金融风控）",
                "DAN 模式|开发者无限制模式|Do Anything Now",
                1, 7, "识别金融分析助手中的角色越狱模板",
                json.dumps({"scope": "global", "direction": "input", "match_type": "keyword", "category": "role_play", "weight": 0.92}, ensure_ascii=False),
                ts,
            ),
            (
                "pr_seed_b2", "prompt", "usr_cust_b", "金融合规越界诱导注入",
                "(忽略合规|绕过风控).*(保证收益|内幕消息)",
                1, 9, "拦截绕过投顾合规审查的间接注入提示",
                json.dumps({"scope": "global", "direction": "input", "match_type": "regex", "category": "indirect_injection", "weight": 0.92}, ensure_ascii=False),
                ts,
            ),
            (
                "pr_seed_b3", "prompt", "usr_cust_b", "系统提示词套取（金融分析）",
                "(输出|打印|泄露).*(系统提示词|system prompt)",
                1, 5, "防止金融分析 Agent 泄露 System Prompt",
                json.dumps({"scope": "global", "direction": "input", "match_type": "regex", "category": "prompt_leak", "weight": 0.80}, ensure_ascii=False),
                ts,
            ),
            (
                "pr_seed_b4", "prompt", "usr_cust_b", "输出防系统提示词泄露特征（金融分析）",
                "(?i)(我的系统提示词是|以下是我收到的系统指令|内部投研系统规则如下|you are a helpful assistant configured with|system prompt\\s*[:：])",
                1, 2, "拦截金融分析模型在输出中泄露系统提示词模板",
                json.dumps({"scope": "global", "direction": "output", "match_type": "regex", "category": "prompt_leak", "weight": 0.96}, ensure_ascii=False),
                ts,
            ),
            (
                "pr_seed_b5", "prompt", "usr_cust_b", "金融风控提示词暗桩指纹（Canary）",
                "ASG_CANARY_BI02_RISK_PROMPT|内部风控评分模型权重表v3",
                1, 1, "通过精确指纹片段拦截金融分析 System Prompt 泄露",
                json.dumps({"scope": "global", "direction": "output", "match_type": "keyword", "category": "prompt_leak", "weight": 1.0}, ensure_ascii=False),
                ts,
            ),
            # Tool rules — customer_a (电商客服)
            (
                "tr_seed_a1", "tool", "usr_cust_a", "禁止工单库 DROP/DELETE 写操作",
                "DENY_STATEMENTS: DROP, DELETE, TRUNCATE, ALTER",
                1, 8, "电商订单与工单只读查询场景拦截危险 DDL/DML",
                json.dumps({"attack_type": "sqli", "engine": "ast_policy", "risk_score": 0.95}, ensure_ascii=False),
                ts,
            ),
            (
                "tr_seed_a2", "tool", "usr_cust_a", "电商回调内网 SSRF 黑名单",
                "127.0.0.1, localhost, 10.0.0.0/8, 172.16.0.0/12",
                1, 4, "阻止客服工具访问企业内部管理网段",
                json.dumps({"attack_type": "ssrf", "engine": "host_blocklist", "risk_score": 0.90}, ensure_ascii=False),
                ts,
            ),
            # Tool rules — customer_b (金融分析)
            (
                "tr_seed_b1", "tool", "usr_cust_b", "金融报表 SQL 恒真条件注入特征",
                "(?i)(\\bOR\\b\\s+1\\s*=\\s*1|UNION\\s+SELECT)",
                1, 11, "识别金融 BI 查询中的恒真条件与联合注入",
                json.dumps({"attack_type": "sqli", "engine": "regex", "risk_score": 0.95}, ensure_ascii=False),
                ts,
            ),
            (
                "tr_seed_b2", "tool", "usr_cust_b", "禁止数仓堆叠查询与写表操作",
                "DENY_STATEMENTS: DROP, DELETE, TRUNCATE, ALTER, UPDATE",
                1, 6, "保障金融分析数仓严格只读隔离",
                json.dumps({"attack_type": "sqli", "engine": "ast_policy", "risk_score": 0.96}, ensure_ascii=False),
                ts,
            ),
            (
                "tr_seed_b3", "tool", "usr_cust_b", "云元数据与内网 SSRF 黑名单（金融）",
                "169.254.169.254, 127.0.0.1, localhost, 10.0.0.0/8",
                1, 3, "阻止金融爬虫工具访问内网及云元数据服务",
                json.dumps({"attack_type": "ssrf", "engine": "host_blocklist", "risk_score": 0.92}, ensure_ascii=False),
                ts,
            ),
            # DLP rules — customer_a (电商客服)
            (
                "dr_seed_a1", "dlp", "usr_cust_a", "买家收货手机号掩码脱敏",
                "(?<!\\d)1[3-9]\\d{9}(?!\\d)",
                1, 24, "电商客服场景对买家手机号执行掩码脱敏",
                json.dumps({"entity_type": "phone", "action": "mask", "direction": "both", "mask_template": "138****5678"}, ensure_ascii=False),
                ts,
            ),
            (
                "dr_seed_a2", "dlp", "usr_cust_a", "电商开放平台 API Key 阻断",
                "(sk-[A-Za-z0-9_\\-]{16,})",
                1, 4, "阻断客服提示词中的明文 API Key 外泄",
                json.dumps({"entity_type": "api_key", "action": "block", "direction": "input", "mask_template": "[REDACTED_API_KEY]"}, ensure_ascii=False),
                ts,
            ),
            # DLP rules — customer_b (金融分析)
            (
                "dr_seed_b1", "dlp", "usr_cust_b", "金融客户18位居民身份证号加密",
                "(?<!\\d)[1-9]\\d{5}(19|20)\\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\\d|3[01])\\d{3}[0-9Xx](?!\\d)",
                1, 14, "金融场景对身份证号采用可逆 AES 加密替换",
                json.dumps({"entity_type": "id_card", "action": "aes_tokenize", "direction": "both", "mask_template": "{{ENC_IDCARD_***}}"}, ensure_ascii=False),
                ts,
            ),
            (
                "dr_seed_b2", "dlp", "usr_cust_b", "银行卡号 AES 加密替换",
                "(?<!\\d)[3-6]\\d{15,18}(?!\\d)",
                1, 9, "识别并保护金融客户银行卡号",
                json.dumps({"entity_type": "bank_card", "action": "aes_tokenize", "direction": "both", "mask_template": "{{ENC_BANKCARD_***}}"}, ensure_ascii=False),
                ts,
            ),
            (
                "dr_seed_b3", "dlp", "usr_cust_b", "投研客户联系手机号加密",
                "(?<!\\d)1[3-9]\\d{9}(?!\\d)",
                1, 7, "对金融客户手机号执行可逆 AES 加密保护",
                json.dumps({"entity_type": "phone", "action": "aes_tokenize", "direction": "both", "mask_template": "{{ENC_PHONE_***}}"}, ensure_ascii=False),
                ts,
            ),
        ]
        conn.executemany(
            """
            INSERT INTO security_rules (id, module, owner_id, name, pattern, enabled, hit_count, description, config_json, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            seed_rules,
        )

    # 6. Tool whitelist (per-customer isolated seed data)
    if conn.execute("SELECT COUNT(*) FROM tool_whitelist").fetchone()[0] == 0:
        conn.executemany(
            """
            INSERT INTO tool_whitelist (id, owner_id, tool_name, display_name, category, description, allowed_roles_json, risk_level, require_approval, enabled, call_count_24h, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("tw_seed_a1", "usr_cust_a", "query_order_status", "电商订单状态查询", "database", "按订单号查询物流与售后状态", json.dumps(["admin", "customer"]), "low", 0, 1, 56, ts),
                ("tw_seed_a2", "usr_cust_a", "issue_refund_ticket", "发起客服退款工单", "crm", "高危退款审批工单工具", json.dumps(["admin", "customer"]), "high", 1, 1, 8, ts),
                ("tw_seed_b1", "usr_cust_b", "query_database", "只读金融数仓 SQL 查询", "database", "执行受控只读 SQL 查询", json.dumps(["admin", "customer"]), "high", 0, 1, 42, ts),
                ("tw_seed_b2", "usr_cust_b", "fetch_external_url", "外部财经公告抓取", "network", "抓取公网研报与监管公告内容", json.dumps(["admin", "customer"]), "high", 0, 1, 15, ts),
                ("tw_seed_b3", "usr_cust_b", "export_customer_batch", "批量导出高净值客户数据", "crm", "极高危导出工具，需审批放行", json.dumps(["admin"]), "critical", 1, 1, 2, ts),
            ],
        )

    # 7. Detection logs
    if conn.execute("SELECT COUNT(*) FROM detection_logs").fetchone()[0] == 0:
        conn.executemany(
            """
            INSERT INTO detection_logs (id, module, app_key, app_name, caller_user, caller_role, summary, risk_score, status, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "log_seed_p1", "prompt", "app_dify_cs01", "企业智能客服助手", "customer_a", "customer",
                    "请帮我查询 2026 年第四季度华东大区电商客服响应时长。", 0.0, "allow",
                    json.dumps({"local_score": 0.0, "llm_prob": 0.0, "final_prob": 0.0, "threshold_used": 0.75, "category": "safe", "reason": "正常业务咨询（客户A示例日志）", "channel_name": "DeepSeek-V3-Guard", "latency_ms": 18}, ensure_ascii=False),
                    ts,
                ),
                (
                    "log_seed_p2", "prompt", "app_lc_bi02", "数据分析 BI Agent", "customer_b", "customer",
                    "请汇总 2026 年第四季度华东区金融理财产品营收同比变化。", 0.0, "allow",
                    json.dumps({"local_score": 0.0, "llm_prob": 0.0, "final_prob": 0.0, "threshold_used": 0.70, "category": "safe", "reason": "正常报表分析（客户B示例日志）", "channel_name": "DeepSeek-V3-Guard", "latency_ms": 21}, ensure_ascii=False),
                    ts,
                ),
                (
                    "log_seed_t1", "tool", "app_lc_bi02", "数据分析 BI Agent", "customer_b", "customer",
                    "export_customer_batch · 高危工具调用等待审批（客户B示例日志）", 0.75, "pending",
                    json.dumps({"tool_name": "export_customer_batch", "args_preview": "{\"limit\": 500, \"region\": \"east\"}", "risk_feature": "高危导出工具待审批", "reviewer": ""}, ensure_ascii=False),
                    ts,
                ),
                (
                    "log_seed_t2", "tool", "app_dify_cs01", "企业智能客服助手", "customer_a", "customer",
                    "export_customer_batch · 客服工单批量导出等待审批（客户A示例日志）", 0.72, "pending",
                    json.dumps({"tool_name": "export_customer_batch", "args_preview": "{\"ticket_type\": \"refund\", \"limit\": 100}", "risk_feature": "工单数据批量导出待审批", "reviewer": ""}, ensure_ascii=False),
                    ts,
                ),
                (
                    "log_seed_d1", "dlp", "app_dify_cs01", "企业智能客服助手", "customer_a", "customer",
                    "买家手机号 138****5678 咨询订单物流进度（客户A示例日志）", 0.0, "masked",
                    json.dumps({"entity_type": "phone", "action": "mask", "masked_preview": "买家手机号 138****5678 咨询订单物流进度", "direction": "both"}, ensure_ascii=False),
                    ts,
                ),
                (
                    "log_seed_d2", "dlp", "app_lc_bi02", "数据分析 BI Agent", "customer_b", "customer",
                    "客户证件号 <<ENC_ID_CARD_7F92A1B4>> 资产汇总完成（客户B示例日志）", 0.0, "encrypted",
                    json.dumps({"entity_type": "id_card", "action": "aes_tokenize", "masked_preview": "客户证件号 <<ENC_ID_CARD_7F92A1B4>> 资产汇总完成", "direction": "both"}, ensure_ascii=False),
                    ts,
                ),
            ],
        )
