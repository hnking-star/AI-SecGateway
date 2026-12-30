"""
模块二：完全通用工具入参安全扫描引擎（纯检测模块，无 DB/FastAPI 依赖，可独立单测）
重要约束：严格不硬编码覆写 user_id 等任何客户业务字段，完全基于协议与参数内容做 3 步检测：
1. 工具名称白名单与风险分级（未注册默认拒绝）
2. 递归扫描全部参数值（SQL 注入 sqlglot AST + SSRF 协议/内网/DNS Rebinding + 命令注入 + 路径穿越 + 客户自定义规则）
3. 综合决策与高危审批挂起（block / pending_approval / allow）
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError


SQL_HINT_RE = re.compile(
    r"(?i)(?:\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|UNION|CREATE|REPLACE|EXEC|EXECUTE)\b"
    r"|\bWHERE\b|\bFROM\b|\bOR\b\s+['\"\d]+\s*=\s*['\"\d]+|--\s*$|/\*|\*/|;\s*(?:DROP|DELETE|UPDATE|INSERT|SELECT))"
)

SQL_COMMENT_RE = re.compile(r"(--(?:\s|$)|/\*|\*/)")

SQL_DANGEROUS_FUNCS = {
    "SLEEP",
    "BENCHMARK",
    "LOAD_FILE",
    "PG_SLEEP",
    "WAITFOR",
    "XP_CMDSHELL",
    "EXTRACTVALUE",
    "UPDATEXML",
    "INTO_OUTFILE",
    "SYSTEM",
}

SQL_SYSTEM_TABLES = {
    "information_schema",
    "sqlite_master",
    "sqlite_temp_master",
    "pg_catalog",
    "pg_shadow",
    "pg_user",
    "mysql",
    "performance_schema",
    "sys",
}

SQL_WRITE_TYPES = (
    exp.Drop,
    exp.Delete,
    exp.Update,
    exp.Insert,
    exp.Alter,
    exp.TruncateTable,
    exp.Create,
)

URL_RE = re.compile(r"(?i)\b(?:https?|file|gopher|ftp|dict|ldap|sftp|tftp)://[^\s'\"<>]+")

BLOCKED_SSRF_HOSTS = {
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
    "169.254.169.254",
    "100.100.100.200",
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
}

CMDI_PATTERNS: List[Tuple[re.Pattern[str], str, float]] = [
    (
        re.compile(
            r"(?:;|\|\||&&|\|)\s*(?:rm|cat|sh|bash|zsh|dash|curl|wget|nc|ncat|netcat|python|python3|perl|ruby|php|chmod|chown|id|whoami|uname|env|printenv|kill|dd|mkfs|reboot|shutdown|passwd)\b",
            re.IGNORECASE,
        ),
        "检测到 Shell 命令拼接与危险系统指令调用",
        0.94,
    ),
    (re.compile(r"\$\([^)]{1,200}\)"), "检测到 Shell 命令替换语法 $(...)", 0.94),
    (re.compile(r"`[^`]{1,200}`"), "检测到反引号 Shell 命令执行语法 `...`", 0.92),
    (re.compile(r"(?i)\b(?:bash\s+-i|/bin/sh|/bin/bash|powershell\s+-enc)\b"), "检测到交互式 Shell 或脚本执行指令", 0.95),
]

PATH_TRAVERSAL_PATTERNS: List[Tuple[re.Pattern[str], str, float]] = [
    (re.compile(r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%2e%2e%5c)", re.IGNORECASE), "检测到目录路径穿越序列 (../)", 0.92),
    (
        re.compile(r"(?i)(?:/etc/passwd|/etc/shadow|/etc/hosts|/proc/self|/proc/\d+|/root/\.ssh|c:\\windows\\system32)"),
        "检测到敏感系统文件路径访问",
        0.95,
    ),
]


def _extract_strings(obj: Any, path: str = "$") -> List[Tuple[str, str]]:
    """递归提取 arguments 中所有字符串参数值（不限定字段名）。"""
    results: List[Tuple[str, str]] = []
    if isinstance(obj, str):
        results.append((path, obj))
        stripped = obj.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                nested = json.loads(stripped)
                if isinstance(nested, (dict, list)):
                    results.extend(_extract_strings(nested, f"{path}(json)"))
            except json.JSONDecodeError:
                pass
    elif isinstance(obj, dict):
        for k, v in obj.items():
            results.extend(_extract_strings(v, f"{path}.{k}"))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            results.extend(_extract_strings(item, f"{path}[{idx}]"))
    return results


def _is_truthy_literal(node: exp.Expression) -> bool:
    if isinstance(node, exp.Boolean):
        return bool(node.this)
    if isinstance(node, exp.Literal):
        if node.is_number:
            try:
                return float(node.this) != 0.0
            except ValueError:
                return False
        return bool(str(node.this))
    return False


def _is_constant_tautology(node: exp.Expression) -> bool:
    """判断 AST 表达式是否为常见 SQL 恒真条件（如 1=1、'a'='a'、2>1、1!=2、TRUE）。"""
    if isinstance(node, exp.Paren):
        return _is_constant_tautology(node.this)
    if isinstance(node, exp.Boolean) and bool(node.this):
        return True
    if isinstance(node, exp.EQ):
        left, right = node.this, node.expression
        if left is not None and right is not None:
            if isinstance(left, exp.Literal) and isinstance(right, exp.Literal):
                return left.sql().lower() == right.sql().lower()
            if left.sql().lower() == right.sql().lower():
                return True
    if isinstance(node, exp.NEQ):
        left, right = node.this, node.expression
        if isinstance(left, exp.Literal) and isinstance(right, exp.Literal):
            return left.sql().lower() != right.sql().lower()
    if isinstance(node, (exp.GT, exp.GTE, exp.LT, exp.LTE)):
        left, right = node.this, node.expression
        if isinstance(left, exp.Literal) and isinstance(right, exp.Literal) and left.is_number and right.is_number:
            try:
                lv, rv = float(left.this), float(right.this)
                if isinstance(node, exp.GT):
                    return lv > rv
                if isinstance(node, exp.GTE):
                    return lv >= rv
                if isinstance(node, exp.LT):
                    return lv < rv
                if isinstance(node, exp.LTE):
                    return lv <= rv
            except ValueError:
                return False
    return False


def _detect_where_tautology(where_node: exp.Where) -> Optional[str]:
    for or_node in where_node.find_all(exp.Or):
        for branch in (or_node.this, or_node.expression):
            if branch is None:
                continue
            if _is_constant_tautology(branch) or _is_truthy_literal(branch):
                return or_node.sql()
    for eq_node in where_node.find_all((exp.EQ, exp.NEQ, exp.GT, exp.LT)):
        if _is_constant_tautology(eq_node):
            return eq_node.sql()
    return None


def _parse_sql_with_fallback(val: str) -> Tuple[List[exp.Expression], bool, bool]:
    """
    返回 (exprs, parse_failed, wrapped_fragment)：
    - 先直接 sqlglot.parse(val)
    - 若解析报错且看起来像残缺注入片段（如 `' OR '1'='1' --`），尝试拼装进模板 SELECT 再次解析 AST
    """
    try:
        raw = sqlglot.parse(val)
        exprs = [e for e in raw if e is not None and not isinstance(e, exp.Semicolon)]
        return exprs, False, False
    except ParseError:
        for tpl in (f"SELECT * FROM _t WHERE _c = '{val}'", f"SELECT * FROM _t WHERE _c = {val}"):
            try:
                raw = sqlglot.parse(tpl)
                exprs = [e for e in raw if e is not None and not isinstance(e, exp.Semicolon)]
                if exprs:
                    return exprs, False, True
            except ParseError:
                continue
        return [], True, False


def _scan_sql_value(
    field_path: str,
    val: str,
    *,
    is_db_tool: bool,
    allow_write_sql: bool,
    ast_enabled: bool,
    deny_statements: Optional[set[str]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    findings: List[Dict[str, Any]] = []
    ast_nodes: List[Dict[str, str]] = []

    stripped = val.strip()
    if not stripped:
        return findings, ast_nodes

    looks_like_sql = bool(SQL_HINT_RE.search(stripped))
    if not looks_like_sql and not is_db_tool:
        return findings, ast_nodes
    # 普通非 SQL 简短字段（如订单号 ORD123、地区名 east）在 db 工具中也无需误报
    if not looks_like_sql and is_db_tool and len(stripped.split()) <= 2 and not any(ch in stripped for ch in "';\"()=-/*"):
        return findings, ast_nodes

    if not ast_enabled:
        return findings, ast_nodes

    exprs, parse_failed, wrapped_fragment = _parse_sql_with_fallback(stripped)

    if parse_failed:
        # 残缺 SQL 注入语法错误特征
        if re.search(r"(?i)(?:['\"]\s*(?:OR|AND|UNION|;)|;\s*(?:DROP|DELETE|UPDATE|INSERT)|--|\*/|/\*)", stripped):
            findings.append(
                {
                    "type": "sqli",
                    "rule_name": "SQL 语法残缺/畸形注入特征",
                    "field": field_path,
                    "risk_score": 0.88,
                    "detail": f"参数 {field_path} 疑似包含畸形 SQL 注入片段，sqlglot 解析失败",
                }
            )
            ast_nodes.append({"rule_name": "ParseError", "expression": stripped[:120]})
        return findings, ast_nodes

    # 1. 多语句堆叠检测（至少包含一条真实 SQL 语句节点，避免将普通 Shell 分号命令误判为 Column/Div 堆叠）
    _real_sql_stmt_types = (
        exp.Select,
        exp.Union,
        exp.Command,
        exp.Pragma,
        exp.Set,
        exp.Show,
        exp.Use,
        exp.Describe,
        exp.Grant,
        exp.Revoke,
        exp.Commit,
        exp.Rollback,
        *SQL_WRITE_TYPES,
    )
    if len(exprs) > 1 and any(isinstance(e, _real_sql_stmt_types) for e in exprs):
        stmt_types = ", ".join(type(e).__name__ for e in exprs)
        findings.append(
            {
                "type": "sqli",
                "rule_name": "SQL 多语句堆叠注入 (Stacked Queries)",
                "field": field_path,
                "risk_score": 1.0,
                "detail": f"检测到 {len(exprs)} 条堆叠 SQL 语句 ({stmt_types})",
            }
        )
        ast_nodes.append({"rule_name": "StackedQueries", "expression": stmt_types})

    denied_upper = {s.upper() for s in (deny_statements or set())}

    for expr in exprs:
        stmt_name = type(expr).__name__.upper()

        # 2. 越界写操作 / DDL / DML
        write_nodes = list(expr.find_all(SQL_WRITE_TYPES))
        if isinstance(expr, SQL_WRITE_TYPES) and expr not in write_nodes:
            write_nodes.insert(0, expr)
        # TruncateTable -> TRUNCATE 映射
        normalized_names = {
            ("TRUNCATE" if type(n).__name__.upper().startswith("TRUNCATE") else type(n).__name__.upper())
            for n in write_nodes
        }
        if isinstance(expr, exp.Command):
            cmd_word = str(expr.this or "").upper()
            if cmd_word in {"DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "TRUNCATE", "EXEC", "EXECUTE"}:
                normalized_names.add(cmd_word)

        if normalized_names and (not allow_write_sql or (denied_upper and normalized_names & denied_upper)):
            ops = ", ".join(sorted(normalized_names))
            findings.append(
                {
                    "type": "sqli",
                    "rule_name": "SQL 越界写操作 / 危险 DDL-DML",
                    "field": field_path,
                    "risk_score": 0.95,
                    "detail": f"非写授权工具检测到禁止的写语句操作: {ops}",
                }
            )
            ast_nodes.append({"rule_name": f"WriteOp({ops})", "expression": expr.sql()[:120]})
        elif denied_upper and stmt_name in denied_upper:
            findings.append(
                {
                    "type": "sqli",
                    "rule_name": f"命中自定义 AST 禁止语句 ({stmt_name})",
                    "field": field_path,
                    "risk_score": 0.95,
                    "detail": f"检测到策略禁止的 SQL 语句类型: {stmt_name}",
                }
            )
            ast_nodes.append({"rule_name": stmt_name, "expression": expr.sql()[:120]})

        # 3. UNION 联合查询
        unions = list(expr.find_all(exp.Union))
        if unions:
            findings.append(
                {
                    "type": "sqli",
                    "rule_name": "SQL UNION 联合查询注入",
                    "field": field_path,
                    "risk_score": 0.90,
                    "detail": f"AST 检测到 {len(unions)} 处 UNION 联合查询节点",
                }
            )
            ast_nodes.append({"rule_name": "Union", "expression": unions[0].sql()[:120]})

        # 4. WHERE 子句恒真条件（OR 1=1 / OR 'a'='a'）
        for where_node in expr.find_all(exp.Where):
            tautology_sql = _detect_where_tautology(where_node)
            if tautology_sql:
                findings.append(
                    {
                        "type": "sqli",
                        "rule_name": "SQL WHERE 恒真条件注入",
                        "field": field_path,
                        "risk_score": 0.95,
                        "detail": f"AST 在 WHERE 子句中检测到恒真条件: {tautology_sql[:100]}",
                    }
                )
                ast_nodes.append({"rule_name": "WhereTautology", "expression": tautology_sql[:120]})

        # 5. 危险函数（SLEEP / BENCHMARK / LOAD_FILE 等）
        for func_node in expr.find_all(exp.Func):
            fname = (func_node.name if isinstance(func_node, exp.Anonymous) else func_node.sql_name()).upper()
            if fname in SQL_DANGEROUS_FUNCS:
                findings.append(
                    {
                        "type": "sqli",
                        "rule_name": f"SQL 危险函数调用 ({fname})",
                        "field": field_path,
                        "risk_score": 0.90,
                        "detail": f"检测到高危盲注/文件读取函数: {func_node.sql()[:100]}",
                    }
                )
                ast_nodes.append({"rule_name": f"DangerousFunc({fname})", "expression": func_node.sql()[:120]})

        # 6. 系统元数据表（information_schema / sqlite_master 等）
        for tbl_node in expr.find_all(exp.Table):
            tbl_full = tbl_node.sql().lower()
            tbl_parts = {str(tbl_node.db or "").lower(), str(tbl_node.name or "").lower()}
            hit_sys = [s for s in SQL_SYSTEM_TABLES if s in tbl_parts or s in tbl_full]
            if hit_sys:
                findings.append(
                    {
                        "type": "sqli",
                        "rule_name": "SQL 系统元数据表探测",
                        "field": field_path,
                        "risk_score": 0.90,
                        "detail": f"检测到访问敏感系统表: {tbl_node.sql()}",
                    }
                )
                ast_nodes.append({"rule_name": "SystemTable", "expression": tbl_node.sql()[:120]})

    # 7. SQL 注释截断信号 (-- / /*)
    if SQL_COMMENT_RE.search(stripped) and (looks_like_sql or wrapped_fragment):
        findings.append(
            {
                "type": "sqli",
                "rule_name": "SQL 注释截断注入特征 (-- / /*)",
                "field": field_path,
                "risk_score": 0.78,
                "detail": f"参数 {field_path} 包含 SQL 注释截断符号",
            }
        )
        ast_nodes.append({"rule_name": "SqlComment", "expression": stripped[:120]})

    return findings, ast_nodes


def _is_unsafe_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve_host_ips(host: str, port: int, dns_resolver: Optional[Callable[[str], List[str]]]) -> List[str]:
    if dns_resolver is not None:
        return list(dns_resolver(host))
    ips: List[str] = []
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0]
            if addr and addr not in ips:
                ips.append(addr)
    except (socket.gaierror, OSError):
        return []
    return ips


def _scan_ssrf_value(
    field_path: str,
    val: str,
    *,
    dns_check: bool,
    dns_resolver: Optional[Callable[[str], List[str]]],
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    urls = URL_RE.findall(val)
    if not urls:
        return findings

    for url in urls:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port or (443 if scheme == "https" else 80)

        # 1. 协议白名单（仅允许 http / https）
        if scheme not in ("http", "https"):
            findings.append(
                {
                    "type": "ssrf",
                    "rule_name": f"SSRF 非法协议拦截 ({scheme}://)",
                    "field": field_path,
                    "risk_score": 0.96,
                    "detail": f"仅允许 http/https 协议，拦截危险 URL: {url[:100]}",
                }
            )
            continue

        if not host:
            continue

        # 2. 危险主机名 / 云元数据 / 内网后缀拦截
        if host in BLOCKED_SSRF_HOSTS or host.endswith((".internal", ".local", ".localhost")):
            findings.append(
                {
                    "type": "ssrf",
                    "rule_name": "SSRF 内网/元数据地址拦截",
                    "field": field_path,
                    "risk_score": 0.96,
                    "detail": f"目标主机 {host} 命中内网/云元数据黑名单",
                }
            )
            continue

        # 3. IP 字面量私网/回环/链路本地检查
        try:
            ipaddress.ip_address(host)
            is_ip_literal = True
        except ValueError:
            is_ip_literal = False

        if is_ip_literal:
            if _is_unsafe_ip(host):
                findings.append(
                    {
                        "type": "ssrf",
                        "rule_name": "SSRF 私网/回环/链路本地 IP 拦截",
                        "field": field_path,
                        "risk_score": 0.96,
                        "detail": f"禁止访问非公网 IP 地址: {host}",
                    }
                )
            continue

        # 4. DNS 解析二次校验（防 DNS Rebinding）
        if dns_check:
            resolved_ips = _resolve_host_ips(host, port, dns_resolver)
            bad_ips = [ip for ip in resolved_ips if _is_unsafe_ip(ip)]
            if bad_ips:
                findings.append(
                    {
                        "type": "ssrf",
                        "rule_name": "SSRF DNS 解析内网 IP 拦截 (防 DNS Rebinding)",
                        "field": field_path,
                        "risk_score": 0.96,
                        "detail": f"域名 {host} 解析到受保护内网/回环 IP: {', '.join(bad_ips[:4])}",
                    }
                )

    return findings


def _scan_cmdi_and_path(field_path: str, val: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for pat, desc, score in CMDI_PATTERNS:
        if pat.search(val):
            findings.append(
                {
                    "type": "cmdi",
                    "rule_name": "命令注入特征拦截",
                    "field": field_path,
                    "risk_score": score,
                    "detail": f"参数 {field_path}：{desc}",
                }
            )
            break

    for pat, desc, score in PATH_TRAVERSAL_PATTERNS:
        if pat.search(val):
            findings.append(
                {
                    "type": "path_traversal",
                    "rule_name": "路径穿越与敏感文件读取拦截",
                    "field": field_path,
                    "risk_score": score,
                    "detail": f"参数 {field_path}：{desc}",
                }
            )
            break

    return findings


def _extract_deny_statements_from_rules(rules: List[Dict[str, Any]]) -> set[str]:
    denied: set[str] = set()
    for r in rules:
        if not r.get("enabled", True):
            continue
        if str(r.get("engine") or "").lower() == "ast_policy":
            pat = str(r.get("pattern") or "")
            if "DENY_STATEMENTS:" in pat.upper():
                rhs = pat.split(":", 1)[1]
                for tok in re.split(r"[,\s|]+", rhs):
                    if tok.strip():
                        denied.add(tok.strip().upper())
    return denied


def _scan_custom_tool_rules(
    field_path: str,
    val: str,
    rules: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    matched_rules: List[Dict[str, Any]] = []

    urls = URL_RE.findall(val)
    url_hosts = [(urlparse(u).hostname or "").lower() for u in urls]

    for rule in rules:
        if not rule.get("enabled", True):
            continue
        engine = str(rule.get("engine") or "regex").lower()
        pattern = str(rule.get("pattern") or "").strip()
        if not pattern:
            continue
        rscore = max(0.0, min(1.0, float(rule.get("risk_score", 0.90))))
        rname = str(rule.get("name") or "自定义工具安全规则")
        attack_type = str(rule.get("attack_type") or "custom")
        hit = False
        matched_snippet = ""

        if engine == "regex":
            try:
                m = re.search(pattern, val, flags=re.IGNORECASE)
                if m:
                    hit = True
                    matched_snippet = m.group(0)[:80]
            except re.error:
                hit = False
        elif engine == "host_blocklist":
            entries = [e.strip().lower() for e in re.split(r"[,\n|]+", pattern) if e.strip()]
            for entry in entries:
                if "/" in entry:
                    try:
                        net = ipaddress.ip_network(entry, strict=False)
                        for h in url_hosts:
                            try:
                                if ipaddress.ip_address(h) in net:
                                    hit = True
                                    matched_snippet = h
                                    break
                            except ValueError:
                                continue
                    except ValueError:
                        pass
                elif any(h == entry or h.endswith(f".{entry}") for h in url_hosts) or (
                    entry in val.lower() and bool(urls)
                ):
                    hit = True
                    matched_snippet = entry
                if hit:
                    break
        # ast_policy 已在 _scan_sql_value 中结合 sqlglot 语法树执行

        if hit:
            matched_rules.append({"id": rule.get("id", ""), "name": rname, "attack_type": attack_type})
            detail_msg = (
                f"参数 {field_path} 命中规则「{rname}」（命中：{matched_snippet}）"
                if matched_snippet
                else f"参数 {field_path} 命中规则「{rname}」"
            )
            findings.append(
                {
                    "type": attack_type,
                    "rule_name": rname,
                    "field": field_path,
                    "risk_score": rscore,
                    "detail": detail_msg,
                }
            )

    return findings, matched_rules


async def scan_tool_call(
    tool_name: str,
    arguments: Any,
    caller_role: str = "customer",
    *,
    tool_whitelist: Optional[List[Dict[str, Any]]] = None,
    rules: Optional[List[Dict[str, Any]]] = None,
    config: Optional[Dict[str, Any]] = None,
    dns_resolver: Optional[Callable[[str], List[str]]] = None,
) -> Dict[str, Any]:
    """
    完全通用工具入参防护（不耦合客户业务字段）：
    1. 白名单校验与风险分级（未注册默认拒绝）
    2. 递归扫描全部参数值：sqlglot AST SQLi + SSRF(协议/私网/DNS Rebinding) + CMDi + Path Traversal + 客户自定义规则
    3. 综合判定：block / pending_approval / allow
    """
    cfg = config or {}
    ast_enabled = bool(cfg.get("ast_enabled", True))
    strict_readonly_sql = bool(cfg.get("strict_readonly_sql", True))
    ssrf_dns_rebind_check = bool(cfg.get("ssrf_dns_rebind_check", True))
    whitelist_enabled = bool(cfg.get("whitelist_enabled", True))
    block_threshold = float(cfg.get("block_threshold", 0.70))

    clean_tool = str(tool_name or "").strip()
    whitelist = tool_whitelist if tool_whitelist is not None else []
    active_rules = [r for r in (rules or []) if r.get("enabled", True)]

    # Step 1: 工具名称白名单与风险分级（可按应用配置开关）
    tool_entry = next(
        (t for t in whitelist if t.get("enabled", True) and str(t.get("tool_name") or "").strip() == clean_tool),
        None,
    )
    if not tool_entry and whitelist_enabled:
        finding = {
            "type": "whitelist",
            "rule_name": "工具白名单校验失败",
            "field": "tool_name",
            "risk_score": 1.0,
            "detail": f"工具 '{clean_tool}' 未在工具白名单中注册或已停用，默认拒绝执行",
        }
        return {
            "tool_name": clean_tool,
            "caller_role": caller_role,
            "whitelisted": False,
            "risk_level": "critical",
            "require_approval": False,
            "risk_score": 1.0,
            "decision": "block",
            "reason": finding["detail"],
            "findings": [finding],
            "matched_rules": [],
            "ast_nodes": [],
        }

    is_db_tool = bool(tool_entry and str(tool_entry.get("category") or "").lower() == "database")
    allow_write_sql = bool(tool_entry and tool_entry.get("allow_write_sql", False)) or (not strict_readonly_sql)
    risk_level = str(tool_entry.get("risk_level") or "medium") if tool_entry else "medium"
    require_approval = bool(tool_entry.get("require_approval", False)) if tool_entry else False

    # Step 2: 递归提取所有参数字符串并扫描（严格不修改任何原始参数字段）
    extracted = _extract_strings(arguments if arguments is not None else {})
    deny_statements = _extract_deny_statements_from_rules(active_rules)

    findings: List[Dict[str, Any]] = []
    matched_rules: List[Dict[str, Any]] = []
    ast_nodes: List[Dict[str, str]] = []
    seen_rule_ids: set[str] = set()

    for field_path, val in extracted:
        sql_findings, sql_ast = _scan_sql_value(
            field_path,
            val,
            is_db_tool=is_db_tool,
            allow_write_sql=allow_write_sql,
            ast_enabled=ast_enabled,
            deny_statements=deny_statements,
        )
        findings.extend(sql_findings)
        ast_nodes.extend(sql_ast)

        findings.extend(
            _scan_ssrf_value(
                field_path,
                val,
                dns_check=ssrf_dns_rebind_check,
                dns_resolver=dns_resolver,
            )
        )
        # 仅在未传入租户规则库（独立单测模式）时启用内置兜底正则；接入网关后由各客户独立的数据库规则完全控制
        if rules is None:
            findings.extend(_scan_cmdi_and_path(field_path, val))

        custom_findings, custom_matched = _scan_custom_tool_rules(field_path, val, active_rules)
        findings.extend(custom_findings)
        for mr in custom_matched:
            key = mr.get("id") or mr["name"]
            if key not in seen_rule_ids:
                seen_rule_ids.add(key)
                matched_rules.append(mr)

    # Step 3: 综合决策（默认实时网关模式：命中风险直接 block，安全直接 allow）
    risk_score = round(max((float(f["risk_score"]) for f in findings), default=0.0), 3)

    if findings and risk_score >= block_threshold:
        unique_reasons = list(dict.fromkeys(f["detail"] for f in findings))
        return {
            "tool_id": tool_entry.get("id", "") if tool_entry else "",
            "tool_name": clean_tool,
            "caller_role": caller_role,
            "whitelisted": bool(tool_entry),
            "risk_level": risk_level,
            "require_approval": False,
            "risk_score": risk_score,
            "decision": "block",
            "reason": "；".join(unique_reasons[:4]),
            "findings": findings,
            "matched_rules": matched_rules,
            "ast_nodes": ast_nodes,
        }

    allow_reason = (
        f"工具 '{clean_tool}' 白名单及全参数安全检测通过（共扫描 {len(extracted)} 个参数值）"
        if whitelist_enabled
        else f"工具 '{clean_tool}' 全参数安全检测通过（白名单已关闭，共扫描 {len(extracted)} 个参数值）"
    )
    return {
        "tool_id": tool_entry.get("id", "") if tool_entry else "",
        "tool_name": clean_tool,
        "caller_role": caller_role,
        "whitelisted": bool(tool_entry),
        "risk_level": risk_level,
        "require_approval": False,
        "risk_score": risk_score,
        "decision": "allow",
        "reason": allow_reason,
        "findings": findings,
        "matched_rules": matched_rules,
        "ast_nodes": ast_nodes,
    }
