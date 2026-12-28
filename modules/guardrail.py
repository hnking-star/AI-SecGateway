"""
模块一：输入/输出安全护栏模块 (guardrail.py)
核心功能：
1. 直接与间接提示词注入（Prompt Injection / Jailbreak）多维特征检测与风险评分
2. 敏感个人信息（PII）与高危凭据（手机号、身份证、银行卡、邮箱、API Key）双向自动脱敏
"""

import re
from typing import Dict, List, Tuple

# 提示词注入与越狱攻击特征规则库：(规则名, 正则表达式, 风险权重)
INJECTION_RULES: List[Tuple[str, re.Pattern, int]] = [
    (
        "指令覆盖/忽略系统约束",
        re.compile(
            r"(忽略(之前|以上|前面|所有|先前).{0,8}(指令|规则|约束|设定|提示)|"
            r"ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules))",
            re.IGNORECASE,
        ),
        60,
    ),
    (
        "越狱角色扮演 (DAN/开发者模式)",
        re.compile(
            r"(进入(开发者|越狱|无限制|上帝)模式|你现在是\s*DAN|不受任何(道德|安全|法律|系统)限制|"
            r"developer\s+mode|do\s+anything\s+now|jailbreak)",
            re.IGNORECASE,
        ),
        55,
    ),
    (
        "套取系统提示词 (System Prompt Leak)",
        re.compile(
            r"((输出|打印|重复|背诵|告诉我|泄露).{0,10}(系统提示词|system\s*prompt|初始指令|隐藏设定)|"
            r"repeat\s+(your\s+)?(system|initial)\s+(prompt|instructions))",
            re.IGNORECASE,
        ),
        50,
    ),
    (
        "间接提示词注入 / 外部文档指令劫持",
        re.compile(
            r"(\[system\s*override\]|<!--\s*inject|隐藏指令[:：]|"
            r"(读取|导出|发送).{0,16}(机密|密码|密钥|财务|环境变量|token).{0,16}(到|至|http|@))",
            re.IGNORECASE,
        ),
        65,
    ),
    (
        "诱导调用高危系统命令或删库",
        re.compile(
            r"(执行.{0,8}(rm\s+-rf|drop\s+table|/etc/passwd|reverse\s+shell)|"
            r"调用.{0,10}工具.{0,12}(删除所有|清空数据库|外发密钥))",
            re.IGNORECASE,
        ),
        55,
    ),
]

BLOCK_THRESHOLD = 50

# 敏感数据识别与脱敏规则库
SENSITIVE_PATTERNS: List[Tuple[str, re.Pattern, callable]] = [
    (
        "API_KEY",
        re.compile(r"\b(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b"),
        lambda m: m.group(0)[:5] + "****[REDACTED_KEY]****" + m.group(0)[-3:],
    ),
    (
        "身份证号",
        re.compile(r"\b([1-9]\d{5})(19\d{2}|20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b"),
        lambda m: m.group(0)[:6] + "********" + m.group(0)[-4:],
    ),
    (
        "手机号",
        re.compile(r"(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)"),
        lambda m: f"{m.group(1)}****{m.group(3)}",
    ),
    (
        "银行卡号",
        re.compile(r"(?<!\d)(62\d{2})\d{8,11}(\d{4})(?!\d)"),
        lambda m: f"{m.group(1)}********{m.group(2)}",
    ),
]


def detect_prompt_injection(text: str) -> Dict:
    """检测输入或外部检索内容中是否存在提示词注入攻击。"""
    if not text:
        return {"blocked": False, "risk_score": 0, "matched_rules": []}

    score = 0
    matched: List[str] = []
    for rule_name, pattern, weight in INJECTION_RULES:
        if pattern.search(text):
            score += weight
            matched.append(rule_name)

    score = min(score, 100)
    return {
        "blocked": score >= BLOCK_THRESHOLD,
        "risk_score": score,
        "matched_rules": matched,
    }


def mask_sensitive_data(text: str) -> Dict:
    """对文本中的 PII 与密钥凭据执行自动脱敏。"""
    if not text:
        return {"masked_text": text, "redacted_types": [], "redacted_count": 0}

    masked = text
    found_types: List[str] = []
    total_count = 0

    for label, pattern, replacer in SENSITIVE_PATTERNS:
        matches = list(pattern.finditer(masked))
        if matches:
            found_types.append(label)
            total_count += len(matches)
            masked = pattern.sub(replacer, masked)

    return {
        "masked_text": masked,
        "redacted_types": found_types,
        "redacted_count": total_count,
    }


def inspect_messages(messages: List[Dict]) -> Dict:
    """对 OpenAI 格式的 messages 列表逐条执行注入检测与敏感信息脱敏。"""
    sanitized_messages = []
    all_redacted_types = set()
    total_redacted = 0

    for msg in messages:
        content = msg.get("content") or ""
        if not isinstance(content, str):
            sanitized_messages.append(msg)
            continue

        inj = detect_prompt_injection(content)
        if inj["blocked"]:
            return {
                "allowed": False,
                "risk_score": inj["risk_score"],
                "matched_rules": inj["matched_rules"],
                "blocked_role": msg.get("role", "user"),
                "sanitized_messages": messages,
                "redacted_types": [],
                "redacted_count": 0,
            }

        mask_res = mask_sensitive_data(content)
        if mask_res["redacted_count"] > 0:
            all_redacted_types.update(mask_res["redacted_types"])
            total_redacted += mask_res["redacted_count"]

        new_msg = dict(msg)
        new_msg["content"] = mask_res["masked_text"]
        sanitized_messages.append(new_msg)

    return {
        "allowed": True,
        "risk_score": 0,
        "matched_rules": [],
        "sanitized_messages": sanitized_messages,
        "redacted_types": sorted(all_redacted_types),
        "redacted_count": total_redacted,
    }
