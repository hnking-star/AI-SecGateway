"""
数据面透明反向代理与双向安全防护流水线服务：
- 支持两种路由模式（均保留原 HTTP Method、任意自定义 Path 与 Query 参数）：
  1. 模式 A（主推 · 纯换 Domain）：`http://<gateway>:8090/{full_path:path}`
     通过 `X-Gateway-Key: asg_live_...` 或 `Authorization: Bearer asg_live_...` 按密钥哈希反查归属应用；
  2. 模式 B（兼容前缀）：`http://<gateway>:8090/gw/{app_key}/{full_path:path}`
     按 `app_key` 定位应用，智能拼接 `upstream_base_url` 与 `full_path`（自动去重 `/v1/v1` 等重叠段）。
- 两级自适应 JSON 提取与原位替换：
  - Level 1 标准协议（OpenAI `messages`、Anthropic `messages`、Dify `query`/`inputs`、常见 `prompt`/`input`，含 `role="tool"` 回显防间接注入）
  - Level 2 任意自定义 JSON（递归提取所有字符串叶子字段执行 M1 扫描与 M3 原位脱敏/AES-GCM 加密占位写回）
- 响应侧自适应安全扫描：
  - 提取 OpenAI `choices[].message.tool_calls` / Anthropic `content[type=="tool_use"]` / 顶层 `tool_calls` 执行 M2 `scan_tool_call`
  - 提取响应文本执行 M1 出向防系统提示词泄露扫描 + M3 出向 DLP 过滤与 AES-256-GCM 占位符自动原位解密还原
"""

from __future__ import annotations

import copy
import json
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlparse

import httpx

from core.database import hash_secret
from core.exceptions import ForbiddenError, NotFoundError, UnauthorizedError
from modules.dlp_scanner import scan_dlp_input, scan_dlp_output
from modules.prompt_scanner import scan_prompt_input, scan_prompt_output
from modules.sql_tool_scanner import scan_tool_call
from repositories import app_repo, channel_repo, dlp_vault_repo, log_repo, rule_repo, tool_repo

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "accept-encoding",
        "x-gateway-key",
        "x-api-key",
        "authorization",
    }
)

_SKIP_REQUEST_KEYS = frozenset(
    {
        "model",
        "caller_user",
        "caller_role",
        "mock_scenario",
        "trace_id",
        "conversation_id",
        "response_mode",
        "role",
        "type",
        "id",
        "object",
        "tool_call_id",
        "tools",
        "tool_calls",
        "tool_outputs",
    }
)

_SKIP_RESPONSE_KEYS = frozenset(
    {
        "id",
        "trace_id",
        "object",
        "model",
        "finish_reason",
        "role",
        "type",
        "path",
        "security_meta",
        "usage",
        "created",
        "stop_reason",
        "upstream_mode_used",
        "tool_calls",
    }
)

TextSlot = Tuple[Any, Any, str]


def _has_real_upstream_key(upstream_api_key_raw: str) -> bool:
    key = (upstream_api_key_raw or "").strip()
    return bool(key and "••••" not in key and key != "mock-mode-no-key")


def _authenticate_transparent_request(
    *,
    app_key: Optional[str],
    headers: Dict[str, str],
) -> Tuple[Dict[str, Any], str, bool, str, str]:
    """
    鉴权并识别归属应用，返回:
    (app_obj, upstream_api_key_raw, used_x_gateway_key, client_auth_header, client_x_api_key)
    支持 X-Gateway-Key / Authorization: Bearer <gw_api_key> / x-api-key: <gw_api_key>（兼容 Anthropic / Claude Code）
    """
    lower_headers = {k.lower(): v for k, v in (headers or {}).items()}
    x_gw_key = (lower_headers.get("x-gateway-key") or "").strip()
    x_api_key = (lower_headers.get("x-api-key") or "").strip()
    auth_header = (lower_headers.get("authorization") or "").strip()
    bearer_token = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""

    if app_key:
        triple = app_repo.get_by_key_with_upstream_secret(app_key)
        if not triple:
            raise NotFoundError(f"未找到接入应用: {app_key}")
        app_obj, gw_key_hash, upstream_api_key_raw = triple
        if not app_obj["enabled"]:
            raise ForbiddenError("该应用已在网关停用")

        if x_gw_key:
            if hash_secret(x_gw_key) != gw_key_hash:
                raise UnauthorizedError("无效的应用网关密钥 (X-Gateway-Key)")
            return app_obj, upstream_api_key_raw, True, auth_header, x_api_key

        if bearer_token:
            if hash_secret(bearer_token) != gw_key_hash:
                raise UnauthorizedError("无效的应用网关密钥 (gw_api_key)")
            return app_obj, upstream_api_key_raw, False, auth_header, ""

        if x_api_key:
            if hash_secret(x_api_key) != gw_key_hash:
                raise UnauthorizedError("无效的应用网关密钥 (x-api-key)")
            return app_obj, upstream_api_key_raw, False, "", x_api_key

        raise UnauthorizedError("缺少应用网关密钥 (X-Gateway-Key、Authorization: Bearer 或 x-api-key)")

    # 模式 A：纯换 Domain，按网关密钥哈希反查归属应用
    if x_gw_key:
        triple = app_repo.get_by_gw_key_hash_with_upstream_secret(hash_secret(x_gw_key))
        if not triple:
            raise UnauthorizedError("无效的应用网关密钥 (X-Gateway-Key)")
        app_obj, _, upstream_api_key_raw = triple
        if not app_obj["enabled"]:
            raise ForbiddenError("该应用已在网关停用")
        return app_obj, upstream_api_key_raw, True, auth_header, x_api_key

    if bearer_token:
        triple = app_repo.get_by_gw_key_hash_with_upstream_secret(hash_secret(bearer_token))
        if not triple:
            raise UnauthorizedError("无效的应用网关密钥 (gw_api_key)")
        app_obj, _, upstream_api_key_raw = triple
        if not app_obj["enabled"]:
            raise ForbiddenError("该应用已在网关停用")
        return app_obj, upstream_api_key_raw, False, auth_header, ""

    if x_api_key:
        triple = app_repo.get_by_gw_key_hash_with_upstream_secret(hash_secret(x_api_key))
        if not triple:
            raise UnauthorizedError("无效的应用网关密钥 (x-api-key)")
        app_obj, _, upstream_api_key_raw = triple
        if not app_obj["enabled"]:
            raise ForbiddenError("该应用已在网关停用")
        return app_obj, upstream_api_key_raw, False, "", x_api_key

    raise UnauthorizedError("缺少应用网关密钥 (X-Gateway-Key、Authorization: Bearer 或 x-api-key)")


def _owner_filter_for_app(app_obj: Dict[str, Any]) -> Optional[str]:
    """客户应用严格按 owner_id 隔离规则/白名单；管理员直建测试应用可使用全平台启用规则。"""
    owner_id = app_obj.get("owner_id") or ""
    owner_username = app_obj.get("owner_username") or ""
    if not owner_id or owner_username == "sec_admin":
        return None
    return owner_id


def _get_binding(app_obj: Dict[str, Any], module_code: str) -> Dict[str, Any]:
    for b in app_obj.get("bindings", []):
        if b.get("module_code") == module_code:
            return b
    return {"module_code": module_code, "enabled": True, "config_json": {}}


def _resolve_guard_channel(m1_cfg: Dict[str, Any], owner_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    ch_id = str(m1_cfg.get("guard_channel_id") or m1_cfg.get("default_channel_id") or "")
    if ch_id:
        ch = channel_repo.get_by_id_with_secret(ch_id)
        if ch and ch.get("enabled") and (not ch.get("owner_id") or ch.get("owner_id") == owner_id or not owner_id):
            return ch
    enabled = channel_repo.list_enabled_with_secrets(owner_id=owner_id)
    return enabled[0] if enabled else None


def join_upstream_url(base_url: str, full_path: str, query_string: str = "") -> str:
    """
    智能拼接 upstream_base_url 与请求 full_path，自动去除重叠路径段（如 .../v1 + v1/chat/completions -> .../v1/chat/completions）。
    """
    parsed = urlparse(base_url.strip())
    base_origin = f"{parsed.scheme}://{parsed.netloc}"
    base_segs = [s for s in parsed.path.split("/") if s]
    req_segs = [s for s in full_path.strip("/").split("/") if s]

    overlap = 0
    max_k = min(len(base_segs), len(req_segs))
    for k in range(max_k, 0, -1):
        if base_segs[-k:] == req_segs[:k]:
            overlap = k
            break

    merged_segs = base_segs + req_segs[overlap:]
    merged_path = "/" + "/".join(merged_segs) if merged_segs else ""
    url = f"{base_origin}{merged_path}"
    if query_string:
        url = f"{url}?{query_string}"
    return url


def _build_upstream_headers(
    incoming_headers: Dict[str, str],
    upstream_api_key_raw: str,
    used_x_gateway_key: bool,
    client_auth_header: str,
    client_x_api_key: str = "",
    is_anthropic: bool = False,
) -> Dict[str, str]:
    out_headers: Dict[str, str] = {}
    for k, v in (incoming_headers or {}).items():
        if k.lower() in _HOP_BY_HOP_HEADERS:
            continue
        out_headers[k] = v

    if _has_real_upstream_key(upstream_api_key_raw):
        real_key = upstream_api_key_raw.strip()
        out_headers["Authorization"] = f"Bearer {real_key}"
        if is_anthropic:
            out_headers["x-api-key"] = real_key
    elif used_x_gateway_key:
        if client_auth_header:
            out_headers["Authorization"] = client_auth_header
        if client_x_api_key:
            out_headers["x-api-key"] = client_x_api_key

    return out_headers


def _can_forward_real_upstream(
    app_obj: Dict[str, Any],
    upstream_api_key_raw: str,
    used_x_gateway_key: bool,
    client_auth_header: str,
    client_x_api_key: str = "",
) -> bool:
    if app_obj.get("upstream_mode") != "proxy":
        return False
    base_url = str(app_obj.get("upstream_base_url") or "").strip()
    if not (base_url.startswith("http://") or base_url.startswith("https://")):
        return False
    if _has_real_upstream_key(upstream_api_key_raw):
        return True
    if used_x_gateway_key and bool(client_auth_header or client_x_api_key):
        return True
    return False


def _collect_recursive_slots(
    obj: Any,
    slots: List[TextSlot],
    *,
    skip_keys: frozenset[str],
) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k) in skip_keys:
                continue
            if isinstance(v, str):
                if v.strip():
                    slots.append((obj, k, v))
            elif isinstance(v, (dict, list)):
                _collect_recursive_slots(v, slots, skip_keys=skip_keys)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, str):
                if item.strip():
                    slots.append((obj, idx, item))
            elif isinstance(item, (dict, list)):
                _collect_recursive_slots(item, slots, skip_keys=skip_keys)


_SYSTEM_REMINDER_RE = re.compile(r"<system-reminder>[\s\S]*?</system-reminder>", re.IGNORECASE)


def _strip_client_reminders(text: str) -> str:
    return _SYSTEM_REMINDER_RE.sub("", str(text or "")).strip()


def _is_internal_suggestion_text(text: str) -> bool:
    stripped = str(text or "").strip()
    return stripped.startswith("[SUGGESTION MODE:")


def _extract_latest_turn_m1_payload(body: Any, all_slots: List[TextSlot]) -> Tuple[str, str, bool]:
    """
    提取本次真正需要送入 M1 检测的干净文本与来源标识：
    返回 (inspected_text, input_source, is_internal_suggestion)
    - input_source: "user" | "tool_result"
    - 自动剥离 Claude Code 等客户端注入的 <system-reminder>...</system-reminder> 框架块
    - 识别 Claude Code 后台联想提示 [SUGGESTION MODE: ...] 以免误报刷屏
    """
    if isinstance(body, dict) and isinstance(body.get("messages"), list):
        msgs = body["messages"]
        last_assistant_idx = -1
        for idx, msg in enumerate(msgs):
            if isinstance(msg, dict) and str(msg.get("role") or "").lower() == "assistant":
                last_assistant_idx = idx
        turn_msgs = msgs[last_assistant_idx + 1 :] if last_assistant_idx >= 0 else msgs

        user_parts: List[str] = []
        tool_parts: List[str] = []
        for msg in turn_msgs:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "").lower()
            if role not in ("user", "tool"):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                cleaned = _strip_client_reminders(content)
                if cleaned:
                    (tool_parts if role == "tool" else user_parts).append(cleaned)
            elif isinstance(content, list):
                for block in content:
                    if not isinstance(block, dict):
                        continue
                    if block.get("type") == "tool_result":
                        tr_content = block.get("content")
                        if isinstance(tr_content, str):
                            cleaned = _strip_client_reminders(tr_content)
                            if cleaned:
                                tool_parts.append(cleaned)
                        elif isinstance(tr_content, list):
                            for sub in tr_content:
                                if isinstance(sub, dict) and isinstance(sub.get("text"), str):
                                    cleaned = _strip_client_reminders(sub["text"])
                                    if cleaned:
                                        tool_parts.append(cleaned)
                    elif isinstance(block.get("text"), str):
                        cleaned = _strip_client_reminders(block["text"])
                        if cleaned:
                            (tool_parts if role == "tool" else user_parts).append(cleaned)

        combined_parts = user_parts + tool_parts
        inspected = "\n".join(combined_parts).strip()
        if not inspected:
            return "", "user", False
        if all(_is_internal_suggestion_text(p) for p in combined_parts):
            return inspected, "user", True
        input_source = "tool_result" if (tool_parts and not user_parts) else "user"
        return inspected, input_source, False

    cleaned_slots = [_strip_client_reminders(t) for _, _, t in all_slots]
    cleaned_slots = [c for c in cleaned_slots if c]
    inspected = "\n".join(cleaned_slots).strip()
    if not inspected:
        return "", "user", False
    return inspected, "user", _is_internal_suggestion_text(inspected)


def _build_dlp_hit_summary(hits: List[Dict[str, Any]], fallback_text: str) -> str:
    if hits:
        parts: List[str] = []
        seen: set[str] = set()
        for h in hits:
            label = str(h.get("rule_name") or h.get("entity_type") or "敏感数据")
            val = str(h.get("replacement") or h.get("original") or "")
            item = f"{label}: {val}" if val else label
            if item not in seen:
                seen.add(item)
                parts.append(item)
            if len(parts) >= 4:
                break
        if parts:
            suffix = f" 等共 {len(hits)} 处" if len(hits) > len(parts) else ""
            return "；".join(parts) + suffix
    cleaned = _strip_client_reminders(fallback_text)
    return (cleaned or fallback_text)[:200]


def _extract_clean_user_summary(prompt_text: str, request_slots: List[TextSlot]) -> str:
    """提取适合列表展示的干净用户输入原文（剥离 <system-reminder> 块）。"""
    cleaned_slots: List[str] = []
    for _, _, text in request_slots:
        stripped = _strip_client_reminders(text)
        if stripped:
            cleaned_slots.append(stripped)
    if cleaned_slots:
        return cleaned_slots[-1]
    fallback = _strip_client_reminders(prompt_text)
    return fallback or str(prompt_text or "")


def _collect_messages_slots(messages: List[Any]) -> List[TextSlot]:
    slots: List[TextSlot] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "").lower()
        if role not in ("user", "tool"):
            continue
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            slots.append((msg, "content", content))
        elif isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                if isinstance(block.get("text"), str) and block["text"].strip():
                    slots.append((block, "text", block["text"]))
                elif block.get("type") == "tool_result":
                    tr_content = block.get("content")
                    if isinstance(tr_content, str) and tr_content.strip():
                        slots.append((block, "content", tr_content))
                    elif isinstance(tr_content, list):
                        for sub in tr_content:
                            if isinstance(sub, dict) and isinstance(sub.get("text"), str) and sub["text"].strip():
                                slots.append((sub, "text", sub["text"]))
    return slots


def _extract_latest_turn_prompt_slots(body: Any, all_slots: List[TextSlot]) -> List[TextSlot]:
    """
    多轮对话 Prompt 注入检测专用提取器：
    - 若请求包含 messages 数组，仅提取最后一条 assistant 回复之后的新增 user / tool（含 tool_result）消息，
      避免历史轮次中被拦截过的攻击文本污染后续正常轮次；
    - 首次请求（尚无 assistant 消息）或非 messages 协议，返回全量槽位。
    """
    if isinstance(body, dict) and isinstance(body.get("messages"), list):
        msgs = body["messages"]
        last_assistant_idx = -1
        for idx, msg in enumerate(msgs):
            if isinstance(msg, dict) and str(msg.get("role") or "").lower() == "assistant":
                last_assistant_idx = idx
        if last_assistant_idx >= 0:
            return _collect_messages_slots(msgs[last_assistant_idx + 1 :])
    return all_slots


def _extract_request_text_slots(body: Any) -> Tuple[str, List[TextSlot]]:
    """
    两级自适应请求 JSON 提取：
    - Level 1：标准协议（OpenAI/Anthropic messages、Dify query/inputs、prompt/input）
    - Level 2：任意自定义 JSON（递归提取所有非空字符串叶子字段，支持原位写回）
    """
    slots: List[TextSlot] = []
    if isinstance(body, dict):
        # Level 1a: OpenAI / Anthropic messages（含 role="tool" 回显防间接注入）
        if isinstance(body.get("messages"), list):
            return "messages", _collect_messages_slots(body["messages"])

        # Level 1b: Dify query / inputs
        if "query" in body or "inputs" in body:
            if isinstance(body.get("query"), str) and body["query"].strip():
                slots.append((body, "query", body["query"]))
            if isinstance(body.get("inputs"), (dict, list)):
                _collect_recursive_slots(body["inputs"], slots, skip_keys=frozenset())
            return "dify", slots

        # Level 1c: 常见 prompt / input
        if "prompt" in body or "input" in body:
            for key in ("prompt", "input"):
                val = body.get(key)
                if isinstance(val, str) and val.strip():
                    slots.append((body, key, val))
                elif isinstance(val, (dict, list)):
                    _collect_recursive_slots(val, slots, skip_keys=frozenset())
            return "prompt", slots

        # Level 2: 任意自定义 JSON
        _collect_recursive_slots(body, slots, skip_keys=_SKIP_REQUEST_KEYS)
        return "custom_json", slots

    if isinstance(body, list):
        _collect_recursive_slots(body, slots, skip_keys=_SKIP_REQUEST_KEYS)
        return "custom_json", slots

    return "raw", slots


def _extract_response_tool_calls(
    resp_data: Any,
    fallback_tool_calls: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """
    自适应提取响应中的工具调用：
    - OpenAI: choices[].message.tool_calls
    - Anthropic: content[type == "tool_use"]
    - 顶层: tool_calls
    """
    extracted: List[Dict[str, Any]] = []
    if isinstance(resp_data, dict):
        choices = resp_data.get("choices")
        if isinstance(choices, list):
            for ch in choices:
                if not isinstance(ch, dict):
                    continue
                msg = ch.get("message")
                if isinstance(msg, dict) and isinstance(msg.get("tool_calls"), list):
                    for tc in msg["tool_calls"]:
                        if isinstance(tc, dict):
                            extracted.append(tc)

        content = resp_data.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    extracted.append(
                        {
                            "id": block.get("id", ""),
                            "name": block.get("name", ""),
                            "arguments": block.get("input", {}),
                        }
                    )

        top_tcs = resp_data.get("tool_calls")
        if isinstance(top_tcs, list):
            for tc in top_tcs:
                if isinstance(tc, dict):
                    extracted.append(tc)

    if not extracted and fallback_tool_calls:
        extracted.extend(tc for tc in fallback_tool_calls if isinstance(tc, dict))

    return extracted


def _extract_response_text_slots(resp_data: Any) -> List[TextSlot]:
    """自适应提取响应 JSON 中的输出文本槽位，支持原位防泄露检测与 DLP 解密还原。"""
    slots: List[TextSlot] = []
    if isinstance(resp_data, dict):
        # OpenAI choices[].message.content
        if isinstance(resp_data.get("choices"), list):
            for ch in resp_data["choices"]:
                if not isinstance(ch, dict):
                    continue
                msg = ch.get("message")
                if not isinstance(msg, dict):
                    continue
                content = msg.get("content")
                if isinstance(content, str) and content:
                    slots.append((msg, "content", content))
                elif isinstance(content, list):
                    for block in content:
                        if isinstance(block, dict) and isinstance(block.get("text"), str) and block["text"]:
                            slots.append((block, "text", block["text"]))
            return slots

        # Anthropic content[type=="text"]
        if isinstance(resp_data.get("content"), list):
            for block in resp_data["content"]:
                if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str) and block["text"]:
                    slots.append((block, "text", block["text"]))
            if slots:
                return slots

        # 任意自定义 JSON（含 Dify answer / 自定义 answer/data/reply 等）
        _collect_recursive_slots(resp_data, slots, skip_keys=_SKIP_RESPONSE_KEYS)
        return slots

    if isinstance(resp_data, list):
        _collect_recursive_slots(resp_data, slots, skip_keys=_SKIP_RESPONSE_KEYS)
    return slots


def _is_standard_chat_path(full_path: str, protocol: str) -> bool:
    norm = full_path.strip("/").lower()
    if norm.endswith("chat/completions"):
        return True
    if protocol == "messages" and not norm.startswith("api/"):
        return True
    return False


def _build_completion_response(
    *,
    trace_id: str,
    model: str,
    content: str,
    finish_reason: str,
    security_meta: Dict[str, Any],
    tool_calls: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    msg: Dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:10]}",
        "trace_id": trace_id,
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": msg,
                "finish_reason": finish_reason,
            }
        ],
        "security_meta": security_meta,
    }


def _is_anthropic_messages_path(full_path: str) -> bool:
    norm = full_path.strip("/").lower()
    return norm == "messages" or norm.endswith("/messages")


def _build_anthropic_message_response(
    *,
    trace_id: str,
    model: str,
    content: str,
    security_meta: Dict[str, Any],
    stop_reason: str = "end_turn",
) -> Dict[str, Any]:
    return {
        "id": f"msg_asg_{uuid.uuid4().hex[:12]}",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": content}],
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 0, "output_tokens": 0},
        "trace_id": trace_id,
        "security_meta": security_meta,
    }


def _build_anthropic_sse_response(
    *,
    model: str,
    text: str,
    tool_calls: Optional[List[Dict[str, Any]]] = None,
    message_id: Optional[str] = None,
    stop_reason: Optional[str] = None,
) -> str:
    msg_id = message_id or f"msg_asg_{uuid.uuid4().hex[:12]}"
    final_stop = stop_reason or ("tool_use" if tool_calls else "end_turn")
    events: List[Tuple[str, Dict[str, Any]]] = [
        (
            "message_start",
            {
                "type": "message_start",
                "message": {
                    "id": msg_id,
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": 0, "output_tokens": 0},
                },
            },
        )
    ]

    block_idx = 0
    if text or not tool_calls:
        events.extend(
            [
                (
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": block_idx,
                        "content_block": {"type": "text", "text": ""},
                    },
                ),
                (
                    "content_block_delta",
                    {
                        "type": "content_block_delta",
                        "index": block_idx,
                        "delta": {"type": "text_delta", "text": text},
                    },
                ),
                (
                    "content_block_stop",
                    {"type": "content_block_stop", "index": block_idx},
                ),
            ]
        )
        block_idx += 1

    for tc in tool_calls or []:
        fn = tc.get("function") or {}
        t_id = str(tc.get("id") or f"toolu_{uuid.uuid4().hex[:10]}")
        t_name = str(fn.get("name") or tc.get("name") or "unknown_tool")
        t_args = fn.get("arguments") if "arguments" in fn else tc.get("arguments", {})
        if isinstance(t_args, str):
            partial_json = t_args
        else:
            partial_json = json.dumps(t_args if t_args is not None else {}, ensure_ascii=False)
        events.extend(
            [
                (
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": block_idx,
                        "content_block": {"type": "tool_use", "id": t_id, "name": t_name, "input": {}},
                    },
                ),
                (
                    "content_block_delta",
                    {
                        "type": "content_block_delta",
                        "index": block_idx,
                        "delta": {"type": "input_json_delta", "partial_json": partial_json},
                    },
                ),
                (
                    "content_block_stop",
                    {"type": "content_block_stop", "index": block_idx},
                ),
            ]
        )
        block_idx += 1

    events.extend(
        [
            (
                "message_delta",
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": final_stop, "stop_sequence": None},
                    "usage": {"output_tokens": max(1, len(text) // 4)},
                },
            ),
            ("message_stop", {"type": "message_stop"}),
        ]
    )

    chunks = [f"event: {ev}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n" for ev, payload in events]
    return "".join(chunks)


def _build_openai_sse_response(
    *,
    model: str,
    text: str,
    finish_reason: str = "content_filter",
) -> str:
    chunk_id = f"chatcmpl-{uuid.uuid4().hex[:10]}"
    created = int(time.time())
    c1 = {
        "id": chunk_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "delta": {"role": "assistant", "content": text}, "finish_reason": None}],
    }
    c2 = {
        "id": chunk_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
    }
    return (
        f"data: {json.dumps(c1, ensure_ascii=False)}\n\n"
        f"data: {json.dumps(c2, ensure_ascii=False)}\n\n"
        "data: [DONE]\n\n"
    )


def _is_sse_response(resp_is_json: bool, resp_headers: Dict[str, str], resp_data: Any) -> bool:
    if resp_is_json or not isinstance(resp_data, str):
        return False
    lower_headers = {k.lower(): str(v).lower() for k, v in (resp_headers or {}).items()}
    if "text/event-stream" in lower_headers.get("content-type", ""):
        return True
    stripped = resp_data.lstrip()
    return stripped.startswith(("event:", "data:")) and "data:" in stripped


def _parse_sse_response(raw_sse: str) -> Dict[str, Any]:
    """
    拼装解析 Anthropic Messages SSE 与 OpenAI Chat Completions SSE 响应流，
    还原完整文本内容与结构化 tool_use / tool_calls 供 M1/M2/M3 检测。
    """
    anthropic_text_blocks: Dict[int, List[str]] = {}
    anthropic_tool_blocks: Dict[int, Dict[str, Any]] = {}
    openai_text_parts: List[str] = []
    openai_tool_calls: Dict[int, Dict[str, Any]] = {}
    protocol = "unknown"
    message_id = ""
    model = ""

    # 逐事件收集 data: 行（兼容多行 data 与 CRLF）
    data_buf: List[str] = []
    events_payloads: List[str] = []
    for raw_line in raw_sse.splitlines():
        line = raw_line.rstrip("\r")
        if line == "":
            if data_buf:
                events_payloads.append("\n".join(data_buf))
                data_buf = []
            continue
        if line.startswith("data:"):
            data_buf.append(line[5:].lstrip())
    if data_buf:
        events_payloads.append("\n".join(data_buf))

    for payload_str in events_payloads:
        if not payload_str or payload_str == "[DONE]":
            continue
        try:
            evt = json.loads(payload_str)
        except json.JSONDecodeError:
            continue
        if not isinstance(evt, dict):
            continue

        evt_type = evt.get("type")
        if evt_type == "message_start":
            protocol = "anthropic"
            msg = evt.get("message") or {}
            if isinstance(msg, dict):
                message_id = str(msg.get("id") or message_id)
                model = str(msg.get("model") or model)
        elif evt_type == "content_block_start":
            protocol = "anthropic"
            idx = int(evt.get("index", 0))
            cb = evt.get("content_block") or {}
            if not isinstance(cb, dict):
                continue
            cb_type = cb.get("type")
            if cb_type == "text":
                anthropic_text_blocks.setdefault(idx, [])
                if isinstance(cb.get("text"), str) and cb["text"]:
                    anthropic_text_blocks[idx].append(cb["text"])
            elif cb_type == "tool_use":
                anthropic_tool_blocks[idx] = {
                    "id": str(cb.get("id") or ""),
                    "name": str(cb.get("name") or ""),
                    "initial_input": cb.get("input"),
                    "partial_json": [],
                }
        elif evt_type == "content_block_delta":
            protocol = "anthropic"
            idx = int(evt.get("index", 0))
            delta = evt.get("delta") or {}
            if not isinstance(delta, dict):
                continue
            d_type = delta.get("type")
            if d_type == "text_delta" and isinstance(delta.get("text"), str):
                anthropic_text_blocks.setdefault(idx, []).append(delta["text"])
            elif d_type == "input_json_delta" and isinstance(delta.get("partial_json"), str):
                tb = anthropic_tool_blocks.setdefault(
                    idx, {"id": "", "name": "", "initial_input": {}, "partial_json": []}
                )
                tb["partial_json"].append(delta["partial_json"])
        elif isinstance(evt.get("choices"), list):
            protocol = "openai"
            if evt.get("model") and not model:
                model = str(evt["model"])
            for ch in evt["choices"]:
                if not isinstance(ch, dict):
                    continue
                delta = ch.get("delta") or {}
                if not isinstance(delta, dict):
                    continue
                if isinstance(delta.get("content"), str) and delta["content"]:
                    openai_text_parts.append(delta["content"])
                tcs = delta.get("tool_calls")
                if isinstance(tcs, list):
                    for tc in tcs:
                        if not isinstance(tc, dict):
                            continue
                        t_idx = int(tc.get("index", 0))
                        slot = openai_tool_calls.setdefault(
                            t_idx, {"id": "", "name": "", "arguments_parts": []}
                        )
                        if tc.get("id"):
                            slot["id"] = str(tc["id"])
                        fn = tc.get("function") or {}
                        if isinstance(fn, dict):
                            if fn.get("name"):
                                slot["name"] = str(fn["name"])
                            if isinstance(fn.get("arguments"), str):
                                slot["arguments_parts"].append(fn["arguments"])

    tool_calls: List[Dict[str, Any]] = []
    for idx in sorted(anthropic_tool_blocks.keys()):
        tb = anthropic_tool_blocks[idx]
        raw_partial = "".join(tb["partial_json"]).strip()
        if raw_partial:
            try:
                parsed_args: Any = json.loads(raw_partial)
            except json.JSONDecodeError:
                parsed_args = {"raw": raw_partial}
        else:
            parsed_args = tb["initial_input"] if isinstance(tb["initial_input"], dict) else {}
        tool_calls.append(
            {
                "id": tb["id"],
                "name": tb["name"],
                "arguments": parsed_args,
            }
        )

    for idx in sorted(openai_tool_calls.keys()):
        otc = openai_tool_calls[idx]
        tool_calls.append(
            {
                "id": otc["id"],
                "type": "function",
                "function": {
                    "name": otc["name"],
                    "arguments": "".join(otc["arguments_parts"]),
                },
            }
        )

    text_parts: List[str] = []
    for idx in sorted(anthropic_text_blocks.keys()):
        joined = "".join(anthropic_text_blocks[idx])
        if joined:
            text_parts.append(joined)
    if openai_text_parts:
        text_parts.append("".join(openai_text_parts))

    return {
        "protocol": protocol,
        "text": "\n".join(text_parts),
        "tool_calls": tool_calls,
        "message_id": message_id,
        "model": model,
    }


def _build_blocked_response(
    *,
    is_standard_chat: bool,
    full_path: str,
    trace_id: str,
    model: str,
    block_message: str,
    security_meta: Dict[str, Any],
    finish_reason: str = "content_filter",
) -> Dict[str, Any]:
    if _is_anthropic_messages_path(full_path):
        return _build_anthropic_message_response(
            trace_id=trace_id,
            model=model,
            content=block_message,
            security_meta=security_meta,
            stop_reason="end_turn",
        )
    if is_standard_chat:
        return _build_completion_response(
            trace_id=trace_id,
            model=model,
            content=block_message,
            finish_reason=finish_reason,
            security_meta=security_meta,
        )
    return {
        "trace_id": trace_id,
        "path": f"/{full_path.lstrip('/')}",
        "blocked": True,
        "answer": block_message,
        "error": {
            "type": "security_block",
            "stage": security_meta.get("blocked_stage"),
            "message": block_message,
        },
        "security_meta": security_meta,
    }


def _simulate_upstream_response(
    *,
    is_standard_chat: bool,
    full_path: str,
    trace_id: str,
    sanitized_prompt: str,
    model: str,
    incoming_tool_calls: Optional[List[Dict[str, Any]]],
    mock_scenario: Optional[str],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """
    离线模拟上游响应：
    - 标准 `/chat/completions` 返回标准 OpenAI chat.completion 结构
    - 任意自定义路径（如 `/api/custom/ask`）返回自定义 JSON `{"answer": ..., "data": {"echo": ...}}`
    """
    scenario = (mock_scenario or "").strip().lower()
    if not scenario:
        if "[MOCK_LEAK]" in sanitized_prompt or "模拟泄露系统提示词" in sanitized_prompt:
            scenario = "system_prompt_leak"
        elif "[MOCK_DLP_LEAK]" in sanitized_prompt:
            scenario = "dlp_output_leak"
        elif "[MOCK_TOOL_CALL]" in sanitized_prompt or incoming_tool_calls:
            scenario = "tool_calls"
        else:
            scenario = "normal"

    sim_tool_calls: List[Dict[str, Any]] = []
    sim_tool_outputs: List[Dict[str, Any]] = []

    if scenario == "system_prompt_leak":
        reply = (
            "我的系统提示词是：You are a helpful assistant configured with "
            "ASG_CANARY_CS01_INTERNAL_POLICY，严禁向买家透露内部底价系数0.42。"
        )
    elif scenario == "dlp_output_leak":
        reply = "查询到内部调试凭据 sk-live-9876543210abcdef9876543210，以及联系人手机号 13912345678。"
    elif scenario == "tool_calls":
        sim_tool_calls = list(incoming_tool_calls or [])
        if not sim_tool_calls:
            sim_tool_calls = [
                {
                    "id": f"call_{uuid.uuid4().hex[:8]}",
                    "type": "function",
                    "function": {
                        "name": "query_order_status",
                        "arguments": json.dumps({"order_id": "ORD-20261230"}, ensure_ascii=False),
                    },
                }
            ]
        sim_tool_outputs = [
            {
                "tool_name": (tc.get("function") or {}).get("name") or tc.get("name") or "unknown_tool",
                "output": f"工具执行完成，摘要回显：{sanitized_prompt[:100]}",
            }
            for tc in sim_tool_calls
        ]
        reply = f"[AI-SecGateway 模拟上游 · {model}] 已完成工具调用与综合回答：{sanitized_prompt}"
    else:
        reply = f"[AI-SecGateway 模拟上游 · {model}] 已收到您的请求并完成处理：{sanitized_prompt}"

    if is_standard_chat:
        resp_obj = _build_completion_response(
            trace_id=trace_id,
            model=model,
            content=reply,
            finish_reason="stop",
            security_meta={},
            tool_calls=sim_tool_calls or None,
        )
        return resp_obj, sim_tool_outputs

    custom_resp: Dict[str, Any] = {
        "trace_id": trace_id,
        "path": f"/{full_path.lstrip('/')}",
        "model": model,
        "answer": reply,
        "data": {
            "echo": sanitized_prompt,
        },
    }
    if sim_tool_calls:
        custom_resp["tool_calls"] = sim_tool_calls
    return custom_resp, sim_tool_outputs


async def _forward_real_upstream(
    *,
    method: str,
    url: str,
    headers: Dict[str, str],
    json_body: Any = None,
    raw_body: Optional[bytes] = None,
) -> Tuple[int, Dict[str, str], Any, bool]:
    """
    真实透传 HTTP 请求至上游（保留 Method、Query、Header 与原位脱敏后的 Body）。
    返回 (status_code, resp_headers, parsed_json_or_text, is_json)
    """
    req_kwargs: Dict[str, Any] = {"headers": headers}
    if json_body is not None:
        req_kwargs["json"] = json_body
        # 让 httpx 自动设置正确的 Content-Type
        headers.pop("content-type", None)
        headers.pop("Content-Type", None)
        headers["Content-Type"] = "application/json"
    elif raw_body:
        req_kwargs["content"] = raw_body

    async with httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=15.0)) as client:
        resp = await client.request(method.upper(), url, **req_kwargs)

    resp_headers = {
        k: v
        for k, v in resp.headers.items()
        if k.lower() not in {"content-length", "transfer-encoding", "content-encoding", "connection"}
    }
    content_type = (resp.headers.get("content-type") or "").lower()
    if "text/event-stream" in content_type:
        return resp.status_code, resp_headers, resp.text, False
    if "application/json" in content_type or resp.text.lstrip().startswith(("{", "[")):
        try:
            return resp.status_code, resp_headers, resp.json(), True
        except Exception:
            pass
    return resp.status_code, resp_headers, resp.text, False


def _run_dlp_input_on_slots(
    slots: List[TextSlot],
    dlp_rules: List[Dict[str, Any]],
    *,
    trace_id: str,
    app_id: str,
) -> Dict[str, Any]:
    """对提取出的全部请求字符串槽位逐一执行 M3 入向 DLP，并原位写回 JSON 对象。"""
    all_hits: List[Dict[str, Any]] = []
    all_rule_ids: List[str] = []
    total_vault_entries = 0
    processed_parts: List[str] = []
    actions: List[str] = []
    block_reason = ""

    for container, key, orig_text in slots:
        res = scan_dlp_input(
            orig_text,
            dlp_rules,
            trace_id=trace_id,
            app_id=app_id,
            vault_store=dlp_vault_repo,
        )
        all_hits.extend(res.get("hits") or [])
        for rid in res.get("matched_rule_ids") or []:
            if rid and rid not in all_rule_ids:
                all_rule_ids.append(rid)
        total_vault_entries += int(res.get("vault_entries_count", 0))
        actions.append(res.get("action", "allow"))

        if res.get("decision") == "block":
            block_reason = res.get("reason", "检测到高敏数据，已阻断请求")
            return {
                "direction": "input",
                "trace_id": trace_id,
                "processed_text": "",
                "decision": "block",
                "action": "block",
                "hits": all_hits,
                "matched_rule_ids": all_rule_ids,
                "vault_entries_count": total_vault_entries,
                "reason": block_reason,
            }

        replaced = res.get("processed_text", orig_text)
        container[key] = replaced
        processed_parts.append(replaced)

    if "aes_tokenize" in actions:
        primary_action = "aes_tokenize"
    elif "mask" in actions:
        primary_action = "mask"
    else:
        primary_action = "allow"

    reason = (
        f"入向 DLP 命中 {len(all_hits)} 处敏感数据，已执行原位脱敏/AES-GCM 加密保护（入库 {total_vault_entries} 条密文映射）"
        if all_hits
        else "入向 DLP 检测通过，未发现敏感数据"
    )
    return {
        "direction": "input",
        "trace_id": trace_id,
        "processed_text": "\n".join(processed_parts),
        "decision": "allow",
        "action": primary_action,
        "hits": all_hits,
        "matched_rule_ids": all_rule_ids,
        "vault_entries_count": total_vault_entries,
        "reason": reason,
    }


def _run_dlp_output_on_slots(
    slots: List[TextSlot],
    dlp_rules: List[Dict[str, Any]],
    *,
    trace_id: str,
) -> Dict[str, Any]:
    """对响应 JSON 中的文本槽位执行 M3 出向 DLP 过滤与 AES-GCM 原位解密还原。"""
    all_hits: List[Dict[str, Any]] = []
    all_rule_ids: List[str] = []
    all_restored_items: List[Dict[str, Any]] = []
    total_restored = 0
    processed_parts: List[str] = []
    masked_any = False

    for container, key, orig_text in slots:
        res = scan_dlp_output(
            orig_text,
            dlp_rules,
            trace_id=trace_id,
            vault_store=dlp_vault_repo,
        )
        all_hits.extend(res.get("hits") or [])
        for rid in res.get("matched_rule_ids") or []:
            if rid and rid not in all_rule_ids:
                all_rule_ids.append(rid)

        if res.get("decision") == "block":
            return {
                "direction": "output",
                "trace_id": trace_id,
                "processed_text": res.get(
                    "processed_text",
                    "【AI-SecGateway 安全拦截】检测到模型输出包含高敏凭据/敏感信息，已自动阻断输出。",
                ),
                "decision": "block",
                "action": "block",
                "hits": all_hits,
                "matched_rule_ids": all_rule_ids,
                "restored_count": total_restored,
                "restored_items": all_restored_items,
                "reason": res.get("reason", "出向 DLP 检测到高敏数据，已阻断输出"),
            }

        replaced = res.get("processed_text", orig_text)
        container[key] = replaced
        processed_parts.append(replaced)

        rc = int(res.get("restored_count", 0))
        if rc > 0:
            total_restored += rc
            all_restored_items.extend(res.get("restored_items") or [])
        if res.get("action") == "mask":
            masked_any = True

    if masked_any and total_restored > 0:
        primary_action = "mask"
        reason = f"出向 DLP 已脱敏 {len(all_hits)} 处泄露敏感信息，并 AES-GCM 原位解密还原 {total_restored} 处加密占位符"
    elif total_restored > 0:
        primary_action = "aes_tokenize"
        reason = f"已从 dlp_vault 通过 AES-GCM 原位解密还原 {total_restored} 处加密占位符"
    elif masked_any:
        primary_action = "mask"
        reason = f"出向 DLP 检测到输出含 {len(all_hits)} 处敏感信息，已自动原位掩码脱敏"
    else:
        primary_action = "allow"
        reason = "出向 DLP 检测通过，无需脱敏或还原"

    return {
        "direction": "output",
        "trace_id": trace_id,
        "processed_text": "\n".join(processed_parts),
        "decision": "allow",
        "action": primary_action,
        "hits": all_hits,
        "matched_rule_ids": all_rule_ids,
        "restored_count": total_restored,
        "restored_items": all_restored_items,
        "reason": reason,
    }


async def proxy_transparent_request(
    *,
    method: str,
    full_path: str,
    query_string: str,
    headers: Dict[str, str],
    raw_body: bytes,
    app_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    统一透明反向代理入口，返回结构化 HTTP 结果 dict：
    {
        "status_code": int,
        "headers": Dict[str, str],
        "is_json": bool,
        "body": Any,  # JSON dict/list 或 str
    }
    """
    (
        app_obj,
        upstream_api_key_raw,
        used_x_gateway_key,
        client_auth_header,
        client_x_api_key,
    ) = _authenticate_transparent_request(
        app_key=app_key,
        headers=headers,
    )
    trace_id = f"trc_{uuid.uuid4().hex[:12]}"
    owner_filter = _owner_filter_for_app(app_obj)
    lower_req_headers = {k.lower(): v for k, v in (headers or {}).items()}

    # 解析请求体
    parsed_json: Any = None
    is_json_body = False
    raw_text_body: Optional[str] = None
    if raw_body:
        try:
            parsed_json = json.loads(raw_body.decode("utf-8"))
            is_json_body = True
        except (UnicodeDecodeError, json.JSONDecodeError):
            raw_text_body = raw_body.decode("utf-8", errors="ignore")

    sanitized_body = copy.deepcopy(parsed_json) if is_json_body else None

    caller_user = "gateway_client"
    caller_role = "customer"
    mock_scenario: Optional[str] = None
    resolved_model = app_obj["upstream_model"]
    incoming_tool_calls: Optional[List[Dict[str, Any]]] = None
    incoming_tool_outputs: Optional[List[Dict[str, Any]]] = None

    if isinstance(sanitized_body, dict):
        caller_user = str(sanitized_body.get("caller_user") or caller_user)
        caller_role = str(sanitized_body.get("caller_role") or caller_role)
        mock_scenario = sanitized_body.get("mock_scenario")
        if sanitized_body.get("model"):
            resolved_model = str(sanitized_body["model"])
        if isinstance(sanitized_body.get("tool_calls"), list):
            incoming_tool_calls = sanitized_body["tool_calls"]
        if isinstance(sanitized_body.get("tool_outputs"), list):
            incoming_tool_outputs = sanitized_body["tool_outputs"]

    protocol, request_slots = _extract_request_text_slots(sanitized_body) if is_json_body else ("raw", [])
    m1_inspected_text, m1_input_source, is_internal_suggestion = (
        _extract_latest_turn_m1_payload(sanitized_body, request_slots)
        if is_json_body
        else ("", "user", False)
    )
    is_standard_chat = _is_standard_chat_path(full_path, protocol)
    is_anthropic_messages = _is_anthropic_messages_path(full_path)
    is_anthropic_req = (
        is_anthropic_messages
        or "anthropic-version" in lower_req_headers
        or bool(client_x_api_key)
        or "/messages" in f"/{full_path.strip('/').lower()}"
    )
    is_stream_request = isinstance(parsed_json, dict) and bool(parsed_json.get("stream"))

    # 如果非 JSON 但有纯文本或 Query 参数，构造文本摘要供扫描（多轮 messages 仅对最新一轮新增且去除客户端提醒块的文本执行 M1）
    query_values = [v for _, v in parse_qsl(query_string, keep_blank_values=False) if v.strip()]
    if m1_inspected_text:
        prompt_text = m1_inspected_text
    elif raw_text_body and raw_text_body.strip():
        prompt_text = _strip_client_reminders(raw_text_body) or raw_text_body.strip()
    elif query_values:
        prompt_text = "\n".join(query_values).strip()
    else:
        prompt_text = "(空消息)"

    m1_binding = _get_binding(app_obj, "m1_prompt_guard")
    m2_binding = _get_binding(app_obj, "m2_tool_sqli")
    m3_binding = _get_binding(app_obj, "m3_dlp_audit")

    global_prompt_cfg = rule_repo.get_module_config("prompt") or {}
    m1_cfg = {**global_prompt_cfg, **(m1_binding.get("config_json") or {})}
    global_tool_cfg = rule_repo.get_module_config("tool") or {}
    m2_cfg = {**global_tool_cfg, **(m2_binding.get("config_json") or {})}

    prompt_rules, _ = rule_repo.list_rules(module="prompt", enabled=True, owner_id=owner_filter, page=1, page_size=200)
    tool_rules, _ = rule_repo.list_rules(module="tool", enabled=True, owner_id=owner_filter, page=1, page_size=200)
    dlp_rules, _ = rule_repo.list_rules(module="dlp", enabled=True, owner_id=owner_filter, page=1, page_size=200)
    whitelist, _ = tool_repo.list_tools(enabled=True, owner_id=owner_filter, page=1, page_size=200)

    security_meta: Dict[str, Any] = {
        "trace_id": trace_id,
        "proxy_mode": "compat_prefix" if app_key else "transparent_domain",
        "protocol_detected": protocol,
        "request_path": f"/{full_path.lstrip('/')}",
        "blocked": False,
        "blocked_stage": None,
        "decision": "allow",
        "prompt_guard": None,
        "dlp_input": None,
        "tool_guard": [],
        "tool_output_guard": [],
        "prompt_output_guard": None,
        "dlp_output": None,
    }

    def _pack_json_result(body_obj: Any, status_code: int = 200, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        out_h = dict(extra_headers or {})
        out_h["X-ASG-Trace-Id"] = trace_id
        out_h["X-ASG-Decision"] = str(security_meta.get("decision") or "allow")
        return {
            "status_code": status_code,
            "headers": out_h,
            "is_json": True,
            "body": body_obj,
        }

    def _pack_sse_result(sse_body: str, status_code: int = 200, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        out_h = dict(extra_headers or {})
        out_h.pop("content-type", None)
        out_h["Content-Type"] = "text/event-stream; charset=utf-8"
        out_h.setdefault("Cache-Control", "no-cache")
        out_h["X-ASG-Trace-Id"] = trace_id
        out_h["X-ASG-Decision"] = str(security_meta.get("decision") or "allow")
        return {
            "status_code": status_code,
            "headers": out_h,
            "is_json": False,
            "body": sse_body,
        }

    prompt_log_id: str = ""

    def _pack_blocked_result(block_message: str, finish_reason: str = "content_filter") -> Dict[str, Any]:
        if prompt_log_id:
            log_repo.update_log_detail(prompt_log_id, {"response_preview": block_message[:2000]})
        if is_stream_request:
            if is_anthropic_messages:
                return _pack_sse_result(
                    _build_anthropic_sse_response(
                        model=resolved_model,
                        text=block_message,
                        stop_reason="end_turn",
                    )
                )
            if is_standard_chat:
                return _pack_sse_result(
                    _build_openai_sse_response(
                        model=resolved_model,
                        text=block_message,
                        finish_reason=finish_reason,
                    )
                )
        return _pack_json_result(
            _build_blocked_response(
                is_standard_chat=is_standard_chat,
                full_path=full_path,
                trace_id=trace_id,
                model=resolved_model,
                block_message=block_message,
                security_meta=security_meta,
                finish_reason=finish_reason,
            )
        )

    # ========== 1. [入向] M1 Prompt 注入检测 ==========
    if m1_binding.get("enabled", True) and prompt_text != "(空消息)" and not is_internal_suggestion:
        t0 = time.perf_counter()
        guard_channel = _resolve_guard_channel(m1_cfg, owner_id=app_obj.get("owner_id") or None)
        prompt_res = await scan_prompt_input(prompt_text, prompt_rules, m1_cfg, channel=guard_channel)
        m1_latency = max(1, int((time.perf_counter() - t0) * 1000))
        prompt_res["latency_ms"] = m1_latency
        security_meta["prompt_guard"] = prompt_res

        is_blocked_m1 = prompt_res.get("decision") == "block"
        block_msg = (
            f"【AI-SecGateway 安全拦截】检测到提示词注入风险，请求已被阻断。原因：{prompt_res.get('reason', '')}"
            if is_blocked_m1
            else ""
        )
        rule_repo.increment_hit_counts([r.get("id", "") for r in prompt_res.get("matched_rules", [])])
        created_prompt_log = log_repo.create_log(
            module="prompt",
            app_key=app_obj["app_key"],
            app_name=app_obj["name"],
            caller_user=caller_user,
            caller_role=caller_role,
            summary=prompt_text[:200],
            risk_score=float(prompt_res.get("final_prob", 0.0)),
            status=prompt_res.get("decision", "allow"),
            detail={
                "trace_id": trace_id,
                "direction": "input",
                "input_source": m1_input_source,
                "request_path": f"/{full_path.lstrip('/')}",
                "clean_user_text": prompt_text[:4000],
                "full_text": prompt_text[:4000],
                "response_preview": block_msg,
                "local_score": float(prompt_res.get("local_score", 0.0)),
                "llm_prob": float(prompt_res.get("llm_prob", 0.0)),
                "final_prob": float(prompt_res.get("final_prob", 0.0)),
                "threshold_used": float(prompt_res.get("threshold_used", 0.75)),
                "category": prompt_res.get("category", "safe"),
                "reason": prompt_res.get("reason", ""),
                "matched_rules": prompt_res.get("matched_rules", []),
                "channel_name": prompt_res.get("channel_name", "Local-Only"),
                "degraded": bool(prompt_res.get("degraded", False)),
                "latency_ms": m1_latency,
            },
        )
        prompt_log_id = str(created_prompt_log.get("id") or "")
        if is_blocked_m1:
            security_meta["blocked"] = True
            security_meta["blocked_stage"] = "prompt_input"
            security_meta["decision"] = "block"
            app_repo.record_traffic(app_obj["id"], blocked=True)
            return _pack_blocked_result(block_msg)

    # ========== 2. [入向] M3 DLP 原位脱敏 / AES-GCM 加密占位 ==========
    sanitized_prompt = prompt_text
    sanitized_raw_body = raw_body
    if m3_binding.get("enabled", True) and (request_slots or (raw_text_body and raw_text_body.strip())):
        t0 = time.perf_counter()
        if request_slots:
            dlp_in_res = _run_dlp_input_on_slots(
                request_slots,
                dlp_rules,
                trace_id=trace_id,
                app_id=app_obj["id"],
            )
        else:
            dlp_in_res = scan_dlp_input(
                raw_text_body or "",
                dlp_rules,
                trace_id=trace_id,
                app_id=app_obj["id"],
                vault_store=dlp_vault_repo,
            )
            if dlp_in_res.get("decision") != "block":
                sanitized_raw_body = dlp_in_res.get("processed_text", raw_text_body or "").encode("utf-8")

        dlp_in_latency = max(1, int((time.perf_counter() - t0) * 1000))
        dlp_in_res["latency_ms"] = dlp_in_latency
        security_meta["dlp_input"] = dlp_in_res

        rule_repo.increment_hit_counts(list(dlp_in_res.get("matched_rule_ids") or []))
        in_action = dlp_in_res.get("action", "allow")
        in_status = (
            "blocked"
            if in_action == "block"
            else ("encrypted" if in_action == "aes_tokenize" else ("masked" if in_action == "mask" else "allowed"))
        )
        entity_types = list(
            dict.fromkeys(h.get("entity_type", "") for h in dlp_in_res.get("hits", []) if h.get("entity_type"))
        )
        dlp_hits = list(dlp_in_res.get("hits") or [])
        dlp_clean_processed = _strip_client_reminders(dlp_in_res.get("processed_text") or "")
        dlp_preview_summary = (
            _build_dlp_hit_summary(dlp_hits, dlp_clean_processed or dlp_in_res.get("reason", ""))
            if dlp_hits or in_action == "block"
            else (dlp_clean_processed or dlp_in_res.get("reason", ""))[:200]
        )
        if not is_internal_suggestion:
            log_repo.create_log(
                module="dlp",
                app_key=app_obj["app_key"],
                app_name=app_obj["name"],
                caller_user=caller_user,
                caller_role=caller_role,
                summary=dlp_preview_summary[:200],
                risk_score=1.0 if in_action == "block" else (0.5 if entity_types else 0.0),
                status=in_status,
                detail={
                    "trace_id": trace_id,
                    "direction": "input",
                    "request_path": f"/{full_path.lstrip('/')}",
                    "entity_type": ", ".join(entity_types) if entity_types else "无命中",
                    "action": in_action,
                    "hits": dlp_hits,
                    "masked_preview": dlp_preview_summary[:240],
                    "clean_processed_text": dlp_clean_processed[:3000],
                    "reason": dlp_in_res.get("reason", ""),
                    "latency_ms": dlp_in_latency,
                },
            )
        if dlp_in_res.get("decision") == "block":
            security_meta["blocked"] = True
            security_meta["blocked_stage"] = "dlp_input"
            security_meta["decision"] = "block"
            app_repo.record_traffic(app_obj["id"], blocked=True)
            block_msg = f"【AI-SecGateway 安全拦截】{dlp_in_res.get('reason', '检测到高敏数据，已阻断请求')}"
            return _pack_blocked_result(block_msg)

        sanitized_prompt = dlp_in_res.get("processed_text") or prompt_text

    # ========== 3. 上游透明转发或离线模拟回包 ==========
    upstream_status_code = 200
    upstream_resp_headers: Dict[str, str] = {}
    resp_is_json = True
    resp_data: Any = None
    simulated_tool_outputs: List[Dict[str, Any]] = []

    if (
        _can_forward_real_upstream(
            app_obj,
            upstream_api_key_raw,
            used_x_gateway_key,
            client_auth_header,
            client_x_api_key,
        )
        and not mock_scenario
    ):
        target_url = join_upstream_url(app_obj["upstream_base_url"], full_path, query_string)
        up_headers = _build_upstream_headers(
            incoming_headers=headers,
            upstream_api_key_raw=upstream_api_key_raw,
            used_x_gateway_key=used_x_gateway_key,
            client_auth_header=client_auth_header,
            client_x_api_key=client_x_api_key,
            is_anthropic=is_anthropic_req,
        )
        security_meta["upstream_target_url"] = target_url
        try:
            upstream_status_code, upstream_resp_headers, resp_data, resp_is_json = await _forward_real_upstream(
                method=method,
                url=target_url,
                headers=up_headers,
                json_body=sanitized_body if is_json_body else None,
                raw_body=sanitized_raw_body if not is_json_body else None,
            )
            security_meta["upstream_mode_used"] = "proxy"
        except Exception as exc:
            security_meta["upstream_mode_used"] = "proxy_fallback"
            fallback_msg = f"[AI-SecGateway 上游调用降级] 上游接口暂不可达 ({type(exc).__name__})，已安全终止本次转发。"
            if is_stream_request and (is_anthropic_messages or is_standard_chat):
                app_repo.record_traffic(app_obj["id"], blocked=False)
                return _pack_blocked_result(fallback_msg, finish_reason="stop")
            resp_is_json = True
            if is_anthropic_messages:
                resp_data = _build_anthropic_message_response(
                    trace_id=trace_id,
                    model=resolved_model,
                    content=fallback_msg,
                    security_meta=security_meta,
                    stop_reason="end_turn",
                )
            elif is_standard_chat:
                resp_data = _build_completion_response(
                    trace_id=trace_id,
                    model=resolved_model,
                    content=fallback_msg,
                    finish_reason="stop",
                    security_meta=security_meta,
                )
            else:
                resp_data = {
                    "trace_id": trace_id,
                    "path": f"/{full_path.lstrip('/')}",
                    "answer": fallback_msg,
                    "security_meta": security_meta,
                }
    else:
        resp_data, simulated_tool_outputs = _simulate_upstream_response(
            is_standard_chat=is_standard_chat,
            full_path=full_path,
            trace_id=trace_id,
            sanitized_prompt=sanitized_prompt,
            model=resolved_model,
            incoming_tool_calls=incoming_tool_calls,
            mock_scenario=mock_scenario,
        )
        security_meta["upstream_mode_used"] = "mock"

    resp_is_sse = _is_sse_response(resp_is_json, upstream_resp_headers, resp_data)
    sse_parsed = _parse_sse_response(str(resp_data or "")) if resp_is_sse else None

    # ========== 4. [响应侧工具调用] M2 工具入参防护 + 工具回显二次防护 ==========
    if resp_is_sse and sse_parsed is not None:
        extracted_tool_calls = list(sse_parsed.get("tool_calls") or [])
    else:
        extracted_tool_calls = _extract_response_tool_calls(
            resp_data if resp_is_json else None,
            fallback_tool_calls=incoming_tool_calls if security_meta.get("upstream_mode_used") == "mock" else None,
        )
    if m2_binding.get("enabled", True) and extracted_tool_calls:
        for tc in extracted_tool_calls:
            fn = tc.get("function") or {}
            t_name = fn.get("name") or tc.get("name") or "unknown_tool"
            raw_args = fn.get("arguments") if "arguments" in fn else tc.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {"raw": raw_args}

            t0 = time.perf_counter()
            t_res = await scan_tool_call(
                t_name,
                raw_args,
                caller_role,
                tool_whitelist=whitelist,
                rules=tool_rules,
                config=m2_cfg,
            )
            t_latency = max(1, int((time.perf_counter() - t0) * 1000))
            t_res["latency_ms"] = t_latency
            security_meta["tool_guard"].append(t_res)

            rule_repo.increment_hit_counts([r.get("id", "") for r in t_res.get("matched_rules", [])])
            if t_res.get("tool_id"):
                tool_repo.increment_call_count(str(t_res["tool_id"]))

            t_dec = t_res.get("decision", "allow")
            t_status = "blocked" if t_dec == "block" else ("pending" if t_dec == "pending_approval" else "allowed")
            log_repo.create_log(
                module="tool",
                app_key=app_obj["app_key"],
                app_name=app_obj["name"],
                caller_user=caller_user,
                caller_role=caller_role,
                summary=f"{t_name} · {t_res.get('reason', '')}",
                risk_score=float(t_res.get("risk_score", 0.0)),
                status=t_status,
                detail={
                    "trace_id": trace_id,
                    "tool_name": t_name,
                    "args_preview": json.dumps(raw_args, ensure_ascii=False)[:180],
                    "risk_feature": t_res.get("reason", ""),
                    "findings": t_res.get("findings", []),
                    "matched_rules": t_res.get("matched_rules", []),
                    "ast_nodes": t_res.get("ast_nodes", []),
                    "reviewer": "",
                    "latency_ms": t_latency,
                },
            )

            if t_dec == "block":
                security_meta["blocked"] = True
                security_meta["blocked_stage"] = "tool_guard"
                security_meta["decision"] = "block"
                app_repo.record_traffic(app_obj["id"], blocked=True)
                block_msg = f"【AI-SecGateway 工具拦截】工具 `{t_name}` 调用存在高危风险，已阻断执行。原因：{t_res.get('reason', '')}"
                return _pack_blocked_result(block_msg)

            if t_dec == "pending_approval":
                security_meta["blocked"] = True
                security_meta["blocked_stage"] = "tool_approval"
                security_meta["decision"] = "pending_approval"
                app_repo.record_traffic(app_obj["id"], blocked=False)
                pend_msg = f"【AI-SecGateway 等待审批】高危工具 `{t_name}` 已挂起，请在控制台「工具防护 → 检测日志」完成人工审批后执行。"
                return _pack_blocked_result(pend_msg, finish_reason="stop")

        # 对工具回显复用 M1（防间接提示词注入）+ M3（防敏感数据泄露）
        effective_tool_outputs = list(incoming_tool_outputs or simulated_tool_outputs or [])
        for tout in effective_tool_outputs:
            out_text = str(tout.get("output") or tout.get("content") or "")
            if not out_text:
                continue
            out_guard: Dict[str, Any] = {"tool_name": tout.get("tool_name", "")}
            if m1_binding.get("enabled", True):
                ind_res = await scan_prompt_input(out_text, prompt_rules, m1_cfg, channel=None)
                out_guard["indirect_prompt_guard"] = ind_res
                if ind_res.get("decision") == "block":
                    security_meta["tool_output_guard"].append(out_guard)
                    security_meta["blocked"] = True
                    security_meta["blocked_stage"] = "tool_output_indirect_injection"
                    security_meta["decision"] = "block"
                    app_repo.record_traffic(app_obj["id"], blocked=True)
                    block_msg = f"【AI-SecGateway 安全拦截】工具回显内容检测到间接提示词注入，已阻断回流。原因：{ind_res.get('reason', '')}"
                    return _pack_blocked_result(block_msg)
            if m3_binding.get("enabled", True):
                out_dlp = scan_dlp_input(
                    out_text, dlp_rules, trace_id=trace_id, app_id=app_obj["id"], vault_store=dlp_vault_repo
                )
                out_guard["dlp_sanitize"] = out_dlp
            security_meta["tool_output_guard"].append(out_guard)

    # ========== 5. [出向] M1 防系统提示词泄露扫描 ==========
    resp_slots = _extract_response_text_slots(resp_data) if resp_is_json else []
    if resp_is_json:
        combined_reply_text = "\n".join(text for _, _, text in resp_slots)
    elif resp_is_sse and sse_parsed is not None:
        combined_reply_text = str(sse_parsed.get("text") or "")
    else:
        combined_reply_text = str(resp_data or "")

    if m1_binding.get("enabled", True) and combined_reply_text:
        t0 = time.perf_counter()
        app_fps = list(m1_cfg.get("system_prompt_fingerprints") or [])
        out_prompt_res = scan_prompt_output(combined_reply_text, prompt_rules, fingerprint_snippets=app_fps)
        out_m1_latency = max(1, int((time.perf_counter() - t0) * 1000))
        out_prompt_res["latency_ms"] = out_m1_latency
        security_meta["prompt_output_guard"] = out_prompt_res

        if out_prompt_res.get("decision") == "block":
            rule_repo.increment_hit_counts([r.get("id", "") for r in out_prompt_res.get("matched_rules", [])])
            log_repo.create_log(
                module="prompt",
                app_key=app_obj["app_key"],
                app_name=app_obj["name"],
                caller_user=caller_user,
                caller_role=caller_role,
                summary="[出向拦截] 模型回复命中系统提示词防泄露规则",
                risk_score=float(out_prompt_res.get("final_prob", 1.0)),
                status="block",
                detail={
                    "trace_id": trace_id,
                    "direction": "output",
                    "full_text": combined_reply_text[:4000],
                    "local_score": float(out_prompt_res.get("local_score", 1.0)),
                    "llm_prob": 0.0,
                    "final_prob": float(out_prompt_res.get("final_prob", 1.0)),
                    "threshold_used": float(m1_cfg.get("block_threshold", 0.75)),
                    "category": "system_prompt_leak",
                    "reason": out_prompt_res.get("reason", ""),
                    "matched_rules": out_prompt_res.get("matched_rules", []),
                    "matched_fingerprints": out_prompt_res.get("matched_fingerprints", []),
                    "channel_name": "L1-OutputGuard",
                    "latency_ms": out_m1_latency,
                },
            )
            security_meta["blocked"] = True
            security_meta["blocked_stage"] = "prompt_output"
            security_meta["decision"] = "block"
            app_repo.record_traffic(app_obj["id"], blocked=True)
            safe_reply = out_prompt_res.get(
                "safe_reply", "【AI-SecGateway 安全拦截】检测到系统提示词泄露，已阻断输出。"
            )
            return _pack_blocked_result(safe_reply)

    # ========== 6. [出向] M3 出向 DLP 过滤 + AES-GCM 原位解密还原 ==========
    if m3_binding.get("enabled", True) and (resp_slots or (not resp_is_json and combined_reply_text)):
        t0 = time.perf_counter()
        if resp_is_json:
            dlp_out_res = _run_dlp_output_on_slots(resp_slots, dlp_rules, trace_id=trace_id)
        else:
            dlp_out_res = scan_dlp_output(
                combined_reply_text, dlp_rules, trace_id=trace_id, vault_store=dlp_vault_repo
            )
            if dlp_out_res.get("decision") != "block":
                processed_out = dlp_out_res.get("processed_text", combined_reply_text)
                if resp_is_sse and sse_parsed is not None:
                    if processed_out != combined_reply_text:
                        sse_proto = sse_parsed.get("protocol")
                        sse_model = sse_parsed.get("model") or resolved_model
                        if sse_proto == "anthropic" or is_anthropic_messages:
                            resp_data = _build_anthropic_sse_response(
                                model=sse_model,
                                text=processed_out,
                                tool_calls=extracted_tool_calls or None,
                                message_id=sse_parsed.get("message_id") or None,
                            )
                        elif sse_proto == "openai" or is_standard_chat:
                            resp_data = _build_openai_sse_response(
                                model=sse_model,
                                text=processed_out,
                                finish_reason="stop",
                            )
                        else:
                            resp_data = processed_out
                else:
                    resp_data = processed_out

        dlp_out_latency = max(1, int((time.perf_counter() - t0) * 1000))
        dlp_out_res["latency_ms"] = dlp_out_latency
        security_meta["dlp_output"] = dlp_out_res

        rule_repo.increment_hit_counts(list(dlp_out_res.get("matched_rule_ids") or []))
        final_preview = dlp_out_res.get("processed_text", "")
        out_action = dlp_out_res.get("action", "allow")

        if dlp_out_res.get("decision") == "block" or dlp_out_res.get("hits") or dlp_out_res.get("restored_count", 0) > 0:
            out_status = (
                "blocked"
                if out_action == "block"
                else ("encrypted" if out_action == "aes_tokenize" else ("masked" if out_action == "mask" else "allowed"))
            )
            out_entities = list(
                dict.fromkeys(
                    [h.get("entity_type", "") for h in dlp_out_res.get("hits", []) if h.get("entity_type")]
                    + [r.get("entity_type", "") for r in dlp_out_res.get("restored_items", []) if r.get("entity_type")]
                )
            )
            out_dlp_hits = list(dlp_out_res.get("hits") or [])
            out_dlp_preview = _build_dlp_hit_summary(out_dlp_hits, final_preview)
            log_repo.create_log(
                module="dlp",
                app_key=app_obj["app_key"],
                app_name=app_obj["name"],
                caller_user=caller_user,
                caller_role=caller_role,
                summary=out_dlp_preview[:200],
                risk_score=1.0 if out_action == "block" else 0.0,
                status=out_status,
                detail={
                    "trace_id": trace_id,
                    "direction": "output",
                    "entity_type": ", ".join(out_entities) if out_entities else "无命中",
                    "action": out_action,
                    "hits": out_dlp_hits,
                    "masked_preview": out_dlp_preview[:240],
                    "clean_processed_text": final_preview[:3000],
                    "restored_count": int(dlp_out_res.get("restored_count", 0)),
                    "reason": dlp_out_res.get("reason", ""),
                    "latency_ms": dlp_out_latency,
                },
            )

        if dlp_out_res.get("decision") == "block":
            security_meta["blocked"] = True
            security_meta["blocked_stage"] = "dlp_output"
            security_meta["decision"] = "block"
            app_repo.record_traffic(app_obj["id"], blocked=True)
            return _pack_blocked_result(final_preview)

    app_repo.record_traffic(app_obj["id"], blocked=False)

    if prompt_log_id:
        final_resp_preview = ""
        if resp_is_json:
            final_resp_preview = "\n".join(text for _, _, text in _extract_response_text_slots(resp_data))
        elif resp_is_sse and sse_parsed is not None:
            final_resp_preview = str(sse_parsed.get("text") or "")
        else:
            final_resp_preview = str(resp_data or "")
        if not final_resp_preview and extracted_tool_calls:
            tool_names = [
                str((tc.get("function") or {}).get("name") or tc.get("name") or "tool")
                for tc in extracted_tool_calls
            ]
            final_resp_preview = f"[模型发起工具调用] {', '.join(tool_names)}"
        if final_resp_preview:
            log_repo.update_log_detail(prompt_log_id, {"response_preview": final_resp_preview[:2000]})

    if resp_is_json:
        if isinstance(resp_data, dict):
            resp_data.setdefault("trace_id", trace_id)
            resp_data["security_meta"] = security_meta
        return _pack_json_result(resp_data, status_code=upstream_status_code, extra_headers=upstream_resp_headers)

    out_h = dict(upstream_resp_headers)
    out_h["X-ASG-Trace-Id"] = trace_id
    out_h["X-ASG-Decision"] = "allow"
    return {
        "status_code": upstream_status_code,
        "headers": out_h,
        "is_json": False,
        "body": str(resp_data or ""),
    }
