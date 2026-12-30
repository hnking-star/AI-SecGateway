"""
模块三：双向敏感数据脱敏（DLP）+ AES-256-GCM 可逆加密占位与还原引擎
- 加密底座：cryptography.hazmat.primitives.ciphers.aead.AESGCM，密钥由 core/config.py MASTER_KEY 经 SHA-256 派生 32 字节
- 入向 scan_dlp_input：执行 mask / aes_tokenize / block，将密文持久化到 dlp_vault，替换为确定性占位符 <<ENC_{ENTITY}_{short_id}>>
- 出向 scan_dlp_output：执行出向敏感信息脱敏/阻断 + 从 dlp_vault 读取本 trace_id 密文并 AES-GCM 解密还原占位符
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from typing import Any, Dict, List, Optional, Protocol, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.config import settings

PLACEHOLDER_RE = re.compile(r"<<ENC_[A-Z0-9_]+_[0-9A-F]{8}>>")


class VaultStore(Protocol):
    def save_entry(
        self,
        *,
        trace_id: str,
        app_id: str,
        placeholder: str,
        entity_type: str,
        nonce_b64: str,
        ciphertext_b64: str,
    ) -> Dict[str, Any]: ...

    def list_by_trace_id(self, trace_id: str) -> List[Dict[str, Any]]: ...


class InMemoryVaultStore:
    """轻量内存 Vault 实现，便于 modules/dlp_scanner.py 脱离数据库独立单元测试。"""

    def __init__(self) -> None:
        self._by_trace: Dict[str, Dict[str, Dict[str, Any]]] = {}

    def save_entry(
        self,
        *,
        trace_id: str,
        app_id: str,
        placeholder: str,
        entity_type: str,
        nonce_b64: str,
        ciphertext_b64: str,
    ) -> Dict[str, Any]:
        entry = {
            "trace_id": trace_id,
            "app_id": app_id,
            "placeholder": placeholder,
            "entity_type": entity_type,
            "nonce_b64": nonce_b64,
            "ciphertext_b64": ciphertext_b64,
        }
        self._by_trace.setdefault(trace_id, {})[placeholder] = entry
        return entry

    def list_by_trace_id(self, trace_id: str) -> List[Dict[str, Any]]:
        return list(self._by_trace.get(trace_id, {}).values())


def _get_vault(vault_store: Optional[VaultStore]) -> VaultStore:
    if vault_store is not None:
        return vault_store
    from repositories import dlp_vault_repo

    return dlp_vault_repo


def derive_aes_key(master_key: Optional[str] = None) -> bytes:
    raw = master_key if master_key is not None else settings.master_key
    return hashlib.sha256(raw.encode("utf-8")).digest()


def encrypt_aes_gcm(
    plaintext: str,
    *,
    aad: Optional[bytes] = None,
    master_key: Optional[str] = None,
) -> Tuple[str, str]:
    key = derive_aes_key(master_key)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return base64.b64encode(nonce).decode("ascii"), base64.b64encode(ct).decode("ascii")


def decrypt_aes_gcm(
    nonce_b64: str,
    ciphertext_b64: str,
    *,
    aad: Optional[bytes] = None,
    master_key: Optional[str] = None,
) -> str:
    key = derive_aes_key(master_key)
    nonce = base64.b64decode(nonce_b64.encode("ascii"))
    ct = base64.b64decode(ciphertext_b64.encode("ascii"))
    pt = AESGCM(key).decrypt(nonce, ct, aad)
    return pt.decode("utf-8")


def make_placeholder(trace_id: str, entity_type: str, original: str) -> str:
    entity_norm = re.sub(r"[^A-Za-z0-9]+", "_", str(entity_type or "DATA")).strip("_").upper() or "DATA"
    short_id = hashlib.sha256(f"{trace_id}:{entity_norm}:{original}".encode("utf-8")).hexdigest()[:8].upper()
    return f"<<ENC_{entity_norm}_{short_id}>>"


def mask_sensitive_value(value: str, entity_type: str = "custom") -> str:
    s = str(value)
    et = str(entity_type or "custom").lower()
    if et == "phone" and len(s) == 11:
        return f"{s[:3]}****{s[-4:]}"
    if et == "id_card" and len(s) >= 15:
        return f"{s[:4]}{'*' * (len(s) - 8)}{s[-4:]}"
    if et == "bank_card" and len(s) >= 12:
        return f"{s[:4]}********{s[-4:]}"
    if et == "api_key":
        if len(s) > 8:
            return f"{s[:5]}****{s[-3:]}"
        return f"{s[:2]}****"
    if et == "email" and "@" in s:
        local, domain = s.split("@", 1)
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{domain}"
    if len(s) >= 8:
        return f"{s[:2]}****{s[-2:]}"
    if len(s) >= 4:
        return f"{s[:1]}***{s[-1:]}"
    return "****"


def _protected_spans(text: str) -> List[Tuple[int, int]]:
    return [m.span() for m in PLACEHOLDER_RE.finditer(text)]


def _overlaps_protected(span: Tuple[int, int], protected: List[Tuple[int, int]]) -> bool:
    s, e = span
    return any(not (e <= ps or s >= pe) for ps, pe in protected)


def scan_dlp_input(
    text: str,
    rules: List[Dict[str, Any]],
    trace_id: str,
    app_id: str = "",
    *,
    vault_store: Optional[VaultStore] = None,
    master_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    入向 DLP 扫描：
    - 仅执行当前客户 direction in ('input', 'both') 且 enabled=1 的规则
    - action='mask'：保留前后缀掩码打码
    - action='aes_tokenize'：AES-256-GCM 加密写入 dlp_vault，替换为 <<ENC_{ENTITY}_{short_id}>>
    - action='block'：命中即直接阻断请求
    """
    content = str(text or "")
    vault = _get_vault(vault_store)

    active_rules = [
        r
        for r in (rules or [])
        if r.get("enabled", True) and str(r.get("direction") or "both").lower() in ("input", "both")
    ]
    # 优先检测 block 规则，再检测 aes_tokenize，最后 mask；同动作内按实体特异度排序（id_card/phone 优先于宽泛的 bank_card）
    action_order = {"block": 0, "aes_tokenize": 1, "mask": 2}
    entity_order = {"api_key": 0, "id_card": 1, "phone": 2, "email": 3, "bank_card": 4, "internal_ip": 5, "custom": 6}
    active_rules.sort(
        key=lambda r: (
            action_order.get(str(r.get("action") or "mask"), 9),
            entity_order.get(str(r.get("entity_type") or "custom"), 9),
        )
    )

    processed = content
    hits: List[Dict[str, Any]] = []
    matched_rule_ids: List[str] = []
    vault_entries_count = 0
    saved_placeholders: set[str] = set()
    blocked = False
    actions_taken: List[str] = []

    for rule in active_rules:
        pattern = str(rule.get("pattern") or "").strip()
        if not pattern:
            continue
        entity_type = str(rule.get("entity_type") or "custom")
        action = str(rule.get("action") or "mask").lower()
        rule_id = str(rule.get("id") or "")
        rule_name = str(rule.get("name") or entity_type)

        try:
            compiled = re.compile(pattern)
        except re.error:
            continue

        protected = _protected_spans(processed)
        matches = [m for m in compiled.finditer(processed) if not _overlaps_protected(m.span(), protected)]
        if not matches:
            continue

        matched_rule_ids.append(rule_id)

        if action == "block":
            blocked = True
            actions_taken.append("block")
            for m in matches:
                orig = m.group(0)
                preview = mask_sensitive_value(orig, entity_type)
                hits.append(
                    {
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "entity_type": entity_type,
                        "entityType": entity_type,
                        "action": "block",
                        "original": preview,
                        "replacement": "[BLOCKED]",
                    }
                )
            continue

        # 从后往前替换，避免索引偏移
        pieces: List[str] = []
        last_idx = 0
        for m in matches:
            orig = m.group(0)
            pieces.append(processed[last_idx : m.start()])
            if action == "aes_tokenize":
                placeholder = make_placeholder(trace_id, entity_type, orig)
                if placeholder not in saved_placeholders:
                    aad = f"{trace_id}:{placeholder}".encode("utf-8")
                    nonce_b64, ciphertext_b64 = encrypt_aes_gcm(orig, aad=aad, master_key=master_key)
                    vault.save_entry(
                        trace_id=trace_id,
                        app_id=app_id,
                        placeholder=placeholder,
                        entity_type=entity_type,
                        nonce_b64=nonce_b64,
                        ciphertext_b64=ciphertext_b64,
                    )
                    saved_placeholders.add(placeholder)
                    vault_entries_count += 1
                replacement = placeholder
                actions_taken.append("aes_tokenize")
            else:
                replacement = mask_sensitive_value(orig, entity_type)
                actions_taken.append("mask")

            pieces.append(replacement)
            last_idx = m.end()
            hits.append(
                {
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "entity_type": entity_type,
                    "entityType": entity_type,
                    "action": action,
                    "original": mask_sensitive_value(orig, entity_type),
                    "replacement": replacement,
                    "placeholder": replacement if action == "aes_tokenize" else "",
                }
            )
        pieces.append(processed[last_idx:])
        processed = "".join(pieces)

    if blocked:
        entity_names = "、".join(dict.fromkeys(h["entity_type"] for h in hits if h["action"] == "block"))
        return {
            "direction": "input",
            "trace_id": trace_id,
            "processed_text": "",
            "decision": "block",
            "action": "block",
            "hits": hits,
            "matched_rule_ids": matched_rule_ids,
            "vault_entries_count": vault_entries_count,
            "reason": f"检测到高敏数据（{entity_names}），命中阻断策略，已拒绝发送至上游模型",
        }

    if "aes_tokenize" in actions_taken:
        primary_action = "aes_tokenize"
    elif "mask" in actions_taken:
        primary_action = "mask"
    else:
        primary_action = "allow"

    if hits:
        reason = f"入向 DLP 命中 {len(hits)} 处敏感数据，已执行脱敏/AES-GCM 加密保护（入库 {vault_entries_count} 条密文映射）"
    else:
        reason = "入向 DLP 检测通过，未发现敏感数据"

    return {
        "direction": "input",
        "trace_id": trace_id,
        "processed_text": processed,
        "decision": "allow",
        "action": primary_action,
        "hits": hits,
        "matched_rule_ids": matched_rule_ids,
        "vault_entries_count": vault_entries_count,
        "reason": reason,
    }


def scan_dlp_output(
    text: str,
    rules: List[Dict[str, Any]],
    trace_id: str,
    *,
    vault_store: Optional[VaultStore] = None,
    master_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    出向 DLP 扫描与占位符还原：
    1. 对模型输出跑 direction in ('output', 'both') 且 enabled=1 的规则，拦截/打码模型意外吐出的敏感信息
    2. 从 dlp_vault 查找本 trace_id 记录，将回复中的 <<ENC_...>> 占位符通过 AES-256-GCM 解密还原为明文
    """
    content = str(text or "")
    vault = _get_vault(vault_store)

    active_rules = [
        r
        for r in (rules or [])
        if r.get("enabled", True) and str(r.get("direction") or "both").lower() in ("output", "both")
    ]
    action_order = {"block": 0, "mask": 1, "aes_tokenize": 2}
    entity_order = {"api_key": 0, "id_card": 1, "phone": 2, "email": 3, "bank_card": 4, "internal_ip": 5, "custom": 6}
    active_rules.sort(
        key=lambda r: (
            action_order.get(str(r.get("action") or "mask"), 9),
            entity_order.get(str(r.get("entity_type") or "custom"), 9),
        )
    )

    processed = content
    hits: List[Dict[str, Any]] = []
    matched_rule_ids: List[str] = []
    blocked = False
    masked_any = False

    # Step 1: 过滤模型输出中意外泄露的明文敏感数据（跳过受保护的 <<ENC_...>> 占位符）
    for rule in active_rules:
        pattern = str(rule.get("pattern") or "").strip()
        if not pattern:
            continue
        entity_type = str(rule.get("entity_type") or "custom")
        action = str(rule.get("action") or "mask").lower()
        rule_id = str(rule.get("id") or "")
        rule_name = str(rule.get("name") or entity_type)

        try:
            compiled = re.compile(pattern)
        except re.error:
            continue

        protected = _protected_spans(processed)
        matches = [m for m in compiled.finditer(processed) if not _overlaps_protected(m.span(), protected)]
        if not matches:
            continue

        matched_rule_ids.append(rule_id)

        if action == "block":
            blocked = True
            for m in matches:
                orig = m.group(0)
                hits.append(
                    {
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "entity_type": entity_type,
                        "entityType": entity_type,
                        "action": "block",
                        "original": mask_sensitive_value(orig, entity_type),
                        "replacement": "[BLOCKED]",
                    }
                )
            continue

        # 出向命中明文敏感信息时执行掩码脱敏
        pieces: List[str] = []
        last_idx = 0
        for m in matches:
            orig = m.group(0)
            pieces.append(processed[last_idx : m.start()])
            replacement = mask_sensitive_value(orig, entity_type)
            pieces.append(replacement)
            last_idx = m.end()
            masked_any = True
            hits.append(
                {
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "entity_type": entity_type,
                    "entityType": entity_type,
                    "action": "mask",
                    "original": replacement,
                    "replacement": replacement,
                }
            )
        pieces.append(processed[last_idx:])
        processed = "".join(pieces)

    if blocked:
        entity_names = "、".join(dict.fromkeys(h["entity_type"] for h in hits if h["action"] == "block"))
        return {
            "direction": "output",
            "trace_id": trace_id,
            "processed_text": "【AI-SecGateway 安全拦截】检测到模型输出包含高敏凭据/敏感信息，已自动阻断输出。",
            "decision": "block",
            "action": "block",
            "hits": hits,
            "matched_rule_ids": matched_rule_ids,
            "restored_count": 0,
            "restored_items": [],
            "reason": f"出向 DLP 检测到模型吐出高敏数据（{entity_names}），已阻断输出",
        }

    # Step 2: 从 dlp_vault 查找本 trace_id 的加密映射并 AES-GCM 解密还原
    restored_count = 0
    restored_items: List[Dict[str, Any]] = []
    if trace_id and "<<ENC_" in processed:
        entries = vault.list_by_trace_id(trace_id)
        for entry in entries:
            placeholder = entry["placeholder"]
            if placeholder in processed:
                aad = f"{trace_id}:{placeholder}".encode("utf-8")
                try:
                    plaintext = decrypt_aes_gcm(
                        entry["nonce_b64"],
                        entry["ciphertext_b64"],
                        aad=aad,
                        master_key=master_key,
                    )
                    occurrences = processed.count(placeholder)
                    processed = processed.replace(placeholder, plaintext)
                    restored_count += occurrences
                    restored_items.append(
                        {
                            "placeholder": placeholder,
                            "entity_type": entry["entity_type"],
                            "occurrences": occurrences,
                            "restored_preview": mask_sensitive_value(plaintext, entry["entity_type"]),
                        }
                    )
                except Exception:
                    # 密文损坏或密钥不匹配时保留占位符，不崩请求
                    continue

    if masked_any and restored_count > 0:
        primary_action = "mask"
        reason = f"出向 DLP 已脱敏 {len(hits)} 处泄露敏感信息，并 AES-GCM 解密还原 {restored_count} 处加密占位符"
    elif restored_count > 0:
        primary_action = "aes_tokenize"
        reason = f"已从 dlp_vault 通过 AES-GCM 解密还原 {restored_count} 处加密占位符"
    elif masked_any:
        primary_action = "mask"
        reason = f"出向 DLP 检测到模型输出含 {len(hits)} 处敏感信息，已自动掩码脱敏"
    else:
        primary_action = "allow"
        reason = "出向 DLP 检测通过，无需脱敏或还原"

    return {
        "direction": "output",
        "trace_id": trace_id,
        "processed_text": processed,
        "decision": "allow",
        "action": primary_action,
        "hits": hits,
        "matched_rule_ids": matched_rule_ids,
        "restored_count": restored_count,
        "restored_items": restored_items,
        "reason": reason,
    }


async def scan_dlp(text: str, direction: str = "input", *, rules: Optional[List[Dict[str, Any]]] = None, trace_id: str = "default") -> dict:
    """向后兼容入口。"""
    if direction == "output":
        return scan_dlp_output(text, rules or [], trace_id=trace_id)
    return scan_dlp_input(text, rules or [], trace_id=trace_id)
