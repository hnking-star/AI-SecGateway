"""
模块三：输出隐形数字水印溯源与不可篡改审计日志模块 (audit_watermark.py)
核心功能：
1. 基于零宽字符（Zero-Width Characters）的模型输出文本隐形数字水印嵌入与泄密溯源提取（含校验和）
2. 基于 SHA-256 哈希链（Hash Chain）的防篡改安全审计日志记录与全链完整性校验
3. 网关安全态势统计与篡改模拟演示接口
"""

import datetime
import zlib
from hashlib import sha256
from typing import Dict, Optional

from database import get_conn

# 零宽字符编码映射：人眼完全不可见，但复制粘贴文本时完整保留
ZW_ZERO = "\u200b"   # Zero-Width Space -> bit 0
ZW_ONE = "\u200c"    # Zero-Width Non-Joiner -> bit 1
ZW_BOUND = "\u200d"  # Zero-Width Joiner -> 水印帧起止定界符


def _bytes_to_zw(data: bytes) -> str:
    bits = "".join(f"{b:08b}" for b in data)
    return ZW_BOUND + "".join(ZW_ONE if bit == "1" else ZW_ZERO for bit in bits) + ZW_BOUND


def _zw_to_bytes(zw_payload: str) -> Optional[bytes]:
    bits = []
    for ch in zw_payload:
        if ch == ZW_ZERO:
            bits.append("0")
        elif ch == ZW_ONE:
            bits.append("1")
    if not bits or len(bits) % 8 != 0:
        return None
    bit_str = "".join(bits)
    return bytes(int(bit_str[i : i + 8], 2) for i in range(0, len(bit_str), 8))


def embed_watermark(text: str, username: str, timestamp: Optional[str] = None) -> str:
    """
    在模型输出文本中嵌入隐形溯源水印：
    载荷格式: username|YYYYMMDD-HHMMSS|crc16_hex
    """
    if not text:
        return text
    ts = timestamp or datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    core = f"{username}|{ts}"
    crc = f"{zlib.crc32(core.encode('utf-8')) & 0xFFFF:04x}"
    payload = f"{core}|{crc}".encode("utf-8")
    zw = _bytes_to_zw(payload)

    # 嵌入在首字符之后，既不影响句子视觉展示，也不易在末尾修剪时丢失
    if len(text) >= 2:
        return text[0] + zw + text[1:]
    return text + zw


def extract_watermark(text: str) -> Dict:
    """从疑似外泄的 AI 文本中提取并校验隐形数字水印。"""
    if not text or ZW_BOUND not in text:
        return {"found": False, "valid": False, "message": "未检测到零宽隐形水印标记"}

    parts = text.split(ZW_BOUND)
    for candidate in parts[1:-1]:
        if not candidate or any(c not in (ZW_ZERO, ZW_ONE) for c in candidate):
            continue
        raw = _zw_to_bytes(candidate)
        if not raw:
            continue
        try:
            decoded = raw.decode("utf-8")
            segs = decoded.split("|")
            if len(segs) != 3:
                continue
            username, ts, crc_hex = segs
            expected_crc = f"{zlib.crc32(f'{username}|{ts}'.encode('utf-8')) & 0xFFFF:04x}"
            if crc_hex == expected_crc:
                return {
                    "found": True,
                    "valid": True,
                    "username": username,
                    "timestamp": ts,
                    "checksum": crc_hex,
                    "bit_length": len(candidate),
                    "message": "水印提取成功且 CRC 完整性校验通过",
                }
        except Exception:
            continue

    return {"found": True, "valid": False, "message": "检测到残缺零宽字符，但水印校验未通过"}


def _compute_log_hash(
    prev_hash: str,
    created_at: str,
    username: str,
    role: str,
    module: str,
    event_type: str,
    decision: str,
    detail: str,
) -> str:
    raw = f"{prev_hash}|{created_at}|{username}|{role}|{module}|{event_type}|{decision}|{detail}"
    return sha256(raw.encode("utf-8")).hexdigest()


def append_audit_log(
    username: str,
    role: str,
    module: str,
    event_type: str,
    decision: str,
    detail: str,
) -> Dict:
    """向审计日志表追加一条带链式 SHA-256 哈希的记录。"""
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_conn() as conn:
        last = conn.execute("SELECT curr_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = last["curr_hash"] if last else "0" * 64
        curr_hash = _compute_log_hash(prev_hash, now, username, role, module, event_type, decision, detail)
        cur = conn.execute(
            """
            INSERT INTO audit_logs
            (created_at, username, role, module, event_type, decision, detail, prev_hash, curr_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now, username, role, module, event_type, decision, detail, prev_hash, curr_hash),
        )
        return {"id": cur.lastrowid, "curr_hash": curr_hash}


def verify_audit_chain() -> Dict:
    """逐条重算并验证整条审计日志哈希链是否被篡改或断链。"""
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()

    expected_prev = "0" * 64
    for row in rows:
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "total_checked": len(rows),
                "tampered_id": row["id"],
                "reason": f"日志 #{row['id']} 的前向哈希断链（疑似中间记录被删除）",
            }
        recalc = _compute_log_hash(
            row["prev_hash"],
            row["created_at"],
            row["username"],
            row["role"],
            row["module"],
            row["event_type"],
            row["decision"],
            row["detail"],
        )
        if recalc != row["curr_hash"]:
            return {
                "valid": False,
                "total_checked": len(rows),
                "tampered_id": row["id"],
                "reason": f"日志 #{row['id']} 内容已被非法篡改（重算哈希 {recalc[:12]}... != 存储哈希 {row['curr_hash'][:12]}...）",
            }
        expected_prev = row["curr_hash"]

    return {
        "valid": True,
        "total_checked": len(rows),
        "tampered_id": None,
        "reason": f"全链 {len(rows)} 条审计日志 SHA-256 哈希校验完整无篡改",
    }


def list_audit_logs(limit: int = 40) -> list:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def get_dashboard_stats() -> Dict:
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        blocked = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE decision = 'block'").fetchone()[0]
        masked = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE event_type = 'sensitive_mask'").fetchone()[0]
        pending = conn.execute("SELECT COUNT(*) FROM approvals WHERE status = 'pending'").fetchone()[0]
        by_module = conn.execute(
            "SELECT module, COUNT(*) as cnt FROM audit_logs GROUP BY module"
        ).fetchall()
    chain = verify_audit_chain()
    return {
        "total_events": total,
        "blocked_attacks": blocked,
        "masked_events": masked,
        "pending_approvals": pending,
        "by_module": {r["module"]: r["cnt"] for r in by_module},
        "chain_integrity": chain,
    }


def simulate_tamper_latest_log() -> Dict:
    """答辩演示辅助：故意修改最新一条日志的 detail 字段而不更新哈希，用于现场演示篡改告警。"""
    with get_conn() as conn:
        row = conn.execute("SELECT id, detail FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            return {"ok": False, "message": "当前暂无日志可供演示"}
        if "[TAMPERED]" not in row["detail"]:
            conn.execute(
                "UPDATE audit_logs SET detail = ? WHERE id = ?",
                (row["detail"] + " [TAMPERED]", row["id"]),
            )
        return {"ok": True, "tampered_id": row["id"]}


def repair_demo_tamper() -> Dict:
    """答辩演示辅助：还原被演示篡改的 `[TAMPERED]` 标记，使哈希链恢复正常。"""
    with get_conn() as conn:
        rows = conn.execute("SELECT id, detail FROM audit_logs WHERE detail LIKE '% [TAMPERED]%'").fetchall()
        for r in rows:
            clean = r["detail"].replace(" [TAMPERED]", "")
            conn.execute("UPDATE audit_logs SET detail = ? WHERE id = ?", (clean, r["id"]))
    return {"ok": True, "restored": len(rows)}
