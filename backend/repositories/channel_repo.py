"""三方检测模型渠道数据访问层（纯 SQLite DAO，无 Web 框架依赖）。"""

import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from core.database import gen_id, get_conn, now_str

_SELECT_JOIN = """
    SELECT c.*, u.username AS owner_username, u.display_name AS owner_display_name
    FROM guard_channels c
    LEFT JOIN users u ON c.owner_id = u.id
"""


def _row_to_channel(row: sqlite3.Row, include_secret: bool = False) -> Dict[str, Any]:
    keys = row.keys()
    owner_id = (row["owner_id"] or "") if "owner_id" in keys else ""
    owner_username = (row["owner_username"] or "") if "owner_username" in keys else ""
    owner_display = (row["owner_display_name"] or "") if "owner_display_name" in keys else ""
    data = {
        "id": row["id"],
        "owner_id": owner_id,
        "owner_username": owner_username,
        "owner": owner_display or owner_username or "平台默认",
        "is_global": not bool(owner_id),
        "name": row["name"],
        "provider": row["provider"],
        "base_url": row["base_url"],
        "api_key_masked": row["api_key_masked"],
        "model_name": row["model_name"],
        "priority": int(row["priority"]),
        "timeout_ms": int(row["timeout_ms"]),
        "enabled": bool(row["enabled"]),
        "health_status": row["health_status"],
        "last_latency_ms": int(row["last_latency_ms"]),
        "last_tested_at": row["last_tested_at"],
        "description": row["description"],
        "system_prompt": (row["system_prompt"] or "") if "system_prompt" in keys else "",
    }
    if include_secret:
        data["api_key"] = row["api_key_raw"] if "api_key_raw" in keys else ""
    return data


def list_channels(
    provider: str = "",
    enabled: Optional[bool] = None,
    owner_id: Optional[str] = None,
    include_global: bool = True,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[Dict[str, Any]], int]:
    where = "WHERE 1=1"
    params: List[Any] = []
    if owner_id is not None:
        if include_global:
            where += " AND (c.owner_id = ? OR c.owner_id IS NULL)"
        else:
            where += " AND c.owner_id = ?"
        params.append(owner_id)
    if provider and provider != "all":
        where += " AND c.provider = ?"
        params.append(provider)
    if enabled is not None:
        where += " AND c.enabled = ?"
        params.append(1 if enabled else 0)

    offset = max(0, (page - 1) * page_size)
    order_sql = (
        "ORDER BY CASE WHEN c.owner_id IS NULL THEN 1 ELSE 0 END ASC, c.priority ASC, c.created_at ASC"
        if owner_id is not None
        else "ORDER BY CASE WHEN c.owner_id IS NULL THEN 0 ELSE 1 END ASC, c.priority ASC, c.created_at ASC"
    )
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM guard_channels c {where}", params).fetchone()[0]
        rows = conn.execute(
            f"{_SELECT_JOIN} {where} {order_sql} LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
    return [_row_to_channel(r) for r in rows], int(total)


def get_by_id(channel_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(f"{_SELECT_JOIN} WHERE c.id = ?", (channel_id,)).fetchone()
        return _row_to_channel(row) if row else None


def get_by_id_with_secret(channel_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(f"{_SELECT_JOIN} WHERE c.id = ?", (channel_id,)).fetchone()
        return _row_to_channel(row, include_secret=True) if row else None


def list_enabled_with_secrets(owner_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """启用渠道列表；传入 owner_id 时优先返回客户私有启用模型，再回落平台默认模型。"""
    with get_conn() as conn:
        if owner_id:
            rows = conn.execute(
                f"""
                {_SELECT_JOIN}
                WHERE c.enabled = 1 AND (c.owner_id = ? OR c.owner_id IS NULL)
                ORDER BY CASE WHEN c.owner_id = ? THEN 0 ELSE 1 END ASC, c.priority ASC, c.created_at ASC
                """,
                (owner_id, owner_id),
            ).fetchall()
        else:
            rows = conn.execute(
                f"""
                {_SELECT_JOIN}
                WHERE c.enabled = 1 AND c.owner_id IS NULL
                ORDER BY c.priority ASC, c.created_at ASC
                """
            ).fetchall()
    return [_row_to_channel(r, include_secret=True) for r in rows]


def create_channel(
    *,
    owner_id: Optional[str] = None,
    name: str,
    provider: str,
    base_url: str,
    api_key_masked: str,
    api_key_raw: str = "",
    model_name: str,
    priority: int,
    timeout_ms: int,
    enabled: bool,
    description: str,
    system_prompt: str = "",
) -> Dict[str, Any]:
    cid = gen_id("ch")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO guard_channels (id, owner_id, name, provider, base_url, api_key_masked, api_key_raw, model_name, priority, timeout_ms, enabled, health_status, last_latency_ms, last_tested_at, description, system_prompt, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'healthy', 130, ?, ?, ?, ?)
            """,
            (
                cid,
                owner_id,
                name,
                provider,
                base_url,
                api_key_masked,
                api_key_raw,
                model_name,
                priority,
                timeout_ms,
                1 if enabled else 0,
                ts,
                description,
                system_prompt,
                ts,
            ),
        )
        row = conn.execute(f"{_SELECT_JOIN} WHERE c.id = ?", (cid,)).fetchone()
        return _row_to_channel(row)


def update_channel(
    channel_id: str,
    *,
    name: Optional[str] = None,
    provider: Optional[str] = None,
    base_url: Optional[str] = None,
    api_key_masked: Optional[str] = None,
    api_key_raw: Optional[str] = None,
    model_name: Optional[str] = None,
    priority: Optional[int] = None,
    timeout_ms: Optional[int] = None,
    enabled: Optional[bool] = None,
    description: Optional[str] = None,
    system_prompt: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        if not row:
            return None
        existing_sp = row["system_prompt"] if "system_prompt" in row.keys() else ""
        conn.execute(
            """
            UPDATE guard_channels
            SET name = ?, provider = ?, base_url = ?, api_key_masked = ?, api_key_raw = ?, model_name = ?,
                priority = ?, timeout_ms = ?, enabled = ?, description = ?, system_prompt = ?
            WHERE id = ?
            """,
            (
                name if name is not None else row["name"],
                provider if provider is not None else row["provider"],
                base_url if base_url is not None else row["base_url"],
                api_key_masked if api_key_masked is not None else row["api_key_masked"],
                api_key_raw if api_key_raw is not None else row["api_key_raw"],
                model_name if model_name is not None else row["model_name"],
                priority if priority is not None else row["priority"],
                timeout_ms if timeout_ms is not None else row["timeout_ms"],
                int(enabled) if enabled is not None else row["enabled"],
                description if description is not None else row["description"],
                system_prompt if system_prompt is not None else existing_sp,
                channel_id,
            ),
        )
        updated = conn.execute(f"{_SELECT_JOIN} WHERE c.id = ?", (channel_id,)).fetchone()
        return _row_to_channel(updated)


def set_enabled(channel_id: str, enabled: Optional[bool]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        if not row:
            return None
        next_val = (1 if enabled else 0) if enabled is not None else (0 if row["enabled"] else 1)
        conn.execute("UPDATE guard_channels SET enabled = ? WHERE id = ?", (next_val, channel_id))
        updated = conn.execute(f"{_SELECT_JOIN} WHERE c.id = ?", (channel_id,)).fetchone()
        return _row_to_channel(updated)


def swap_priority(channel_id: str, direction: str, scope_owner_id: Optional[str] = None) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        if scope_owner_id:
            rows = conn.execute(
                "SELECT * FROM guard_channels WHERE owner_id = ? ORDER BY priority ASC, created_at ASC",
                (scope_owner_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM guard_channels WHERE owner_id IS NULL ORDER BY priority ASC, created_at ASC"
            ).fetchall()
        idx = next((i for i, r in enumerate(rows) if r["id"] == channel_id), -1)
        swap_idx = idx - 1 if direction == "up" else idx + 1
        if idx >= 0 and 0 <= swap_idx < len(rows):
            p1, p2 = rows[idx]["priority"], rows[swap_idx]["priority"]
            if p1 == p2:
                p1, p2 = idx + 1, swap_idx + 1
            conn.execute("UPDATE guard_channels SET priority = ? WHERE id = ?", (p2, rows[idx]["id"]))
            conn.execute("UPDATE guard_channels SET priority = ? WHERE id = ?", (p1, rows[swap_idx]["id"]))
        if scope_owner_id:
            final_rows = conn.execute(
                f"{_SELECT_JOIN} WHERE c.owner_id = ? OR c.owner_id IS NULL ORDER BY CASE WHEN c.owner_id IS NULL THEN 1 ELSE 0 END ASC, c.priority ASC, c.created_at ASC",
                (scope_owner_id,),
            ).fetchall()
        else:
            final_rows = conn.execute(
                f"{_SELECT_JOIN} ORDER BY CASE WHEN c.owner_id IS NULL THEN 0 ELSE 1 END ASC, c.priority ASC, c.created_at ASC"
            ).fetchall()
        return [_row_to_channel(r) for r in final_rows]


def record_probe(channel_id: str, latency_ms: int, health_status: str = "healthy") -> Optional[Dict[str, Any]]:
    ts = now_str()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE guard_channels SET health_status = ?, last_latency_ms = ?, last_tested_at = ? WHERE id = ?",
            (health_status, latency_ms, ts, channel_id),
        )
        updated = conn.execute(f"{_SELECT_JOIN} WHERE c.id = ?", (channel_id,)).fetchone()
        return _row_to_channel(updated)


def delete_channel(channel_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM guard_channels WHERE id = ?", (channel_id,))
        return cur.rowcount > 0
