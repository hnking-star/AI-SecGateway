"""三方检测模型渠道数据访问层（纯 SQLite DAO，无 Web 框架依赖）。"""

import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from core.database import gen_id, get_conn, now_str


def _row_to_channel(row: sqlite3.Row, include_secret: bool = False) -> Dict[str, Any]:
    data = {
        "id": row["id"],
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
    }
    if include_secret:
        data["api_key"] = row["api_key_raw"] if "api_key_raw" in row.keys() else ""
    return data


def list_channels(
    provider: str = "",
    enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[Dict[str, Any]], int]:
    where = "WHERE 1=1"
    params: List[Any] = []
    if provider and provider != "all":
        where += " AND provider = ?"
        params.append(provider)
    if enabled is not None:
        where += " AND enabled = ?"
        params.append(1 if enabled else 0)

    offset = max(0, (page - 1) * page_size)
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM guard_channels {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM guard_channels {where} ORDER BY priority ASC, created_at ASC LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
    return [_row_to_channel(r) for r in rows], int(total)


def get_by_id(channel_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        return _row_to_channel(row) if row else None


def get_by_id_with_secret(channel_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        return _row_to_channel(row, include_secret=True) if row else None


def list_enabled_with_secrets() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM guard_channels WHERE enabled = 1 ORDER BY priority ASC, created_at ASC"
        ).fetchall()
    return [_row_to_channel(r, include_secret=True) for r in rows]


def create_channel(
    *,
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
) -> Dict[str, Any]:
    cid = gen_id("ch")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO guard_channels (id, name, provider, base_url, api_key_masked, api_key_raw, model_name, priority, timeout_ms, enabled, health_status, last_latency_ms, last_tested_at, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'healthy', 130, ?, ?, ?)
            """,
            (
                cid,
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
                ts,
            ),
        )
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (cid,)).fetchone()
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
) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            """
            UPDATE guard_channels
            SET name = ?, provider = ?, base_url = ?, api_key_masked = ?, api_key_raw = ?, model_name = ?,
                priority = ?, timeout_ms = ?, enabled = ?, description = ?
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
                channel_id,
            ),
        )
        updated = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        return _row_to_channel(updated)


def set_enabled(channel_id: str, enabled: Optional[bool]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        if not row:
            return None
        next_val = (1 if enabled else 0) if enabled is not None else (0 if row["enabled"] else 1)
        conn.execute("UPDATE guard_channels SET enabled = ? WHERE id = ?", (next_val, channel_id))
        updated = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        return _row_to_channel(updated)


def swap_priority(channel_id: str, direction: str) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM guard_channels ORDER BY priority ASC, created_at ASC").fetchall()
        idx = next((i for i, r in enumerate(rows) if r["id"] == channel_id), -1)
        swap_idx = idx - 1 if direction == "up" else idx + 1
        if idx >= 0 and 0 <= swap_idx < len(rows):
            p1, p2 = rows[idx]["priority"], rows[swap_idx]["priority"]
            if p1 == p2:
                p1, p2 = idx + 1, swap_idx + 1
            conn.execute("UPDATE guard_channels SET priority = ? WHERE id = ?", (p2, rows[idx]["id"]))
            conn.execute("UPDATE guard_channels SET priority = ? WHERE id = ?", (p1, rows[swap_idx]["id"]))
        final_rows = conn.execute("SELECT * FROM guard_channels ORDER BY priority ASC, created_at ASC").fetchall()
        return [_row_to_channel(r) for r in final_rows]


def record_probe(channel_id: str, latency_ms: int) -> Optional[Dict[str, Any]]:
    ts = now_str()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE guard_channels SET health_status = 'healthy', last_latency_ms = ?, last_tested_at = ? WHERE id = ?",
            (latency_ms, ts, channel_id),
        )
        updated = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        return _row_to_channel(updated)


def delete_channel(channel_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM guard_channels WHERE id = ?", (channel_id,))
        return cur.rowcount > 0
