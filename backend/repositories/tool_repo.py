"""工具白名单数据访问层（纯 SQLite DAO，无 Web 框架依赖）。"""

import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from core.database import gen_id, get_conn, now_str


_TOOL_SELECT = (
    "SELECT t.*, COALESCE(u.username, '') AS owner_username, COALESCE(u.display_name, '') AS owner "
    "FROM tool_whitelist t LEFT JOIN users u ON t.owner_id = u.id"
)


def _row_to_tool(row: sqlite3.Row) -> Dict[str, Any]:
    keys = row.keys()
    return {
        "id": row["id"],
        "owner_id": row["owner_id"] or "",
        "owner_username": row["owner_username"] if "owner_username" in keys else "",
        "owner": row["owner"] if "owner" in keys else "",
        "tool_name": row["tool_name"],
        "display_name": row["display_name"],
        "category": row["category"],
        "description": row["description"],
        "allowed_roles": json.loads(row["allowed_roles_json"] or "[]"),
        "risk_level": row["risk_level"],
        "require_approval": bool(row["require_approval"]),
        "enabled": bool(row["enabled"]),
        "call_count_24h": int(row["call_count_24h"]),
    }


def list_tools(
    keyword: str = "",
    category: str = "",
    enabled: Optional[bool] = None,
    owner_id: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[Dict[str, Any]], int]:
    where = "WHERE 1=1"
    params: List[Any] = []
    if owner_id is not None:
        where += " AND t.owner_id = ?"
        params.append(owner_id)
    if keyword:
        where += " AND (LOWER(t.tool_name) LIKE ? OR LOWER(t.display_name) LIKE ?)"
        q = f"%{keyword.lower()}%"
        params.extend([q, q])
    if category and category != "all":
        where += " AND t.category = ?"
        params.append(category)
    if enabled is not None:
        where += " AND t.enabled = ?"
        params.append(1 if enabled else 0)

    offset = max(0, (page - 1) * page_size)
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM tool_whitelist t {where}", params).fetchone()[0]
        rows = conn.execute(
            f"{_TOOL_SELECT} {where} ORDER BY t.created_at DESC, t.rowid DESC LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
    return [_row_to_tool(r) for r in rows], int(total)


def get_by_id(tool_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(f"{_TOOL_SELECT} WHERE t.id = ?", (tool_id,)).fetchone()
        return _row_to_tool(row) if row else None


def create_tool(
    *,
    owner_id: str,
    tool_name: str,
    display_name: str,
    category: str,
    description: str,
    allowed_roles: List[str],
    risk_level: str,
    require_approval: bool,
    enabled: bool,
) -> Dict[str, Any]:
    tid = gen_id("tw")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO tool_whitelist (id, owner_id, tool_name, display_name, category, description, allowed_roles_json, risk_level, require_approval, enabled, call_count_24h, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                tid,
                owner_id,
                tool_name,
                display_name,
                category,
                description,
                json.dumps(allowed_roles, ensure_ascii=False),
                risk_level,
                1 if require_approval else 0,
                1 if enabled else 0,
                ts,
            ),
        )
        row = conn.execute(f"{_TOOL_SELECT} WHERE t.id = ?", (tid,)).fetchone()
        return _row_to_tool(row)


def update_tool(
    tool_id: str,
    *,
    tool_name: Optional[str] = None,
    display_name: Optional[str] = None,
    category: Optional[str] = None,
    description: Optional[str] = None,
    allowed_roles: Optional[List[str]] = None,
    risk_level: Optional[str] = None,
    require_approval: Optional[bool] = None,
    enabled: Optional[bool] = None,
) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM tool_whitelist WHERE id = ?", (tool_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            """
            UPDATE tool_whitelist
            SET tool_name = ?, display_name = ?, category = ?, description = ?,
                allowed_roles_json = ?, risk_level = ?, require_approval = ?, enabled = ?
            WHERE id = ?
            """,
            (
                tool_name if tool_name is not None else row["tool_name"],
                display_name if display_name is not None else row["display_name"],
                category if category is not None else row["category"],
                description if description is not None else row["description"],
                json.dumps(allowed_roles, ensure_ascii=False) if allowed_roles is not None else row["allowed_roles_json"],
                risk_level if risk_level is not None else row["risk_level"],
                int(require_approval) if require_approval is not None else row["require_approval"],
                int(enabled) if enabled is not None else row["enabled"],
                tool_id,
            ),
        )
        updated = conn.execute(f"{_TOOL_SELECT} WHERE t.id = ?", (tool_id,)).fetchone()
        return _row_to_tool(updated)


def set_enabled(tool_id: str, enabled: Optional[bool]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM tool_whitelist WHERE id = ?", (tool_id,)).fetchone()
        if not row:
            return None
        next_val = (1 if enabled else 0) if enabled is not None else (0 if row["enabled"] else 1)
        conn.execute("UPDATE tool_whitelist SET enabled = ? WHERE id = ?", (next_val, tool_id))
        updated = conn.execute(f"{_TOOL_SELECT} WHERE t.id = ?", (tool_id,)).fetchone()
        return _row_to_tool(updated)


def delete_tool(tool_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM tool_whitelist WHERE id = ?", (tool_id,))
        return cur.rowcount > 0


def increment_call_count(tool_id: str) -> None:
    if not tool_id:
        return
    with get_conn() as conn:
        conn.execute(
            "UPDATE tool_whitelist SET call_count_24h = call_count_24h + 1 WHERE id = ?",
            (tool_id,),
        )
