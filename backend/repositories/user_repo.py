"""用户账号数据访问层（纯 SQLite DAO，无 Web 框架依赖）。"""

import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from core.database import gen_id, get_conn, now_str


def _row_to_user(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "email": row["email"],
        "department": row["department"],
        "role": row["role"],
        "enabled": bool(row["enabled"]),
        "last_login_at": row["last_login_at"],
        "created_at": row["created_at"],
    }


def get_auth_record_by_username(username: str) -> Optional[Tuple[Dict[str, Any], str]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not row:
            return None
        return _row_to_user(row), row["password_hash"]


def update_last_login(user_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_str(), user_id))
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _row_to_user(row) if row else None


def get_by_username(username: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return _row_to_user(row) if row else None


def get_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _row_to_user(row) if row else None


def list_users(
    keyword: str = "",
    role: str = "",
    enabled: Optional[bool] = None,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[Dict[str, Any]], int]:
    where = "WHERE 1=1"
    params: List[Any] = []
    if keyword:
        where += " AND (LOWER(username) LIKE ? OR LOWER(display_name) LIKE ? OR LOWER(email) LIKE ?)"
        q = f"%{keyword.lower()}%"
        params.extend([q, q, q])
    if role and role != "all":
        where += " AND role = ?"
        params.append(role)
    if enabled is not None:
        where += " AND enabled = ?"
        params.append(1 if enabled else 0)

    offset = max(0, (page - 1) * page_size)
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM users {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM users {where} ORDER BY created_at ASC LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
    return [_row_to_user(r) for r in rows], int(total)


def create_user(
    *,
    username: str,
    password_hash: str,
    display_name: str,
    email: str,
    department: str,
    role: str,
    enabled: bool,
) -> Dict[str, Any]:
    uid = gen_id("usr")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO users (id, username, password_hash, role, display_name, email, department, enabled, last_login_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (uid, username, password_hash, role, display_name, email, department, 1 if enabled else 0, "", ts),
        )
        row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        return _row_to_user(row)


def update_user(
    user_id: str,
    *,
    display_name: Optional[str] = None,
    email: Optional[str] = None,
    department: Optional[str] = None,
    role: Optional[str] = None,
    enabled: Optional[bool] = None,
    password_hash: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            """
            UPDATE users
            SET display_name = ?, email = ?, department = ?, role = ?, enabled = ?, password_hash = ?
            WHERE id = ?
            """,
            (
                display_name if display_name is not None else row["display_name"],
                email if email is not None else row["email"],
                department if department is not None else row["department"],
                role if role is not None else row["role"],
                int(enabled) if enabled is not None else row["enabled"],
                password_hash if password_hash is not None else row["password_hash"],
                user_id,
            ),
        )
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _row_to_user(updated)


def set_enabled(user_id: str, enabled: Optional[bool]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return None
        next_val = (1 if enabled else 0) if enabled is not None else (0 if row["enabled"] else 1)
        conn.execute("UPDATE users SET enabled = ? WHERE id = ?", (next_val, user_id))
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _row_to_user(updated)


def delete_user(user_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return cur.rowcount > 0
