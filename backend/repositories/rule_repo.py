"""统一防护规则与全局模块配置数据访问层（纯 SQLite DAO，无 Web 框架依赖）。"""

import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from core.database import gen_id, get_conn, now_str

MODULE_PREFIX = {
    "prompt": "pr",
    "tool": "tr",
    "dlp": "dr",
}


_RULE_SELECT = (
    "SELECT r.*, COALESCE(u.username, '') AS owner_username, COALESCE(u.display_name, '') AS owner "
    "FROM security_rules r LEFT JOIN users u ON r.owner_id = u.id"
)


def _row_to_rule(row: sqlite3.Row) -> Dict[str, Any]:
    config = json.loads(row["config_json"] or "{}")
    keys = row.keys()
    data: Dict[str, Any] = {
        "id": row["id"],
        "module": row["module"],
        "owner_id": row["owner_id"] or "",
        "owner_username": row["owner_username"] if "owner_username" in keys else "",
        "owner": row["owner"] if "owner" in keys else "",
        "name": row["name"],
        "pattern": row["pattern"],
        "enabled": bool(row["enabled"]),
        "hit_count": int(row["hit_count"]),
        "description": row["description"],
        "updated_at": row["updated_at"],
    }
    data.update(config)
    return data


def list_rules(
    module: Optional[str] = None,
    keyword: str = "",
    enabled: Optional[bool] = None,
    owner_id: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[Dict[str, Any]], int]:
    where = "WHERE 1=1"
    params: List[Any] = []
    if owner_id is not None:
        where += " AND r.owner_id = ?"
        params.append(owner_id)
    if module and module != "all":
        where += " AND r.module = ?"
        params.append(module)
    if keyword:
        where += " AND (LOWER(r.name) LIKE ? OR LOWER(r.pattern) LIKE ? OR LOWER(r.description) LIKE ?)"
        q = f"%{keyword.lower()}%"
        params.extend([q, q, q])
    if enabled is not None:
        where += " AND r.enabled = ?"
        params.append(1 if enabled else 0)

    offset = max(0, (page - 1) * page_size)
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM security_rules r {where}", params).fetchone()[0]
        rows = conn.execute(
            f"{_RULE_SELECT} {where} ORDER BY r.updated_at DESC, r.rowid DESC LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
    return [_row_to_rule(r) for r in rows], int(total)


def get_by_id(rule_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(f"{_RULE_SELECT} WHERE r.id = ?", (rule_id,)).fetchone()
        return _row_to_rule(row) if row else None


def create_rule(
    *,
    module: str,
    owner_id: str,
    name: str,
    pattern: str,
    enabled: bool,
    description: str,
    config: Dict[str, Any],
) -> Dict[str, Any]:
    rid = gen_id(MODULE_PREFIX.get(module, "rl"))
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO security_rules (id, module, owner_id, name, pattern, enabled, hit_count, description, config_json, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
            """,
            (
                rid,
                module,
                owner_id,
                name,
                pattern,
                1 if enabled else 0,
                description,
                json.dumps(config, ensure_ascii=False),
                ts,
            ),
        )
        row = conn.execute(f"{_RULE_SELECT} WHERE r.id = ?", (rid,)).fetchone()
        return _row_to_rule(row)


def update_rule(
    rule_id: str,
    *,
    name: Optional[str] = None,
    pattern: Optional[str] = None,
    enabled: Optional[bool] = None,
    description: Optional[str] = None,
    config_patch: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM security_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        current_cfg = json.loads(row["config_json"] or "{}")
        if config_patch:
            current_cfg.update({k: v for k, v in config_patch.items() if v is not None})
        conn.execute(
            """
            UPDATE security_rules
            SET name = ?, pattern = ?, enabled = ?, description = ?, config_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                name if name is not None else row["name"],
                pattern if pattern is not None else row["pattern"],
                int(enabled) if enabled is not None else row["enabled"],
                description if description is not None else row["description"],
                json.dumps(current_cfg, ensure_ascii=False),
                now_str(),
                rule_id,
            ),
        )
        updated = conn.execute(f"{_RULE_SELECT} WHERE r.id = ?", (rule_id,)).fetchone()
        return _row_to_rule(updated)


def set_enabled(rule_id: str, enabled: Optional[bool]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM security_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        next_val = (1 if enabled else 0) if enabled is not None else (0 if row["enabled"] else 1)
        conn.execute(
            "UPDATE security_rules SET enabled = ?, updated_at = ? WHERE id = ?",
            (next_val, now_str(), rule_id),
        )
        updated = conn.execute(f"{_RULE_SELECT} WHERE r.id = ?", (rule_id,)).fetchone()
        return _row_to_rule(updated)


def delete_rule(rule_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM security_rules WHERE id = ?", (rule_id,))
        return cur.rowcount > 0


def increment_hit_counts(rule_ids: List[str]) -> None:
    clean_ids = [rid for rid in dict.fromkeys(rule_ids) if rid]
    if not clean_ids:
        return
    with get_conn() as conn:
        conn.executemany(
            "UPDATE security_rules SET hit_count = hit_count + 1 WHERE id = ?",
            [(rid,) for rid in clean_ids],
        )


# ---------------- Global Module Config ----------------

def get_module_config(module: str) -> Optional[Dict[str, Any]]:
    key = f"module_config:{module}"
    with get_conn() as conn:
        row = conn.execute("SELECT value_json FROM system_config WHERE key = ?", (key,)).fetchone()
        if not row:
            return None
        return json.loads(row["value_json"])


def save_module_config(module: str, config: Dict[str, Any]) -> Dict[str, Any]:
    key = f"module_config:{module}"
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO system_config (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (key, json.dumps(config, ensure_ascii=False), now_str()),
        )
    return config
