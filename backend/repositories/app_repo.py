"""接入应用数据访问层（纯 SQLite DAO，无 Web 框架依赖）。"""

import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from core.database import gen_id, get_conn, now_str


_APP_SELECT = (
    "SELECT a.*, COALESCE(u.username, '') AS owner_username "
    "FROM applications a LEFT JOIN users u ON a.owner_id = u.id"
)


def _row_to_app(row: sqlite3.Row) -> Dict[str, Any]:
    raw_modules = json.loads(row["modules_config_json"] or "[]")
    bindings = []
    for idx, item in enumerate(raw_modules):
        bindings.append(
            {
                "id": f"{row['id']}_b{idx + 1}",
                "app_id": row["id"],
                "module_code": item["module_code"],
                "enabled": bool(item.get("enabled", True)),
                "priority": int(item.get("priority", (idx + 1) * 10)),
                "config_json": item.get("config_json", {}),
            }
        )
    keys = row.keys()
    return {
        "id": row["id"],
        "name": row["name"],
        "app_key": row["app_key"],
        "platform_type": row["platform_type"],
        "description": row["description"],
        "owner_id": row["owner_id"] or "",
        "owner_username": row["owner_username"] if "owner_username" in keys else "",
        "owner": row["owner"],
        "gw_api_key_masked": row["gw_api_key_masked"],
        "upstream_mode": row["upstream_mode"],
        "upstream_base_url": row["upstream_base_url"],
        "upstream_api_key_masked": row["upstream_api_key_masked"],
        "upstream_model": row["upstream_model"],
        "upstream_status": row["upstream_status"],
        "upstream_latency_ms": row["upstream_latency_ms"],
        "integration_status": row["integration_status"],
        "last_traffic_at": row["last_traffic_at"],
        "enabled": bool(row["enabled"]),
        "today_requests": row["today_requests"],
        "today_blocked": row["today_blocked"],
        "avg_latency_ms": row["avg_latency_ms"],
        "created_at": row["created_at"],
        "bindings": bindings,
    }


def list_apps(
    keyword: str = "",
    platform: str = "",
    status: str = "",
    owner_id: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[Dict[str, Any]], int]:
    where = "WHERE 1=1"
    params: List[Any] = []
    if owner_id is not None:
        where += " AND a.owner_id = ?"
        params.append(owner_id)
    if keyword:
        where += " AND (LOWER(a.name) LIKE ? OR LOWER(a.app_key) LIKE ?)"
        q = f"%{keyword.lower()}%"
        params.extend([q, q])
    if platform and platform != "all":
        where += " AND a.platform_type = ?"
        params.append(platform)
    if status and status != "all":
        where += " AND a.integration_status = ?"
        params.append(status)

    offset = max(0, (page - 1) * page_size)
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM applications a {where}", params).fetchone()[0]
        rows = conn.execute(
            f"{_APP_SELECT} {where} ORDER BY a.created_at DESC, a.rowid DESC LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
    return [_row_to_app(r) for r in rows], int(total)


def get_by_id(app_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(f"{_APP_SELECT} WHERE a.id = ?", (app_id,)).fetchone()
        return _row_to_app(row) if row else None


def get_by_key(app_key: str) -> Optional[Tuple[Dict[str, Any], str]]:
    with get_conn() as conn:
        row = conn.execute(f"{_APP_SELECT} WHERE a.app_key = ?", (app_key,)).fetchone()
        if not row:
            return None
        return _row_to_app(row), row["gw_api_key_hash"]


def get_by_key_with_upstream_secret(app_key: str) -> Optional[Tuple[Dict[str, Any], str, str]]:
    with get_conn() as conn:
        row = conn.execute(f"{_APP_SELECT} WHERE a.app_key = ?", (app_key,)).fetchone()
        if not row:
            return None
        raw_up = row["upstream_api_key_raw"] if "upstream_api_key_raw" in row.keys() else ""
        return _row_to_app(row), row["gw_api_key_hash"], raw_up


def get_by_gw_key_hash_with_upstream_secret(gw_key_hash: str) -> Optional[Tuple[Dict[str, Any], str, str]]:
    """按网关密钥 SHA-256 哈希反查归属应用及上游密钥（用于纯换 Domain 透明代理）。"""
    with get_conn() as conn:
        row = conn.execute(f"{_APP_SELECT} WHERE a.gw_api_key_hash = ?", (gw_key_hash,)).fetchone()
        if not row:
            return None
        raw_up = row["upstream_api_key_raw"] if "upstream_api_key_raw" in row.keys() else ""
        return _row_to_app(row), row["gw_api_key_hash"], raw_up


def create_app(
    *,
    name: str,
    app_key: str,
    platform_type: str,
    description: str,
    owner_id: str,
    owner: str,
    gw_api_key_masked: str,
    gw_api_key_hash: str,
    upstream_mode: str,
    upstream_base_url: str,
    upstream_api_key_masked: str,
    upstream_api_key_raw: str = "",
    upstream_model: str,
    upstream_latency_ms: int,
    modules: List[Dict[str, Any]],
) -> Dict[str, Any]:
    app_id = gen_id("app")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO applications (
                id, name, app_key, platform_type, description, owner_id, owner,
                gw_api_key_masked, gw_api_key_hash,
                upstream_mode, upstream_base_url, upstream_api_key_masked, upstream_api_key_raw, upstream_model,
                upstream_status, upstream_latency_ms, integration_status, last_traffic_at,
                enabled, today_requests, today_blocked, avg_latency_ms, modules_config_json,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, 'waiting_traffic', NULL, 1, 0, 0, 0, ?, ?, ?)
            """,
            (
                app_id,
                name,
                app_key,
                platform_type,
                description,
                owner_id,
                owner,
                gw_api_key_masked,
                gw_api_key_hash,
                upstream_mode,
                upstream_base_url,
                upstream_api_key_masked,
                upstream_api_key_raw,
                upstream_model,
                upstream_latency_ms,
                json.dumps(modules, ensure_ascii=False),
                ts,
                ts,
            ),
        )
        row = conn.execute(f"{_APP_SELECT} WHERE a.id = ?", (app_id,)).fetchone()
        return _row_to_app(row)


def update_app(
    app_id: str,
    *,
    name: Optional[str] = None,
    platform_type: Optional[str] = None,
    description: Optional[str] = None,
    upstream_mode: Optional[str] = None,
    upstream_base_url: Optional[str] = None,
    upstream_api_key_masked: Optional[str] = None,
    upstream_api_key_raw: Optional[str] = None,
    upstream_model: Optional[str] = None,
    enabled: Optional[bool] = None,
    modules: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            return None
        next_enabled = int(enabled) if enabled is not None else row["enabled"]
        next_status = row["integration_status"]
        if enabled is not None:
            next_status = "disabled" if not next_enabled else ("connected" if row["last_traffic_at"] else "waiting_traffic")

        conn.execute(
            """
            UPDATE applications
            SET name = ?, platform_type = ?, description = ?, upstream_mode = ?,
                upstream_base_url = ?, upstream_api_key_masked = ?, upstream_api_key_raw = ?, upstream_model = ?,
                enabled = ?, integration_status = ?, modules_config_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                name if name is not None else row["name"],
                platform_type if platform_type is not None else row["platform_type"],
                description if description is not None else row["description"],
                upstream_mode if upstream_mode is not None else row["upstream_mode"],
                upstream_base_url if upstream_base_url is not None else row["upstream_base_url"],
                upstream_api_key_masked if upstream_api_key_masked is not None else row["upstream_api_key_masked"],
                upstream_api_key_raw if upstream_api_key_raw is not None else row["upstream_api_key_raw"],
                upstream_model if upstream_model is not None else row["upstream_model"],
                next_enabled,
                next_status,
                json.dumps(modules, ensure_ascii=False) if modules is not None else row["modules_config_json"],
                now_str(),
                app_id,
            ),
        )
        updated = conn.execute(f"{_APP_SELECT} WHERE a.id = ?", (app_id,)).fetchone()
        return _row_to_app(updated)


def set_enabled(app_id: str, enabled: Optional[bool]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            return None
        next_enabled = (1 if enabled else 0) if enabled is not None else (0 if row["enabled"] else 1)
        next_status = "disabled" if not next_enabled else ("connected" if row["last_traffic_at"] else "waiting_traffic")
        conn.execute(
            "UPDATE applications SET enabled = ?, integration_status = ?, updated_at = ? WHERE id = ?",
            (next_enabled, next_status, now_str(), app_id),
        )
        updated = conn.execute(f"{_APP_SELECT} WHERE a.id = ?", (app_id,)).fetchone()
        return _row_to_app(updated)


def update_gateway_key(app_id: str, masked_key: str, key_hash: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE applications SET gw_api_key_masked = ?, gw_api_key_hash = ?, updated_at = ? WHERE id = ?",
            (masked_key, key_hash, now_str(), app_id),
        )
        updated = conn.execute(f"{_APP_SELECT} WHERE a.id = ?", (app_id,)).fetchone()
        return _row_to_app(updated)


def record_probe(app_id: str, latency_ms: int) -> Optional[Dict[str, Any]]:
    ts = now_str()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            return None
        next_status = "connected" if row["enabled"] else "disabled"
        conn.execute(
            """
            UPDATE applications
            SET upstream_status = 'online', upstream_latency_ms = ?, integration_status = ?,
                last_traffic_at = ?, today_requests = today_requests + 1, updated_at = ?
            WHERE id = ?
            """,
            (latency_ms, next_status, ts, ts, app_id),
        )
        updated = conn.execute(f"{_APP_SELECT} WHERE a.id = ?", (app_id,)).fetchone()
        return _row_to_app(updated)


def record_traffic(app_id: str, blocked: bool = False) -> None:
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE applications
            SET integration_status = CASE WHEN enabled = 1 THEN 'connected' ELSE 'disabled' END,
                last_traffic_at = ?,
                today_requests = today_requests + 1,
                today_blocked = today_blocked + ?,
                updated_at = ?
            WHERE id = ?
            """,
            (ts, 1 if blocked else 0, ts, app_id),
        )


def delete_app(app_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM applications WHERE id = ?", (app_id,))
        return cur.rowcount > 0
