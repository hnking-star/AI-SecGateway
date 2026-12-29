"""
AI-SecGateway 数据库 CRUD 服务层。
"""

import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from database import (
    default_modules_config,
    gen_id,
    generate_api_key,
    get_conn,
    hash_pwd,
    hash_secret,
    mask_secret,
    now_str,
)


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
    return {
        "id": row["id"],
        "name": row["name"],
        "app_key": row["app_key"],
        "platform_type": row["platform_type"],
        "description": row["description"],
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


def _row_to_channel(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "provider": row["provider"],
        "base_url": row["base_url"],
        "api_key_masked": row["api_key_masked"],
        "model_name": row["model_name"],
        "priority": row["priority"],
        "timeout_ms": row["timeout_ms"],
        "enabled": bool(row["enabled"]),
        "health_status": row["health_status"],
        "last_latency_ms": row["last_latency_ms"],
        "last_tested_at": row["last_tested_at"],
        "description": row["description"],
    }


def _row_to_prompt_rule(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "scope": row["scope"],
        "match_type": row["match_type"],
        "pattern": row["pattern"],
        "category": row["category"],
        "weight": float(row["weight"]),
        "enabled": bool(row["enabled"]),
        "hit_count": row["hit_count"],
        "description": row["description"],
        "updated_at": row["updated_at"],
    }


def _row_to_tool_rule(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "attack_type": row["attack_type"],
        "engine": row["engine"],
        "pattern": row["pattern"],
        "risk_score": float(row["risk_score"]),
        "enabled": bool(row["enabled"]),
        "hit_count": row["hit_count"],
        "description": row["description"],
        "updated_at": row["updated_at"],
    }


def _row_to_tool_item(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "tool_name": row["tool_name"],
        "display_name": row["display_name"],
        "category": row["category"],
        "description": row["description"],
        "allowed_roles": json.loads(row["allowed_roles_json"] or "[]"),
        "risk_level": row["risk_level"],
        "require_approval": bool(row["require_approval"]),
        "enabled": bool(row["enabled"]),
        "call_count_24h": row["call_count_24h"],
    }


def _row_to_dlp_rule(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "entity_type": row["entity_type"],
        "pattern": row["pattern"],
        "action": row["action"],
        "direction": row["direction"],
        "mask_template": row["mask_template"],
        "enabled": bool(row["enabled"]),
        "hit_count": row["hit_count"],
        "updated_at": row["updated_at"],
    }


def _row_to_log(row: sqlite3.Row) -> Dict[str, Any]:
    detail = json.loads(row["detail_json"] or "{}")
    module = row["module"]
    base = {
        "id": row["id"],
        "module": module,
        "app_key": row["app_key"],
        "app_name": row["app_name"],
        "caller_user": row["caller_user"],
        "caller_role": row["caller_role"],
        "summary": row["summary"],
        "risk_score": float(row["risk_score"]),
        "status": row["status"],
        "created_at": row["created_at"],
        "detail": detail,
    }
    if module == "prompt":
        base.update(
            {
                "user_id": row["caller_user"],
                "prompt_preview": row["summary"],
                "local_score": float(detail.get("local_score", 0.0)),
                "llm_prob": float(detail.get("llm_prob", 0.0)),
                "final_prob": float(detail.get("final_prob", row["risk_score"])),
                "threshold_used": float(detail.get("threshold_used", 0.75)),
                "decision": row["status"],
                "category": detail.get("category", "safe"),
                "reason": detail.get("reason", ""),
                "channel_name": detail.get("channel_name", "Stub"),
                "latency_ms": int(detail.get("latency_ms", 0)),
            }
        )
    elif module == "tool":
        base.update(
            {
                "tool_name": detail.get("tool_name", ""),
                "args_preview": detail.get("args_preview", ""),
                "risk_feature": detail.get("risk_feature", row["summary"]),
                "reviewer": detail.get("reviewer", ""),
            }
        )
    elif module == "dlp":
        base.update(
            {
                "entity_type": detail.get("entity_type", "无命中"),
                "action": detail.get("action", "allow"),
                "masked_preview": detail.get("masked_preview", row["summary"]),
            }
        )
    return base


# ---------------- Users ----------------

def authenticate_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not row or row["password_hash"] != hash_pwd(password) or not row["enabled"]:
            return None
        ts = now_str()
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (ts, row["id"]))
        row = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
        return _row_to_user(row)


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return _row_to_user(row) if row else None


def list_users() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
        return [_row_to_user(r) for r in rows]


def create_user(data: Dict[str, Any]) -> Dict[str, Any]:
    uid = gen_id("usr")
    ts = now_str()
    password = data.get("password") or "123456"
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO users (id, username, password_hash, role, display_name, email, department, enabled, last_login_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uid,
                data["username"].strip(),
                hash_pwd(password),
                data.get("role", "employee"),
                data["display_name"].strip(),
                data.get("email", "").strip(),
                data.get("department", "").strip(),
                1 if data.get("enabled", True) else 0,
                "",
                ts,
            ),
        )
        row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        return _row_to_user(row)


def update_user(user_id: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return None
        display_name = patch.get("display_name", row["display_name"])
        email = patch.get("email", row["email"])
        department = patch.get("department", row["department"])
        role = patch.get("role", row["role"])
        enabled = int(bool(patch["enabled"])) if "enabled" in patch else row["enabled"]
        password_hash = hash_pwd(patch["password"]) if patch.get("password") else row["password_hash"]
        conn.execute(
            """
            UPDATE users
            SET display_name = ?, email = ?, department = ?, role = ?, enabled = ?, password_hash = ?
            WHERE id = ?
            """,
            (display_name, email, department, role, enabled, password_hash, user_id),
        )
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _row_to_user(updated)


def toggle_user(user_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return None
        new_val = 0 if row["enabled"] else 1
        conn.execute("UPDATE users SET enabled = ? WHERE id = ?", (new_val, user_id))
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _row_to_user(updated)


def delete_user(user_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return cur.rowcount > 0


# ---------------- System Config ----------------

def get_prompt_config() -> Dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT value_json FROM system_config WHERE key = 'prompt_global_config'").fetchone()
        if not row:
            return {"warn_threshold": 0.45, "block_threshold": 0.75, "default_channel_id": "ch_seed_1", "degrade_policy": "fail_open_local", "mode": "short_circuit"}
        return json.loads(row["value_json"])


def update_prompt_config(patch: Dict[str, Any]) -> Dict[str, Any]:
    cfg = get_prompt_config()
    cfg.update({k: v for k, v in patch.items() if v is not None})
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO system_config (key, value_json, updated_at)
            VALUES ('prompt_global_config', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (json.dumps(cfg, ensure_ascii=False), now_str()),
        )
    return cfg


# ---------------- Applications ----------------

def list_apps(search: str = "", platform_type: str = "", integration_status: str = "") -> List[Dict[str, Any]]:
    sql = "SELECT * FROM applications WHERE 1=1"
    params: List[Any] = []
    if search:
        sql += " AND (LOWER(name) LIKE ? OR LOWER(app_key) LIKE ?)"
        q = f"%{search.lower()}%"
        params.extend([q, q])
    if platform_type and platform_type != "all":
        sql += " AND platform_type = ?"
        params.append(platform_type)
    if integration_status and integration_status != "all":
        sql += " AND integration_status = ?"
        params.append(integration_status)
    sql += " ORDER BY created_at DESC"
    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_app(r) for r in rows]


def get_app(app_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        return _row_to_app(row) if row else None


def get_app_by_key(app_key: str) -> Optional[Tuple[Dict[str, Any], str]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE app_key = ?", (app_key,)).fetchone()
        if not row:
            return None
        return _row_to_app(row), row["gw_api_key_hash"]


def create_app(data: Dict[str, Any], owner: str) -> Dict[str, Any]:
    app_id = gen_id("app")
    platform = data.get("platform_type", "dify")
    app_key = (data.get("app_key") or "").strip() or f"app_{platform[:4]}_{gen_id('k').split('_')[1][:6]}"
    raw_gw_key = generate_api_key("asg_live_")
    upstream_mode = data.get("upstream_mode", "proxy")
    upstream_base_url = (
        f"mock://{app_key}/v1" if upstream_mode == "mock" else (data.get("upstream_base_url") or "https://api.deepseek.com/v1")
    )
    upstream_api_key_masked = (
        "mock-mode-no-key"
        if upstream_mode == "mock"
        else mask_secret(data.get("upstream_api_key") or "sk-upstream-placeholder")
    )
    prompt_cfg = get_prompt_config()
    modules = default_modules_config(
        block_threshold=float(prompt_cfg.get("block_threshold", 0.75)),
        warn_threshold=float(prompt_cfg.get("warn_threshold", 0.45)),
        guard_channel_id=str(prompt_cfg.get("default_channel_id", "ch_seed_1")),
    )
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO applications (
                id, name, app_key, platform_type, description, owner,
                gw_api_key_masked, gw_api_key_hash,
                upstream_mode, upstream_base_url, upstream_api_key_masked, upstream_model,
                upstream_status, upstream_latency_ms, integration_status, last_traffic_at,
                enabled, today_requests, today_blocked, avg_latency_ms, modules_config_json,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                app_id,
                data["name"].strip(),
                app_key,
                platform,
                data.get("description", "").strip(),
                data.get("owner") or owner,
                mask_secret(raw_gw_key),
                hash_secret(raw_gw_key),
                upstream_mode,
                upstream_base_url,
                upstream_api_key_masked,
                data.get("upstream_model") or "deepseek-chat",
                "online",
                12 if upstream_mode == "mock" else 135,
                "waiting_traffic",
                None,
                1,
                0,
                0,
                0,
                json.dumps(modules, ensure_ascii=False),
                ts,
                ts,
            ),
        )
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
    return {
        "app": _row_to_app(row),
        "raw_gateway_key": raw_gw_key,
        "gateway_base_url": f"http://127.0.0.1:8090/gw/{app_key}/v1",
    }


def update_app(app_id: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            return None
        name = patch.get("name", row["name"])
        platform_type = patch.get("platform_type", row["platform_type"])
        description = patch.get("description", row["description"])
        upstream_mode = patch.get("upstream_mode", row["upstream_mode"])
        upstream_base_url = (
            f"mock://{row['app_key']}/v1"
            if upstream_mode == "mock"
            else patch.get("upstream_base_url", row["upstream_base_url"])
        )
        upstream_model = patch.get("upstream_model", row["upstream_model"])
        upstream_api_key_masked = (
            mask_secret(patch["upstream_api_key"])
            if patch.get("upstream_api_key")
            else row["upstream_api_key_masked"]
        )
        enabled = int(bool(patch["enabled"])) if "enabled" in patch else row["enabled"]
        modules_json = (
            json.dumps(patch["modules"], ensure_ascii=False)
            if "modules" in patch and patch["modules"] is not None
            else row["modules_config_json"]
        )
        conn.execute(
            """
            UPDATE applications
            SET name = ?, platform_type = ?, description = ?, upstream_mode = ?,
                upstream_base_url = ?, upstream_api_key_masked = ?, upstream_model = ?,
                enabled = ?, modules_config_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                name,
                platform_type,
                description,
                upstream_mode,
                upstream_base_url,
                upstream_api_key_masked,
                upstream_model,
                enabled,
                modules_json,
                now_str(),
                app_id,
            ),
        )
        updated = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        return _row_to_app(updated)


def toggle_app(app_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            return None
        next_enabled = 0 if row["enabled"] else 1
        next_status = "disabled" if not next_enabled else ("connected" if row["last_traffic_at"] else "waiting_traffic")
        conn.execute(
            "UPDATE applications SET enabled = ?, integration_status = ?, updated_at = ? WHERE id = ?",
            (next_enabled, next_status, now_str(), app_id),
        )
        updated = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        return _row_to_app(updated)


def update_app_module(app_id: str, module_code: str, enabled: Optional[bool], config_patch: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            return None
        modules = json.loads(row["modules_config_json"] or "[]")
        found = False
        for mod in modules:
            if mod["module_code"] == module_code:
                if enabled is not None:
                    mod["enabled"] = bool(enabled)
                if config_patch:
                    mod.setdefault("config_json", {}).update(config_patch)
                found = True
                break
        if not found:
            return None
        conn.execute(
            "UPDATE applications SET modules_config_json = ?, updated_at = ? WHERE id = ?",
            (json.dumps(modules, ensure_ascii=False), now_str(), app_id),
        )
        updated = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        return _row_to_app(updated)


def rotate_app_key(app_id: str) -> Optional[Dict[str, Any]]:
    raw_gw_key = generate_api_key("asg_live_")
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE applications SET gw_api_key_masked = ?, gw_api_key_hash = ?, updated_at = ? WHERE id = ?",
            (mask_secret(raw_gw_key), hash_secret(raw_gw_key), now_str(), app_id),
        )
        updated = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        return {"app": _row_to_app(updated), "raw_gateway_key": raw_gw_key}


def probe_app(app_id: str) -> Optional[Dict[str, Any]]:
    ts = now_str()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            return None
        latency = 12 if row["upstream_mode"] == "mock" else 118
        next_status = "connected" if row["enabled"] else "disabled"
        conn.execute(
            """
            UPDATE applications
            SET upstream_status = 'online', upstream_latency_ms = ?, integration_status = ?,
                last_traffic_at = ?, today_requests = today_requests + 1, updated_at = ?
            WHERE id = ?
            """,
            (latency, next_status, ts, ts, app_id),
        )
        updated = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        return {"online": True, "latency_ms": latency, "app": _row_to_app(updated)}


def record_app_traffic(app_id: str, blocked: bool = False) -> None:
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


# ---------------- Guard Channels ----------------

def list_channels() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM guard_channels ORDER BY priority ASC, created_at ASC").fetchall()
        return [_row_to_channel(r) for r in rows]


def create_channel(data: Dict[str, Any]) -> Dict[str, Any]:
    cid = gen_id("ch")
    ts = now_str()
    api_key = data.get("api_key") or data.get("api_key_masked") or ""
    masked = api_key if "••••" in api_key else mask_secret(api_key or "sk-guard-demo")
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO guard_channels (id, name, provider, base_url, api_key_masked, model_name, priority, timeout_ms, enabled, health_status, last_latency_ms, last_tested_at, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'healthy', 130, ?, ?, ?)
            """,
            (
                cid,
                data["name"].strip(),
                data.get("provider", "deepseek"),
                data["base_url"].strip(),
                masked,
                data["model_name"].strip(),
                int(data.get("priority", 1)),
                int(data.get("timeout_ms", 3500)),
                1 if data.get("enabled", True) else 0,
                ts,
                data.get("description", ""),
                ts,
            ),
        )
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (cid,)).fetchone()
        return _row_to_channel(row)


def update_channel(channel_id: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        if not row:
            return None
        api_key_masked = mask_secret(patch["api_key"]) if patch.get("api_key") else row["api_key_masked"]
        conn.execute(
            """
            UPDATE guard_channels
            SET name = ?, provider = ?, base_url = ?, api_key_masked = ?, model_name = ?,
                priority = ?, timeout_ms = ?, enabled = ?, description = ?
            WHERE id = ?
            """,
            (
                patch.get("name", row["name"]),
                patch.get("provider", row["provider"]),
                patch.get("base_url", row["base_url"]),
                api_key_masked,
                patch.get("model_name", row["model_name"]),
                int(patch.get("priority", row["priority"])),
                int(patch.get("timeout_ms", row["timeout_ms"])),
                int(bool(patch["enabled"])) if "enabled" in patch else row["enabled"],
                patch.get("description", row["description"]),
                channel_id,
            ),
        )
        updated = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        return _row_to_channel(updated)


def toggle_channel(channel_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        if not row:
            return None
        conn.execute("UPDATE guard_channels SET enabled = ? WHERE id = ?", (0 if row["enabled"] else 1, channel_id))
        updated = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        return _row_to_channel(updated)


def move_channel_priority(channel_id: str, direction: str) -> List[Dict[str, Any]]:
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


def test_channel(channel_id: str) -> Optional[Dict[str, Any]]:
    ts = now_str()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        if not row:
            return None
        latency = 85 if row["provider"] == "ollama" else 138
        conn.execute(
            "UPDATE guard_channels SET health_status = 'healthy', last_latency_ms = ?, last_tested_at = ? WHERE id = ?",
            (latency, ts, channel_id),
        )
        updated = conn.execute("SELECT * FROM guard_channels WHERE id = ?", (channel_id,)).fetchone()
        return {"ok": True, "latency_ms": latency, "message": "渠道连通性占位探测正常（待接入真实模型调用）", "channel": _row_to_channel(updated)}


def delete_channel(channel_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM guard_channels WHERE id = ?", (channel_id,))
        return cur.rowcount > 0


# ---------------- Prompt Rules ----------------

def list_prompt_rules() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM prompt_rules ORDER BY updated_at DESC").fetchall()
        return [_row_to_prompt_rule(r) for r in rows]


def create_prompt_rule(data: Dict[str, Any]) -> Dict[str, Any]:
    rid = gen_id("pr")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO prompt_rules (id, name, scope, match_type, pattern, category, weight, enabled, hit_count, description, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                rid,
                data["name"].strip(),
                data.get("scope", "global"),
                data.get("match_type", "regex"),
                data["pattern"].strip(),
                data.get("category", "jailbreak"),
                float(data.get("weight", 0.75)),
                1 if data.get("enabled", True) else 0,
                data.get("description", ""),
                ts,
            ),
        )
        row = conn.execute("SELECT * FROM prompt_rules WHERE id = ?", (rid,)).fetchone()
        return _row_to_prompt_rule(row)


def update_prompt_rule(rule_id: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM prompt_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            """
            UPDATE prompt_rules
            SET name = ?, scope = ?, match_type = ?, pattern = ?, category = ?, weight = ?, enabled = ?, description = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                patch.get("name", row["name"]),
                patch.get("scope", row["scope"]),
                patch.get("match_type", row["match_type"]),
                patch.get("pattern", row["pattern"]),
                patch.get("category", row["category"]),
                float(patch.get("weight", row["weight"])),
                int(bool(patch["enabled"])) if "enabled" in patch else row["enabled"],
                patch.get("description", row["description"]),
                now_str(),
                rule_id,
            ),
        )
        updated = conn.execute("SELECT * FROM prompt_rules WHERE id = ?", (rule_id,)).fetchone()
        return _row_to_prompt_rule(updated)


def toggle_prompt_rule(rule_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM prompt_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        conn.execute("UPDATE prompt_rules SET enabled = ?, updated_at = ? WHERE id = ?", (0 if row["enabled"] else 1, now_str(), rule_id))
        updated = conn.execute("SELECT * FROM prompt_rules WHERE id = ?", (rule_id,)).fetchone()
        return _row_to_prompt_rule(updated)


def delete_prompt_rule(rule_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM prompt_rules WHERE id = ?", (rule_id,))
        return cur.rowcount > 0


# ---------------- Tool Rules & Whitelist ----------------

def list_tool_rules() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM tool_rules ORDER BY updated_at DESC").fetchall()
        return [_row_to_tool_rule(r) for r in rows]


def create_tool_rule(data: Dict[str, Any]) -> Dict[str, Any]:
    rid = gen_id("tr")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO tool_rules (id, name, attack_type, engine, pattern, risk_score, enabled, hit_count, description, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                rid,
                data["name"].strip(),
                data.get("attack_type", "sqli"),
                data.get("engine", "ast_policy"),
                data["pattern"].strip(),
                float(data.get("risk_score", 0.90)),
                1 if data.get("enabled", True) else 0,
                data.get("description", ""),
                ts,
            ),
        )
        row = conn.execute("SELECT * FROM tool_rules WHERE id = ?", (rid,)).fetchone()
        return _row_to_tool_rule(row)


def update_tool_rule(rule_id: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM tool_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            """
            UPDATE tool_rules
            SET name = ?, attack_type = ?, engine = ?, pattern = ?, risk_score = ?, enabled = ?, description = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                patch.get("name", row["name"]),
                patch.get("attack_type", row["attack_type"]),
                patch.get("engine", row["engine"]),
                patch.get("pattern", row["pattern"]),
                float(patch.get("risk_score", row["risk_score"])),
                int(bool(patch["enabled"])) if "enabled" in patch else row["enabled"],
                patch.get("description", row["description"]),
                now_str(),
                rule_id,
            ),
        )
        updated = conn.execute("SELECT * FROM tool_rules WHERE id = ?", (rule_id,)).fetchone()
        return _row_to_tool_rule(updated)


def toggle_tool_rule(rule_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM tool_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        conn.execute("UPDATE tool_rules SET enabled = ?, updated_at = ? WHERE id = ?", (0 if row["enabled"] else 1, now_str(), rule_id))
        updated = conn.execute("SELECT * FROM tool_rules WHERE id = ?", (rule_id,)).fetchone()
        return _row_to_tool_rule(updated)


def delete_tool_rule(rule_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM tool_rules WHERE id = ?", (rule_id,))
        return cur.rowcount > 0


def list_tool_whitelist() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM tool_whitelist ORDER BY created_at DESC").fetchall()
        return [_row_to_tool_item(r) for r in rows]


def create_tool_whitelist(data: Dict[str, Any]) -> Dict[str, Any]:
    tid = gen_id("tw")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO tool_whitelist (id, tool_name, display_name, category, description, allowed_roles_json, risk_level, require_approval, enabled, call_count_24h, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                tid,
                data["tool_name"].strip(),
                data["display_name"].strip(),
                data.get("category", "database"),
                data.get("description", ""),
                json.dumps(data.get("allowed_roles", ["admin", "employee"]), ensure_ascii=False),
                data.get("risk_level", "high"),
                1 if data.get("require_approval", False) else 0,
                1 if data.get("enabled", True) else 0,
                ts,
            ),
        )
        row = conn.execute("SELECT * FROM tool_whitelist WHERE id = ?", (tid,)).fetchone()
        return _row_to_tool_item(row)


def update_tool_whitelist(tool_id: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM tool_whitelist WHERE id = ?", (tool_id,)).fetchone()
        if not row:
            return None
        allowed_roles_json = (
            json.dumps(patch["allowed_roles"], ensure_ascii=False)
            if "allowed_roles" in patch and patch["allowed_roles"] is not None
            else row["allowed_roles_json"]
        )
        conn.execute(
            """
            UPDATE tool_whitelist
            SET tool_name = ?, display_name = ?, category = ?, description = ?,
                allowed_roles_json = ?, risk_level = ?, require_approval = ?, enabled = ?
            WHERE id = ?
            """,
            (
                patch.get("tool_name", row["tool_name"]),
                patch.get("display_name", row["display_name"]),
                patch.get("category", row["category"]),
                patch.get("description", row["description"]),
                allowed_roles_json,
                patch.get("risk_level", row["risk_level"]),
                int(bool(patch["require_approval"])) if "require_approval" in patch else row["require_approval"],
                int(bool(patch["enabled"])) if "enabled" in patch else row["enabled"],
                tool_id,
            ),
        )
        updated = conn.execute("SELECT * FROM tool_whitelist WHERE id = ?", (tool_id,)).fetchone()
        return _row_to_tool_item(updated)


def toggle_tool_whitelist(tool_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM tool_whitelist WHERE id = ?", (tool_id,)).fetchone()
        if not row:
            return None
        conn.execute("UPDATE tool_whitelist SET enabled = ? WHERE id = ?", (0 if row["enabled"] else 1, tool_id))
        updated = conn.execute("SELECT * FROM tool_whitelist WHERE id = ?", (tool_id,)).fetchone()
        return _row_to_tool_item(updated)


def delete_tool_whitelist(tool_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM tool_whitelist WHERE id = ?", (tool_id,))
        return cur.rowcount > 0


# ---------------- DLP Rules ----------------

def list_dlp_rules() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM dlp_rules ORDER BY updated_at DESC").fetchall()
        return [_row_to_dlp_rule(r) for r in rows]


def create_dlp_rule(data: Dict[str, Any]) -> Dict[str, Any]:
    rid = gen_id("dr")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO dlp_rules (id, name, entity_type, pattern, action, direction, mask_template, enabled, hit_count, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                rid,
                data["name"].strip(),
                data.get("entity_type", "phone"),
                data["pattern"].strip(),
                data.get("action", "aes_tokenize"),
                data.get("direction", "both"),
                data.get("mask_template", ""),
                1 if data.get("enabled", True) else 0,
                ts,
            ),
        )
        row = conn.execute("SELECT * FROM dlp_rules WHERE id = ?", (rid,)).fetchone()
        return _row_to_dlp_rule(row)


def update_dlp_rule(rule_id: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM dlp_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            """
            UPDATE dlp_rules
            SET name = ?, entity_type = ?, pattern = ?, action = ?, direction = ?, mask_template = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                patch.get("name", row["name"]),
                patch.get("entity_type", row["entity_type"]),
                patch.get("pattern", row["pattern"]),
                patch.get("action", row["action"]),
                patch.get("direction", row["direction"]),
                patch.get("mask_template", row["mask_template"]),
                int(bool(patch["enabled"])) if "enabled" in patch else row["enabled"],
                now_str(),
                rule_id,
            ),
        )
        updated = conn.execute("SELECT * FROM dlp_rules WHERE id = ?", (rule_id,)).fetchone()
        return _row_to_dlp_rule(updated)


def toggle_dlp_rule(rule_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM dlp_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return None
        conn.execute("UPDATE dlp_rules SET enabled = ?, updated_at = ? WHERE id = ?", (0 if row["enabled"] else 1, now_str(), rule_id))
        updated = conn.execute("SELECT * FROM dlp_rules WHERE id = ?", (rule_id,)).fetchone()
        return _row_to_dlp_rule(updated)


def delete_dlp_rule(rule_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM dlp_rules WHERE id = ?", (rule_id,))
        return cur.rowcount > 0


# ---------------- Detection Logs ----------------

def create_detection_log(
    module: str,
    app_key: str,
    app_name: str,
    caller_user: str,
    caller_role: str,
    summary: str,
    risk_score: float,
    status: str,
    detail: Dict[str, Any],
) -> Dict[str, Any]:
    lid = gen_id("log")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO detection_logs (id, module, app_key, app_name, caller_user, caller_role, summary, risk_score, status, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                lid,
                module,
                app_key,
                app_name,
                caller_user,
                caller_role,
                summary,
                float(risk_score),
                status,
                json.dumps(detail, ensure_ascii=False),
                ts,
            ),
        )
        row = conn.execute("SELECT * FROM detection_logs WHERE id = ?", (lid,)).fetchone()
        return _row_to_log(row)


def list_detection_logs(
    module: str = "",
    app_key: str = "",
    status: str = "",
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    where = "WHERE 1=1"
    params: List[Any] = []
    if module and module != "all":
        where += " AND module = ?"
        params.append(module)
    if app_key and app_key != "all":
        where += " AND app_key = ?"
        params.append(app_key)
    if status and status != "all":
        where += " AND status = ?"
        params.append(status)

    offset = max(0, (page - 1) * page_size)
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM detection_logs {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM detection_logs {where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
    return {
        "items": [_row_to_log(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def review_tool_log(log_id: str, status: str, reviewer: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM detection_logs WHERE id = ? AND module = 'tool'", (log_id,)).fetchone()
        if not row:
            return None
        detail = json.loads(row["detail_json"] or "{}")
        detail["reviewer"] = reviewer
        conn.execute(
            "UPDATE detection_logs SET status = ?, detail_json = ? WHERE id = ?",
            (status, json.dumps(detail, ensure_ascii=False), log_id),
        )
        updated = conn.execute("SELECT * FROM detection_logs WHERE id = ?", (log_id,)).fetchone()
        return _row_to_log(updated)
