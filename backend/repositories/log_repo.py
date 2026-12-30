"""检测日志数据访问层（纯 SQLite DAO，无 Web 框架依赖）。"""

import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from core.database import gen_id, get_conn, now_str


def _row_to_log(row: sqlite3.Row) -> Dict[str, Any]:
    detail = json.loads(row["detail_json"] or "{}")
    module = row["module"]
    base: Dict[str, Any] = {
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
        direction = str(detail.get("direction") or "input")
        default_source = "output" if direction == "output" else "user"
        base.update(
            {
                "user_id": row["caller_user"],
                "prompt_preview": row["summary"],
                "clean_user_text": detail.get("clean_user_text", ""),
                "full_text": detail.get("full_text", row["summary"]),
                "direction": direction,
                "input_source": detail.get("input_source", default_source),
                "response_preview": detail.get("response_preview", ""),
                "local_score": float(detail.get("local_score", 0.0)),
                "llm_prob": float(detail.get("llm_prob", 0.0)),
                "final_prob": float(detail.get("final_prob", row["risk_score"])),
                "threshold_used": float(detail.get("threshold_used", 0.75)),
                "decision": row["status"],
                "category": detail.get("category", "safe"),
                "reason": detail.get("reason", ""),
                "matched_rules": detail.get("matched_rules", []),
                "matched_fingerprints": detail.get("matched_fingerprints", []),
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
                "findings": detail.get("findings", []),
                "matched_rules": detail.get("matched_rules", []),
                "ast_nodes": detail.get("ast_nodes", []),
                "reviewer": detail.get("reviewer", ""),
            }
        )
    elif module == "dlp":
        base.update(
            {
                "entity_type": detail.get("entity_type", "无命中"),
                "action": detail.get("action", "allow"),
                "direction": detail.get("direction", "input"),
                "hits": detail.get("hits", []),
                "reason": detail.get("reason", ""),
                "masked_preview": detail.get("masked_preview", row["summary"]),
                "clean_processed_text": detail.get("clean_processed_text", ""),
                "latency_ms": int(detail.get("latency_ms", 0)),
            }
        )
    return base


def create_log(
    *,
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


def get_by_id(log_id: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM detection_logs WHERE id = ?", (log_id,)).fetchone()
        return _row_to_log(row) if row else None


def list_logs(
    module: str = "",
    app_key: str = "",
    status: str = "",
    owner_id: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[Dict[str, Any]], int]:
    if owner_id is not None:
        from_clause = "FROM detection_logs d INNER JOIN applications a ON d.app_key = a.app_key"
        where = "WHERE a.owner_id = ?"
        params: List[Any] = [owner_id]
    else:
        from_clause = "FROM detection_logs d"
        where = "WHERE 1=1"
        params = []

    if module and module != "all":
        where += " AND d.module = ?"
        params.append(module)
    if app_key and app_key != "all":
        where += " AND d.app_key = ?"
        params.append(app_key)
    if status and status != "all":
        where += " AND d.status = ?"
        params.append(status)

    offset = max(0, (page - 1) * page_size)
    with get_conn() as conn:
        total = conn.execute(f"SELECT COUNT(*) {from_clause} {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT d.* {from_clause} {where} ORDER BY d.created_at DESC, d.rowid DESC LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
    return [_row_to_log(r) for r in rows], int(total)


def update_log_detail(log_id: str, extra: Dict[str, Any]) -> None:
    if not log_id or not extra:
        return
    with get_conn() as conn:
        row = conn.execute("SELECT detail_json FROM detection_logs WHERE id = ?", (log_id,)).fetchone()
        if not row:
            return
        detail = json.loads(row["detail_json"] or "{}")
        detail.update(extra)
        conn.execute(
            "UPDATE detection_logs SET detail_json = ? WHERE id = ?",
            (json.dumps(detail, ensure_ascii=False), log_id),
        )


def update_review_status(log_id: str, status: str, reviewer: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM detection_logs WHERE id = ?", (log_id,)).fetchone()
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
