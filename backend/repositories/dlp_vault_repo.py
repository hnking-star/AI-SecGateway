"""DLP AES-GCM 密文映射库数据访问层（纯 SQLite DAO，无 Web 框架依赖）。"""

import sqlite3
from typing import Any, Dict, List

from core.database import gen_id, get_conn, now_str


def _row_to_entry(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "trace_id": row["trace_id"],
        "app_id": row["app_id"],
        "placeholder": row["placeholder"],
        "entity_type": row["entity_type"],
        "nonce_b64": row["nonce_b64"],
        "ciphertext_b64": row["ciphertext_b64"],
        "created_at": row["created_at"],
    }


def save_entry(
    *,
    trace_id: str,
    app_id: str,
    placeholder: str,
    entity_type: str,
    nonce_b64: str,
    ciphertext_b64: str,
) -> Dict[str, Any]:
    eid = gen_id("dv")
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO dlp_vault (id, trace_id, app_id, placeholder, entity_type, nonce_b64, ciphertext_b64, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(trace_id, placeholder) DO UPDATE SET
                nonce_b64 = excluded.nonce_b64,
                ciphertext_b64 = excluded.ciphertext_b64
            """,
            (eid, trace_id, app_id, placeholder, entity_type, nonce_b64, ciphertext_b64, ts),
        )
        row = conn.execute(
            "SELECT * FROM dlp_vault WHERE trace_id = ? AND placeholder = ?",
            (trace_id, placeholder),
        ).fetchone()
        return _row_to_entry(row)


def list_by_trace_id(trace_id: str) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM dlp_vault WHERE trace_id = ? ORDER BY created_at ASC, rowid ASC",
            (trace_id,),
        ).fetchall()
    return [_row_to_entry(r) for r in rows]


def delete_by_trace_id(trace_id: str) -> int:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM dlp_vault WHERE trace_id = ?", (trace_id,))
        return int(cur.rowcount)
