import os
import sqlite3
from contextlib import contextmanager
from hashlib import sha256

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gateway.db")


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def hash_pwd(pwd: str) -> str:
    return sha256(("ai_sec_salt::" + pwd).encode("utf-8")).hexdigest()


def init_db():
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                display_name TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                requester TEXT NOT NULL,
                role TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                reviewer TEXT DEFAULT '',
                review_note TEXT DEFAULT '',
                execution_result TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                reviewed_at TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                module TEXT NOT NULL,
                event_type TEXT NOT NULL,
                decision TEXT NOT NULL,
                detail TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                curr_hash TEXT NOT NULL
            );
            """
        )
        cnt = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if cnt == 0:
            seed_users = [
                ("guest", hash_pwd("guest123"), "guest", "访客用户"),
                ("employee", hash_pwd("emp123"), "employee", "普通研发员工"),
                ("admin", hash_pwd("admin123"), "admin", "安全管理员"),
            ]
            conn.executemany(
                "INSERT INTO users (username, password_hash, role, display_name) VALUES (?, ?, ?, ?)",
                seed_users,
            )
