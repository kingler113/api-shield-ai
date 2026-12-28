from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from threading import Lock

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "security_monitor.db"
_DB_WRITE_LOCK = Lock()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0, check_same_thread=False)
    conn.execute("PRAGMA busy_timeout=15000;")
    return conn


def init_db():
    with _DB_WRITE_LOCK:
        conn = _connect()
        try:
            cursor = conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS api_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    client_ip TEXT,
                    user_id TEXT,
                    method TEXT,
                    path TEXT,
                    status_code INTEGER,
                    request_size INTEGER,
                    response_time_ms REAL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    alert_type TEXT,
                    severity TEXT,
                    risk_score INTEGER,
                    client_ip TEXT,
                    user_id TEXT,
                    path TEXT,
                    reason TEXT
                )
            """)

            conn.commit()
        finally:
            conn.close()


def log_request(
    client_ip,
    user_id,
    method,
    path,
    status_code,
    request_size,
    response_time_ms,
):
    ts = datetime.now(timezone.utc).isoformat()
    latency = round(response_time_ms, 2)
    with _DB_WRITE_LOCK:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT INTO api_logs (
                    timestamp, client_ip, user_id, method, path, status_code, request_size, response_time_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, client_ip, user_id, method, path, status_code, request_size, latency),
            )
            conn.commit()
        finally:
            conn.close()


def create_alert(
    alert_type,
    severity,
    risk_score,
    client_ip,
    user_id,
    path,
    reason,
):
    ts = datetime.now(timezone.utc).isoformat()
    with _DB_WRITE_LOCK:
        conn = _connect()
        try:
            conn.execute(
                """
                INSERT INTO alerts (
                    timestamp, alert_type, severity, risk_score, client_ip, user_id, path, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, alert_type, severity, risk_score, client_ip, user_id, path, reason),
            )
            conn.commit()
        finally:
            conn.close()


def get_recent_alerts(limit=50):
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [dict(r) for r in cursor.fetchall()]
    finally:
        conn.close()