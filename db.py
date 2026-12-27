import sqlite3
from datetime import datetime, timezone

DB_PATH = "security_monitor.db"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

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
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO api_logs (
            timestamp, client_ip, user_id, method, path, status_code, request_size, response_time_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            datetime.now(timezone.utc).isoformat(),
            client_ip,
            user_id,
            method,
            path,
            status_code,
            request_size,
            round(response_time_ms, 2),
        ),
    )
    conn.commit()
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
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO alerts (
            timestamp, alert_type, severity, risk_score, client_ip, user_id, path, reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            datetime.now(timezone.utc).isoformat(),
            alert_type,
            severity,
            risk_score,
            client_ip,
            user_id,
            path,
            reason,
        ),
    )
    conn.commit()
    conn.close()


def get_recent_alerts(limit=50):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return rows