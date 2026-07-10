import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from siem.config import DATA_DIR, DB_PATH


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'info',
                source_ip TEXT,
                username TEXT,
                message TEXT NOT NULL,
                raw_log TEXT,
                metadata TEXT
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                event_ids TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                acknowledged_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
            CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);
            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            """
        )


@contextmanager
def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def insert_event(event: dict[str, Any]) -> int:
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO events (
                timestamp, source, event_type, severity,
                source_ip, username, message, raw_log, metadata
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.get("timestamp") or _utc_now(),
                event["source"],
                event["event_type"],
                event.get("severity", "info"),
                event.get("source_ip"),
                event.get("username"),
                event["message"],
                event.get("raw_log"),
                json.dumps(event.get("metadata") or {}),
            ),
        )
        return cursor.lastrowid


def insert_alert(alert: dict[str, Any]) -> int:
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO alerts (
                created_at, rule_name, severity, title,
                description, event_ids, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.get("created_at") or _utc_now(),
                alert["rule_name"],
                alert["severity"],
                alert["title"],
                alert["description"],
                json.dumps(alert.get("event_ids") or []),
                alert.get("status", "open"),
            ),
        )
        return cursor.lastrowid


def get_events(limit: int = 100, event_type: str | None = None) -> list[dict]:
    query = "SELECT * FROM events"
    params: list[Any] = []
    if event_type:
        query += " WHERE event_type = ?"
        params.append(event_type)
    query += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_alerts(limit: int = 50, status: str | None = None) -> list[dict]:
    query = "SELECT * FROM alerts"
    params: list[Any] = []
    if status:
        query += " WHERE status = ?"
        params.append(status)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_stats() -> dict[str, int]:
    with get_connection() as conn:
        total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        open_alerts = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE status = 'open'"
        ).fetchone()[0]
        failed_logins = conn.execute(
            "SELECT COUNT(*) FROM events WHERE event_type = 'auth_failure'"
        ).fetchone()[0]
        high_severity = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity IN ('high', 'critical') AND status = 'open'"
        ).fetchone()[0]
    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "failed_logins": failed_logins,
        "high_severity_alerts": high_severity,
    }


def acknowledge_alert(alert_id: int) -> bool:
    with get_connection() as conn:
        cursor = conn.execute(
            "UPDATE alerts SET status = 'acknowledged', acknowledged_at = ? WHERE id = ? AND status = 'open'",
            (_utc_now(), alert_id),
        )
        return cursor.rowcount > 0


def get_recent_events_by_ip(source_ip: str, event_type: str, since: str) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM events
            WHERE source_ip = ? AND event_type = ? AND timestamp >= ?
            ORDER BY timestamp DESC
            """,
            (source_ip, event_type, since),
        ).fetchall()
    return [_row_to_dict(row) for row in rows]


def _row_to_dict(row: sqlite3.Row) -> dict:
    data = dict(row)
    for key in ("metadata", "event_ids"):
        if key in data and isinstance(data[key], str):
            try:
                data[key] = json.loads(data[key])
            except json.JSONDecodeError:
                pass
    return data
