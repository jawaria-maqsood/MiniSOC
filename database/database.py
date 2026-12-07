"""
MiniSOC Database Layer
Handles all SQLite reads/writes for incidents.
"""

import sqlite3
import os
from datetime import datetime

DB_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(DB_DIR, "minisoc.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the incidents table if it doesn't already exist."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            destination_ip TEXT,
            alert_type TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            severity TEXT NOT NULL,
            description TEXT,
            recommended_action TEXT
        )
    """)
    conn.commit()
    conn.close()


def _generate_incident_id(cur):
    cur.execute("SELECT COUNT(*) as c FROM incidents")
    count = cur.fetchone()["c"] + 1
    return f"INC-{count:03d}"


def save_incident(incident: dict) -> dict:
    """
    Insert a new incident. If incident['id'] is not provided,
    one is auto-generated (INC-001, INC-002, ...).
    Returns the incident dict actually stored (with id + timestamp filled in).
    """
    conn = get_connection()
    cur = conn.cursor()

    if not incident.get("id"):
        incident["id"] = _generate_incident_id(cur)
    if not incident.get("timestamp"):
        incident["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cur.execute("""
        INSERT INTO incidents
            (id, timestamp, source_ip, destination_ip, alert_type,
             risk_score, severity, description, recommended_action)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        incident["id"],
        incident["timestamp"],
        incident.get("source_ip"),
        incident.get("destination_ip"),
        incident["alert_type"],
        incident["risk_score"],
        incident["severity"],
        incident.get("description", ""),
        incident.get("recommended_action", ""),
    ))
    conn.commit()
    conn.close()
    return incident


def get_all_incidents(severity: str = None, limit: int = 200):
    conn = get_connection()
    cur = conn.cursor()
    if severity and severity.upper() != "ALL":
        cur.execute("""
            SELECT * FROM incidents
            WHERE severity = ?
            ORDER BY timestamp DESC
            LIMIT ?
        """, (severity.upper(), limit))
    else:
        cur.execute("""
            SELECT * FROM incidents
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_incident_by_id(incident_id: str):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def get_stats():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) as c FROM incidents")
    total = cur.fetchone()["c"]

    cur.execute("SELECT severity, COUNT(*) as c FROM incidents GROUP BY severity")
    by_severity = {row["severity"]: row["c"] for row in cur.fetchall()}

    conn.close()
    return {
        "total_threats": total,
        "critical": by_severity.get("CRITICAL", 0),
        "high": by_severity.get("HIGH", 0),
        "medium": by_severity.get("MEDIUM", 0),
        "low": by_severity.get("LOW", 0),
    }


def get_top_sources(limit: int = 5):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT source_ip, COUNT(*) as incident_count
        FROM incidents
        GROUP BY source_ip
        ORDER BY incident_count DESC
        LIMIT ?
    """, (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


if __name__ == "__main__":
    init_db()
    print(f"Database initialized at {DB_PATH}")
