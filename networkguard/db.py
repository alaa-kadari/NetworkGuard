"""Local incident storage. One transaction per operation."""

import hashlib
import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

DATABASE_PATH = Path(__file__).resolve().parents[1] / "data" / "incidents.sqlite3"


@contextmanager
def connection():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(DATABASE_PATH)) as conn:
        conn.row_factory = sqlite3.Row
        with conn:
            yield conn


def initialize_database():
    with connection() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS incidents (
          incident_id TEXT PRIMARY KEY, alert_type TEXT, severity TEXT,
          source_ip TEXT, target_ip TEXT, status TEXT, analyst_notes TEXT,
          alert_data TEXT, created_at TEXT, updated_at TEXT)""")


def clean_value(value):
    if pd.isna(value) or str(value).strip().lower() in {
        "",
        "nan",
        "nat",
        "none",
        "<na>",
    }:
        return "Not specified"
    return str(value).strip()


def snapshot(alert):
    return {str(k): clean_value(v) for k, v in alert.items() if k != "Recommendation"}


def generate_incident_id(alert, capture, index):
    identity = json.dumps([capture, int(index), snapshot(alert)], sort_keys=True)
    return "NG-" + hashlib.sha256(identity.encode()).hexdigest()[:16].upper()


def save_incident(incident_id, alert, status, analyst_notes):
    now = datetime.now(UTC).isoformat()
    data = snapshot(alert)
    with connection() as conn:
        conn.execute(
            """INSERT INTO incidents
        (incident_id,alert_type,severity,source_ip,target_ip,status,analyst_notes,alert_data,created_at,updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(incident_id) DO UPDATE SET
        status=excluded.status,analyst_notes=excluded.analyst_notes,updated_at=excluded.updated_at""",
            (
                incident_id,
                data.get("Alert", "Unknown"),
                data.get("Severity", "Unknown"),
                clean_value(data.get("Source IP")),
                clean_value(data.get("Target IP")),
                status,
                analyst_notes,
                json.dumps(data),
                now,
                now,
            ),
        )


def get_incident(incident_id):
    with connection() as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE incident_id=?", (incident_id,)
        ).fetchone()
        return dict(row) if row else None


def get_all_incidents():
    with connection() as conn:
        return [
            dict(row)
            for row in conn.execute("SELECT * FROM incidents ORDER BY updated_at DESC")
        ]


def delete_incident(incident_id):
    with connection() as conn:
        return (
            conn.execute(
                "DELETE FROM incidents WHERE incident_id=?", (incident_id,)
            ).rowcount
            == 1
        )


def create_case_once(incident_id, alert, status, notes):
    now = datetime.now(UTC).isoformat()
    data = snapshot(alert)
    with connection() as conn:
        return (
            conn.execute(
                """INSERT OR IGNORE INTO incidents
            (incident_id,alert_type,severity,source_ip,target_ip,status,analyst_notes,alert_data,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    incident_id,
                    data.get("Alert", "Unknown"),
                    data.get("Severity", "Unknown"),
                    data.get("Source IP", "Not specified"),
                    data.get("Target IP", "Not specified"),
                    status,
                    notes,
                    json.dumps(data),
                    now,
                    now,
                ),
            ).rowcount
            == 1
        )
