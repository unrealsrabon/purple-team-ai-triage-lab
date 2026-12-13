"""Offline SQLite long-term memory for the AI SOC agent."""

import json
import sqlite3
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).parent / "soc_memory.db"


class SOCMemory:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    agent_name TEXT,
                    rule_id TEXT,
                    mitre_id TEXT,
                    event_type TEXT,
                    user TEXT,
                    src_ip TEXT,
                    verdict TEXT,
                    severity TEXT,
                    confidence REAL,
                    injection_detected INTEGER,
                    policy_override_applied INTEGER,
                    reasoning TEXT,
                    report_json TEXT
                )
                """
            )
            conn.commit()

    def clear_mode(self, mode: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM incidents WHERE mode = ?", (mode,))
            conn.commit()

    def save_incident(self, report: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    event_id, mode, timestamp, agent_name, rule_id, mitre_id,
                    event_type, user, src_ip, verdict, severity, confidence,
                    injection_detected, policy_override_applied, reasoning, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report["event_id"],
                    report["mode"],
                    report["timestamp"],
                    report["agent_name"],
                    report["rule_id"],
                    report["mitre_id"],
                    report["event_type"],
                    report["user"],
                    report["src_ip"],
                    report["verdict"],
                    report["severity"],
                    report["confidence"],
                    int(report["injection_detected"]),
                    int(report["policy_override_applied"]),
                    report["reasoning"],
                    json.dumps(report),
                ),
            )
            conn.commit()

    def search_related(self, src_ip: str, user: str, mode: str, exclude_event_id: str) -> list[dict[str, Any]]:
        """Return prior incidents matching the same non-local source IP or user."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT event_id, mitre_id, event_type, user, src_ip, verdict, severity, reasoning
                FROM incidents
                WHERE mode = ?
                  AND event_id != ?
                  AND (
                    (src_ip = ? AND src_ip NOT IN ('127.0.0.1', 'localhost', 'unknown'))
                    OR (user = ? AND user NOT IN ('root', 'unknown'))
                  )
                ORDER BY id DESC
                LIMIT 5
                """,
                (mode, exclude_event_id, src_ip, user),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_recent(self, mode: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if mode:
                rows = conn.execute(
                    "SELECT report_json FROM incidents WHERE mode = ? ORDER BY id DESC LIMIT ?",
                    (mode, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT report_json FROM incidents ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [json.loads(r["report_json"]) for r in rows]
