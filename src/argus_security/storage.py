"""Local SQLite evidence store; raw packet payloads are never written."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .models import Alert, ReplayMetrics


class AlertStore:
    def __init__(self, path: str | Path) -> None:
        database_path = Path(path)
        database_path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(database_path)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                metrics_json TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY,
                run_id INTEGER NOT NULL REFERENCES runs(id),
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                target TEXT NOT NULL,
                rule TEXT NOT NULL,
                alert_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS alerts_run_time ON alerts(run_id, timestamp);
            """
        )
        cursor = self.connection.execute(
            "INSERT INTO runs(started_at) VALUES (?)",
            (datetime.now(timezone.utc).isoformat(),),
        )
        self.run_id = int(cursor.lastrowid)
        self.connection.commit()

    def add_alert(self, alert: Alert) -> None:
        self.connection.execute(
            "INSERT INTO alerts(run_id, timestamp, source_ip, target, rule, alert_json) VALUES (?, ?, ?, ?, ?, ?)",
            (
                self.run_id,
                alert.timestamp.isoformat(),
                alert.source_ip,
                alert.target,
                alert.rule,
                json.dumps(alert.to_dict(), sort_keys=True),
            ),
        )

    def finish(self, metrics: ReplayMetrics) -> None:
        self.connection.execute(
            "UPDATE runs SET completed_at=?, metrics_json=? WHERE id=?",
            (datetime.now(timezone.utc).isoformat(), json.dumps(metrics.to_dict(), sort_keys=True), self.run_id),
        )
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()
