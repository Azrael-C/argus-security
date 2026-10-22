"""Append-only transition journal; database writes are batched off the packet path."""

from __future__ import annotations

import json
import math
import sqlite3
import threading
from collections import deque
from pathlib import Path
from typing import Any

from .efsm import TransitionRecord


class TransitionJournal:
    def __init__(self, path: str | Path, *, queue_limit: int = 10_000,
                 audit_path: str | Path | None = None) -> None:
        if queue_limit < 1:
            raise ValueError("queue_limit must be positive")
        database = Path(path)
        database.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(database, check_same_thread=False)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS transitions (
              id INTEGER PRIMARY KEY,
              timestamp TEXT NOT NULL, rule_id TEXT NOT NULL, flow_id TEXT NOT NULL,
              source_ip TEXT NOT NULL, target_ip TEXT NOT NULL,
              destination_port INTEGER, event TEXT NOT NULL, from_state TEXT NOT NULL,
              to_state TEXT NOT NULL, severity TEXT NOT NULL, terminal INTEGER NOT NULL,
              violation INTEGER NOT NULL, payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS transitions_flow_time ON transitions(flow_id, timestamp, id);
            CREATE INDEX IF NOT EXISTS transitions_time ON transitions(timestamp, id);
            CREATE INDEX IF NOT EXISTS transitions_filter ON transitions(rule_id, source_ip, destination_port, timestamp);
            CREATE TABLE IF NOT EXISTS inference_scores (
              transition_id TEXT PRIMARY KEY, score REAL NOT NULL, anomaly_error REAL NOT NULL,
              backend TEXT NOT NULL, payload_entropy REAL NOT NULL, dpi_match INTEGER NOT NULL
            );
            """
        )
        self.queue: deque[TransitionRecord] = deque()
        self.queue_limit = queue_limit
        self.dropped = 0
        self.queue_lock = threading.Lock()
        self.database_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.audit_path = Path(audit_path) if audit_path is not None else None
        self.audit_error: str | None = None

    def append(self, record: TransitionRecord) -> bool:
        """O(1) hot-path enqueue. Full queues reject rather than silently evict evidence."""
        with self.queue_lock:
            if len(self.queue) >= self.queue_limit:
                self.dropped += 1
                return False
            self.queue.append(record)
            return True

    def flush(self, *, limit: int = 1000) -> int:
        with self.queue_lock:
            batch = [self.queue.popleft() for _ in range(min(limit, len(self.queue)))]
        if not batch:
            return 0
        try:
            with self.database_lock, self.connection:
                self.connection.executemany(
                    """INSERT INTO transitions(timestamp,rule_id,flow_id,source_ip,target_ip,
                       destination_port,event,from_state,to_state,severity,terminal,violation,payload_json)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    [(
                        item.timestamp.isoformat(), item.rule_id, item.flow_id, item.source_ip,
                        item.target_ip, item.destination_port, item.event, item.from_state,
                        item.to_state, item.severity, int(item.terminal), int(item.violation),
                        json.dumps(item.to_dict(), separators=(",", ":"), sort_keys=True),
                    ) for item in batch],
                )
        except Exception:
            with self.queue_lock:
                self.queue.extendleft(reversed(batch))
            raise
        if self.audit_path is not None:
            try:
                import zstandard
                self.audit_path.parent.mkdir(parents=True, exist_ok=True)
                payload = b"".join((json.dumps(item.to_dict(), sort_keys=True) + "\n").encode() for item in batch)
                with self.audit_path.open("ab") as target:
                    target.write(zstandard.ZstdCompressor(level=3).compress(payload))
            except (OSError, ImportError) as error:
                self.audit_error = str(error)[:300]
        return len(batch)

    def start_worker(self, *, interval_seconds: float = 0.2) -> None:
        if self.worker is not None:
            return
        def run() -> None:
            while not self.stop_event.wait(interval_seconds):
                if self.queue:
                    self.flush()
        self.worker = threading.Thread(target=run, name="argus-journal", daemon=True)
        self.worker.start()

    def add_score(self, transition_id: str, result: dict[str, Any], threshold: float) -> None:
        error = float(result["anomaly_error"])
        if not math.isfinite(error) or error < 0 or not transition_id:
            raise ValueError("invalid inference score")
        score = min(1.0, max(0.0, error / max(threshold, 1e-9)))
        with self.database_lock, self.connection:
            self.connection.execute(
                """INSERT INTO inference_scores
                   (transition_id,score,anomaly_error,backend,payload_entropy,dpi_match)
                   VALUES (?,?,?,?,?,?)""",
                (transition_id, score, error, str(result["backend"]),
                 float(result["payload_entropy"]), int(bool(result["dpi_match"]))),
            )

    def _enrich(self, rows: list[tuple[int, str]]) -> list[dict[str, Any]]:
        items = [{"id": row[0], **json.loads(row[1])} for row in rows]
        keys = [item["transition_id"] for item in items if item.get("transition_id")]
        scores = {}
        for offset in range(0, len(keys), 500):
            chunk = keys[offset:offset + 500]
            placeholders = ",".join("?" for _ in chunk)
            for key, score, error, backend, entropy, match in self.connection.execute(
                f"SELECT transition_id,score,anomaly_error,backend,payload_entropy,dpi_match "
                f"FROM inference_scores WHERE transition_id IN ({placeholders})", chunk
            ):
                scores[key] = {"ml_score": score, "ml_error": error, "ml_backend": backend,
                               "payload_entropy": entropy, "dpi_match": bool(match)}
        for item in items:
            item.update(scores.get(item.get("transition_id"), {}))
        return items

    def timeline(self, flow_id: str, *, limit: int = 1000) -> list[dict[str, Any]]:
        with self.database_lock:
            rows = self.connection.execute(
                "SELECT id,payload_json FROM transitions WHERE flow_id=? ORDER BY timestamp,id LIMIT ?",
                (flow_id, min(max(limit, 1), 5000)),
            ).fetchall()
            return self._enrich(rows)

    def get(self, transition_id: int) -> dict[str, Any] | None:
        with self.database_lock:
            row = self.connection.execute(
                "SELECT id,payload_json FROM transitions WHERE id=?", (transition_id,)
            ).fetchone()
            return self._enrich([row])[0] if row is not None else None

    def search(self, filters: dict[str, Any], *, limit: int = 500) -> list[dict[str, Any]]:
        allowed = {"rule_id", "flow_id", "source_ip", "target_ip", "destination_port", "event", "severity", "violation"}
        clauses = ["timestamp >= ?", "timestamp <= ?"]
        values: list[Any] = [filters["since"], filters["until"]]
        for field in allowed:
            if filters.get(field) is not None:
                clauses.append(f"{field} = ?")
                values.append(filters[field])
        values.append(min(max(limit, 1), 5000))
        sql = "SELECT id,payload_json FROM transitions WHERE " + " AND ".join(clauses) + " ORDER BY timestamp DESC,id DESC LIMIT ?"
        with self.database_lock:
            rows = self.connection.execute(sql, values).fetchall()
            return self._enrich(rows)

    def close(self) -> None:
        self.stop_event.set()
        if self.worker is not None:
            self.worker.join()
        while self.queue:
            self.flush()
        with self.database_lock:
            self.connection.close()
