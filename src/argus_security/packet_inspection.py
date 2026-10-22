"""Packet list, protocol tree, byte panes, constrained filters, and TCP stream replay."""

from __future__ import annotations

import shlex
import sqlite3
import threading
import queue
from pathlib import Path
from typing import Any, Iterable

from .network import PacketSummary
from .readers import PacketFrame


_FIELDS = {
    "ip.src": "source_ip", "ip.dst": "target_ip", "tcp.port": "destination_port",
    "udp.port": "destination_port", "protocol": "protocol", "efsm.state": "efsm_state",
    "guard.violation": "violation",
}


def compile_display_filter(expression: str) -> tuple[str, list[Any]]:
    """Small safe subset: field == value joined by `and`; no SQL fragments."""
    if not expression.strip():
        return "1=1", []
    tokens = shlex.split(expression)
    if len(tokens) > 23 or len(tokens) % 4 != 3:
        raise ValueError("expected field == value [and field == value ...]")
    clauses = []
    values: list[Any] = []
    for start in range(0, len(tokens), 4):
        field, operator, value = tokens[start:start + 3]
        if field not in _FIELDS or operator not in {"==", "!="}:
            raise ValueError("unsupported display filter field or operator")
        if start and tokens[start - 1].lower() != "and":
            raise ValueError("only and joins are supported")
        if field == "guard.violation":
            if value.lower() not in {"true", "false"}:
                raise ValueError("guard.violation must be true or false")
            value = int(value.lower() == "true")
        elif field.endswith("port"):
            value = int(value)
            if not 1 <= value <= 65535:
                raise ValueError("port out of range")
        clauses.append(f"{_FIELDS[field]} {'=' if operator == '==' else '!='} ?")
        values.append(value)
    return " AND ".join(clauses), values


def dissect(raw: bytes) -> list[dict[str, Any]]:
    from scapy.layers.l2 import Ether
    from scapy.packet import NoPayload, Raw
    tree = []
    layer = Ether(raw)
    while not isinstance(layer, NoPayload) and len(tree) < 16:
        if isinstance(layer, Raw):
            tree.append({"name": "Payload", "fields": {"length": len(bytes(layer.load))}})
        else:
            fields = {}
            for descriptor in layer.fields_desc:
                value = layer.getfieldval(descriptor.name)
                fields[descriptor.name] = str(value)[:256]
            tree.append({"name": layer.name, "fields": fields})
        layer = layer.payload
    return tree


def byte_rows(raw: bytes, *, limit: int = 4096) -> dict[str, Any]:
    selected = raw[:limit]
    return {"rows": [{"offset": offset, "hex": selected[offset:offset + 16].hex(" "),
                      "ascii": "".join(chr(byte) if 32 <= byte < 127 else "." for byte in selected[offset:offset + 16])}
                     for offset in range(0, len(selected), 16)], "truncated": len(raw) > limit,
            "total_bytes": len(raw)}


def reassemble_tcp(segments: Iterable[tuple[int, bytes]], *, max_bytes: int = 1_000_000) -> dict[str, Any]:
    ordered = sorted(segments, key=lambda item: item[0])
    if not ordered:
        return {"hex": "", "ascii": "", "gaps": [], "truncated": False}
    start = expected = ordered[0][0]
    output = bytearray()
    gaps = []
    truncated = False
    for sequence, payload in ordered:
        if sequence > expected:
            gaps.append({"from": expected, "to": sequence})
            expected = sequence
        overlap = max(0, expected - sequence)
        if overlap >= len(payload):
            continue
        fresh = payload[overlap:]
        room = max_bytes - len(output)
        if len(fresh) > room:
            fresh = fresh[:room]
            truncated = True
        output.extend(fresh)
        expected += len(fresh)
        if truncated:
            break
    return {"start_sequence": start, "hex": output.hex(),
            "ascii": "".join(chr(byte) if 32 <= byte < 127 else "." for byte in output),
            "gaps": gaps, "truncated": truncated,
            "note": "TCP payload is reconstructed by sequence; encrypted SSH remains encrypted."}


class PacketStore:
    def __init__(self, path: str | Path, *, max_packets: int = 100_000) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path, check_same_thread=False)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.executescript("""
          CREATE TABLE IF NOT EXISTS packets (
            id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, source_ip TEXT NOT NULL,
            target_ip TEXT NOT NULL, source_port INTEGER, destination_port INTEGER,
            protocol TEXT NOT NULL, efsm_state TEXT NOT NULL, violation INTEGER NOT NULL,
            sequence INTEGER, payload_offset INTEGER NOT NULL, raw BLOB NOT NULL
          );
          CREATE INDEX IF NOT EXISTS packet_time ON packets(timestamp, id);
          CREATE INDEX IF NOT EXISTS packet_evidence ON packets(source_ip,target_ip,timestamp,id);
          CREATE INDEX IF NOT EXISTS packet_stream ON packets(source_ip,target_ip,source_port,destination_port,sequence);
        """)
        self.max_packets = max_packets
        self.lock = threading.Lock()
        self.pending: queue.Queue[tuple[PacketFrame, PacketSummary, str, bool]] = queue.Queue(maxsize=4096)
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.dropped = 0

    def offer(self, frame: PacketFrame, summary: PacketSummary, *, efsm_state: str, violation: bool) -> bool:
        try:
            self.pending.put_nowait((frame, summary, efsm_state, violation))
            return True
        except queue.Full:
            self.dropped += 1
            return False

    def start_worker(self) -> None:
        if self.worker is not None:
            return
        def run() -> None:
            while not self.stop_event.is_set() or not self.pending.empty():
                try:
                    frame, summary, state, violation = self.pending.get(timeout=0.2)
                except queue.Empty:
                    continue
                self.add(frame, summary, efsm_state=state, violation=violation)
        self.worker = threading.Thread(target=run, name="argus-packets", daemon=True)
        self.worker.start()

    def add(self, frame: PacketFrame, summary: PacketSummary, *, efsm_state: str, violation: bool) -> int:
        with self.lock, self.connection:
            cursor = self.connection.execute(
                """INSERT INTO packets(timestamp,source_ip,target_ip,source_port,destination_port,
                   protocol,efsm_state,violation,sequence,payload_offset,raw)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (frame.timestamp.isoformat(), summary.source_ip, summary.target_ip, summary.source_port,
                 summary.destination_port, summary.protocol, efsm_state, int(violation), summary.sequence,
                 summary.payload_offset, frame.data),
            )
            latest = int(cursor.lastrowid)
            if latest % 1000 == 0:
                self.connection.execute("DELETE FROM packets WHERE id <= ?", (latest - self.max_packets,))
            return latest

    def list(self, display_filter: str = "", *, limit: int = 500) -> list[dict[str, Any]]:
        clause, values = compile_display_filter(display_filter)
        with self.lock:
            rows = self.connection.execute(
                f"SELECT id,timestamp,source_ip,target_ip,source_port,destination_port,protocol,efsm_state,violation,length(raw) "
                f"FROM packets WHERE {clause} ORDER BY id DESC LIMIT ?", (*values, min(max(limit, 1), 5000)),
            ).fetchall()
        return [{"no": row[0], "time": row[1], "source": row[2], "target": row[3],
                 "source_port": row[4], "destination_port": row[5], "protocol": row[6],
                 "efsm_state": row[7], "guard_violation": bool(row[8]), "bytes": row[9]} for row in rows]

    def evidence(self, source_ip: str, target_ip: str, since: str, until: str,
                 *, limit: int = 100) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute(
                """SELECT id,timestamp,source_ip,target_ip,destination_port,protocol,efsm_state
                   FROM packets WHERE source_ip=? AND target_ip=? AND timestamp>=? AND timestamp<=?
                   ORDER BY timestamp,id LIMIT ?""",
                (source_ip, target_ip, since, until, min(max(limit, 1), 500)),
            ).fetchall()
        return [{"no": row[0], "time": row[1], "source": row[2], "target": row[3],
                 "destination_port": row[4], "protocol": row[5], "efsm_state": row[6]}
                for row in rows]

    def detail(self, number: int) -> dict[str, Any] | None:
        with self.lock:
            row = self.connection.execute(
                "SELECT raw,violation FROM packets WHERE id=?", (number,)
            ).fetchone()
        if row is None:
            return None
        return {"no": number, "tree": dissect(row[0]), "bytes": byte_rows(row[0]),
                "guard_violation": bool(row[1])}

    def stream(self, number: int) -> dict[str, Any] | None:
        with self.lock:
            packet = self.connection.execute(
                "SELECT source_ip,target_ip,source_port,destination_port,protocol FROM packets WHERE id=?", (number,)
            ).fetchone()
            if packet is None:
                return None
            if packet[4] != "TCP":
                raise ValueError("stream reassembly supports TCP only")
            rows = self.connection.execute(
                """SELECT sequence,payload_offset,raw FROM packets WHERE source_ip=? AND target_ip=?
                   AND source_port=? AND destination_port=? AND sequence IS NOT NULL ORDER BY id LIMIT 5000""",
                packet[:4],
            ).fetchall()
        return reassemble_tcp((sequence, raw[offset:]) for sequence, offset, raw in rows if len(raw) > offset)

    def close(self) -> None:
        self.stop_event.set()
        if self.worker is not None:
            # The queue is bounded. Finish its pending writes before closing SQLite.
            self.worker.join()
        with self.lock:
            self.connection.close()
