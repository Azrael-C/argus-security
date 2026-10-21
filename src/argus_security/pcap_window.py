"""Bounded raw-packet ring and pre/post-trigger PCAP extraction."""

from __future__ import annotations

import re
import struct
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path


@dataclass(slots=True)
class _Capture:
    trigger_id: str
    trigger_at: datetime
    ends_at: datetime
    packets: list[tuple[datetime, bytes]] = field(default_factory=list)
    bytes_used: int = 0
    truncated: bool = False


class PacketWindowRecorder:
    """Raw packets are retained only if this optional recorder is explicitly used."""

    def __init__(self, directory: str | Path, *, pre_seconds: int = 15, post_seconds: int = 15,
                 max_packets: int = 50_000, max_bytes: int = 64_000_000,
                 max_pending: int = 32, linktype: int = 1) -> None:
        if min(pre_seconds, post_seconds, max_packets, max_bytes) < 0 or max_packets < 1 or max_bytes < 1 or max_pending < 1:
            raise ValueError("invalid ring limits")
        self.directory = Path(directory)
        self.pre = timedelta(seconds=pre_seconds)
        self.post = timedelta(seconds=post_seconds)
        self.max_packets = max_packets
        self.max_bytes = max_bytes
        self.max_pending = max_pending
        self.linktype = linktype
        self.ring: deque[tuple[datetime, bytes]] = deque()
        self.ring_bytes = 0
        self.pending: dict[str, _Capture] = {}
        self.completed: dict[str, Path] = {}
        self.truncated: dict[str, bool] = {}
        self.rejected_triggers = 0

    def ingest(self, timestamp: datetime, packet: bytes) -> list[Path]:
        if timestamp.tzinfo is None or len(packet) > 65535:
            raise ValueError("packet timestamp must be aware and packet <= 65535 bytes")
        now = timestamp.astimezone(timezone.utc)
        if self.ring and now < self.ring[-1][0]:
            raise ValueError("packet timestamps must be ordered")
        self.ring.append((now, bytes(packet)))
        self.ring_bytes += len(packet)
        cutoff = now - self.pre
        while self.ring and (self.ring[0][0] < cutoff or len(self.ring) > self.max_packets or self.ring_bytes > self.max_bytes):
            _, discarded = self.ring.popleft()
            self.ring_bytes -= len(discarded)
        for capture in self.pending.values():
            if capture.trigger_at < now <= capture.ends_at:
                if len(capture.packets) < self.max_packets and capture.bytes_used + len(packet) <= self.max_bytes:
                    capture.packets.append((now, bytes(packet)))
                    capture.bytes_used += len(packet)
                else:
                    capture.truncated = True
        return self.finalize_expired(now)

    def trigger(self, trigger_id: str, timestamp: datetime) -> bool:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", trigger_id):
            raise ValueError("invalid capture id")
        if trigger_id in self.pending or trigger_id in self.completed:
            raise ValueError("duplicate capture id")
        if len(self.pending) >= self.max_pending:
            self.rejected_triggers += 1
            return False
        now = timestamp.astimezone(timezone.utc)
        packets = [(at, raw) for at, raw in self.ring if now - self.pre <= at <= now]
        total = sum(len(raw) for _, raw in packets)
        self.pending[trigger_id] = _Capture(trigger_id, now, now + self.post, packets, total)
        return True

    def finalize_expired(self, now: datetime) -> list[Path]:
        saved = []
        for key, capture in list(self.pending.items()):
            if now >= capture.ends_at:
                saved.append(self._save(capture))
                del self.pending[key]
        return saved

    def finalize_all(self) -> list[Path]:
        """Use at end of an offline replay; incomplete post-windows remain explicit."""
        saved = []
        for key, capture in list(self.pending.items()):
            saved.append(self._save(capture))
            del self.pending[key]
        return saved

    def _save(self, capture: _Capture) -> Path:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{capture.trigger_id}.pcap"
        with path.open("xb") as output:
            output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, self.linktype))
            for at, packet in capture.packets:
                seconds = at.timestamp()
                sec = int(seconds)
                usec = round((seconds - sec) * 1_000_000)
                if usec == 1_000_000:
                    sec, usec = sec + 1, 0
                output.write(struct.pack("<IIII", sec, usec, len(packet), len(packet)))
                output.write(packet)
        self.completed[capture.trigger_id] = path
        self.truncated[capture.trigger_id] = capture.truncated
        return path
