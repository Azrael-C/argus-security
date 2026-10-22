"""Bounded network scan and authentication spray feature windows."""

from __future__ import annotations

import ipaddress
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Hashable

from .efsm import EFSMEvent
from .models import EvidenceEvent
from .network import PacketSummary


@dataclass(slots=True)
class _Window:
    values: deque[tuple[datetime, Hashable]] = field(default_factory=deque)
    counts: dict[Hashable, int] = field(default_factory=dict)

    def observe(self, at: datetime, value: Hashable, *, seconds: int, max_entries: int) -> int:
        if self.values and at < self.values[-1][0]:
            raise ValueError("out-of-order multivector event")
        self.values.append((at, value))
        self.counts[value] = self.counts.get(value, 0) + 1
        cutoff = at - timedelta(seconds=seconds)
        while self.values and (self.values[0][0] < cutoff or len(self.values) > max_entries):
            _, discarded = self.values.popleft()
            remaining = self.counts[discarded] - 1
            if remaining:
                self.counts[discarded] = remaining
            else:
                del self.counts[discarded]
        return len(self.counts)


class MultiVectorFeatures:
    """O(1) expected update cost, bounded per-source and global memory."""

    def __init__(self, *, max_sources: int = 10_000, max_entries: int = 256,
                 scan_seconds: int = 60, spray_seconds: int = 120) -> None:
        if min(max_sources, max_entries, scan_seconds, spray_seconds) < 1:
            raise ValueError("multivector bounds must be positive")
        self.max_sources = max_sources
        self.max_entries = max_entries
        self.scan_seconds = scan_seconds
        self.spray_seconds = spray_seconds
        self.scans: OrderedDict[str, _Window] = OrderedDict()
        self.sprays: OrderedDict[str, _Window] = OrderedDict()
        self.evictions = 0

    def _bucket(self, table: OrderedDict[str, _Window], key: str) -> _Window:
        bucket = table.get(key)
        if bucket is None:
            if len(table) >= self.max_sources:
                table.popitem(last=False)
                self.evictions += 1
            bucket = _Window()
            table[key] = bucket
        else:
            table.move_to_end(key)
        return bucket

    def scan(self, summary: PacketSummary) -> EFSMEvent | None:
        if summary.protocol != "TCP" or summary.event_name != "tcp_syn" or summary.destination_port is None:
            return None
        source = str(ipaddress.ip_address(summary.source_ip))
        distinct = self._bucket(self.scans, source).observe(
            summary.timestamp, summary.destination_port,
            seconds=self.scan_seconds, max_entries=self.max_entries)
        return EFSMEvent(summary.timestamp, f"scan:{source}", source, summary.target_ip,
                         "port_scan_probe", summary.destination_port,
                         {"distinct_ports": distinct, "payload_length": summary.payload_length,
                          "protocol_flags": summary.tcp_flags})

    def spray(self, evidence: EvidenceEvent) -> EFSMEvent | None:
        if evidence.kind != "ssh_failed" or not evidence.username:
            return None
        address = ipaddress.ip_address(evidence.source_ip)
        prefix = 24 if address.version == 4 else 64
        network = str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
        key = f"{network}>{evidence.target}"
        bucket = self._bucket(self.sprays, key)
        distinct = bucket.observe(evidence.timestamp, evidence.username,
                                  seconds=self.spray_seconds, max_entries=self.max_entries)
        return EFSMEvent(evidence.timestamp, f"spray:{key}", str(address), evidence.target,
                         "spray_failure", evidence.destination_port or 22,
                         {"distinct_usernames": distinct, "failure_count": len(bucket.values)})
