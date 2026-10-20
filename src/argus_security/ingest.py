"""Streaming EVE-NG PCAP and OpenSSH authentication-log readers."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Iterator

from .models import EvidenceEvent, ReplayMetrics
from .packet_headers import FALLBACK, ethernet_ssh_syn, packet_timestamp, scapy_ssh_syn


_PREFIX = re.compile(
    r"^(?P<timestamp>(?:\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d)|(?:\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?))"
    r"\s+\S+\s+sshd(?:-session)?(?:\[\d+\])?:\s+(?P<message>.*)$"
)
_AUTH = re.compile(
    r"^(?P<outcome>Failed|Accepted)\s+\S+\s+for\s+(?:invalid user\s+)?(?P<username>\S+)\s+"
    r"from\s+(?P<source_ip>\S+)\s+port\s+(?P<source_port>\d+)\b"
)


def parse_timezone(value: str) -> tzinfo:
    if value.upper() in {"UTC", "Z"}:
        return timezone.utc
    if not re.fullmatch(r"[+-](?:0\d|1[0-4]):[0-5]\d", value):
        raise ValueError("timezone must be UTC or an offset such as +08:00")
    hours, minutes = map(int, value[1:].split(":"))
    from datetime import timedelta

    offset = timedelta(hours=hours, minutes=minutes)
    return timezone(offset if value[0] == "+" else -offset)


def _parse_timestamp(raw: str, year: int, local_tz: tzinfo) -> datetime:
    if raw[:4].isdigit():
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=local_tz) if parsed.tzinfo is None else parsed
    return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S").replace(tzinfo=local_tz)


def auth_events(
    path: str | Path,
    *,
    target: str,
    year: int,
    local_tz: tzinfo,
    metrics: ReplayMetrics,
) -> Iterator[EvidenceEvent]:
    """Read relevant OpenSSH auth.log lines in chronological file order."""
    with Path(path).open("r", encoding="utf-8", errors="replace") as source:
        for line in source:
            match = _PREFIX.match(line.strip())
            if match is None:
                metrics.auth_lines_skipped += 1
                continue
            auth = _AUTH.match(match.group("message"))
            if auth is None:
                metrics.auth_lines_skipped += 1
                continue
            try:
                source_ip = str(ipaddress.ip_address(auth.group("source_ip")))
                timestamp = _parse_timestamp(match.group("timestamp"), year, local_tz)
            except ValueError:
                metrics.auth_lines_skipped += 1
                continue
            kind = "ssh_failed" if auth.group("outcome") == "Failed" else "ssh_accepted"
            if kind == "ssh_failed":
                metrics.auth_failures += 1
            else:
                metrics.auth_successes += 1
            yield EvidenceEvent(
                timestamp=timestamp,
                kind=kind,
                source_ip=source_ip,
                target=target,
                username=auth.group("username"),
                source="openssh_auth_log",
            )


def pcap_events(
    path: str | Path,
    *,
    ssh_port: int,
    metrics: ReplayMetrics,
    target_ip: str | None = None,
) -> Iterator[EvidenceEvent]:
    """Yield protected-host SSH TCP SYN metadata; do not retain payloads."""
    from scapy.utils import RawPcapReader
    from scapy.error import Scapy_Exception

    try:
        reader = RawPcapReader(str(path))
    except (OSError, Scapy_Exception) as error:
        raise ValueError(f"cannot read PCAP {path}: {error}") from error
    try:
        try:
            target_address = ipaddress.ip_address(target_ip) if target_ip is not None else None
            for data, metadata in reader:
                metrics.packets_seen += 1
                linktype = getattr(metadata, "linktype", getattr(reader, "linktype", None))
                match = ethernet_ssh_syn(data, ssh_port, target_address) if linktype == 1 else FALLBACK
                if match is FALLBACK:
                    match = scapy_ssh_syn(data, linktype, ssh_port, target_ip)
                if match is None:
                    continue
                source_ip, target = match
                metrics.ssh_syn_seen += 1
                yield EvidenceEvent(
                    timestamp=packet_timestamp(metadata, nanosecond_pcap=getattr(reader, "nano", False)),
                    kind="tcp_syn",
                    source_ip=source_ip,
                    target=target,
                    destination_port=ssh_port,
                    source="pcap",
                )
        except (OSError, Scapy_Exception) as error:
            raise ValueError(f"cannot read PCAP {path}: {error}") from error
    finally:
        reader.close()
