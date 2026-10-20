"""Streaming preflight checks for evidence exported from an EVE-NG trial."""

from __future__ import annotations

import hashlib
import ipaddress
from collections import Counter
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Iterable

from .ingest import auth_events, pcap_events
from .models import EvidenceEvent, ReplayMetrics


def _file_info(path: str | Path) -> dict:
    source = Path(path).resolve()
    if not source.is_file():
        raise ValueError(f"evidence file does not exist: {source}")
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"path": str(source), "bytes": source.stat().st_size, "sha256": digest.hexdigest()}


def _range(first: datetime | None, last: datetime | None) -> dict | None:
    if first is None or last is None:
        return None
    return {"first": first.astimezone(timezone.utc).isoformat(),
            "last": last.astimezone(timezone.utc).isoformat()}


def _scan(
    events: Iterable[EvidenceEvent], name: str, warnings: list[str]
) -> tuple[datetime | None, datetime | None, Counter[str]]:
    first = None
    last = None
    previous = None
    sources: Counter[str] = Counter()
    for event in events:
        if previous is not None and event.timestamp < previous:
            warning = f"{name} events are out of chronological order; replay requires ordered input."
            if warning not in warnings:
                warnings.append(warning)
        previous = event.timestamp
        first = event.timestamp if first is None else min(first, event.timestamp)
        last = event.timestamp if last is None else max(last, event.timestamp)
        sources[event.source_ip] += 1
    return first, last, sources


def inspect_evidence(
    *,
    pcap_path: str | Path | None,
    auth_log_path: str | Path | None,
    target_ip: str,
    year: int,
    local_tz: tzinfo,
    ssh_port: int = 22,
) -> dict:
    """Hash inputs and report the relevant observations before replay."""
    if pcap_path is None and auth_log_path is None:
        raise ValueError("provide a PCAP, an SSH authentication log, or both")
    target_ip = str(ipaddress.ip_address(target_ip))
    if not 1 <= ssh_port <= 65_535:
        raise ValueError("ssh_port must be between 1 and 65535")
    if not 1 <= year <= 9999:
        raise ValueError("year must be between 1 and 9999")

    inputs = {}
    if pcap_path is not None:
        inputs["pcap"] = _file_info(pcap_path)
    if auth_log_path is not None:
        inputs["auth_log"] = _file_info(auth_log_path)

    metrics = ReplayMetrics()
    warnings: list[str] = []
    pcap_first = pcap_last = auth_first = auth_last = None
    syn_sources: Counter[str] = Counter()
    auth_sources: Counter[str] = Counter()
    if pcap_path is not None:
        pcap_first, pcap_last, syn_sources = _scan(
            pcap_events(pcap_path, ssh_port=ssh_port, target_ip=target_ip, metrics=metrics),
            "PCAP SSH SYN", warnings,
        )
        if metrics.ssh_syn_seen == 0:
            warnings.append(f"No SSH SYN to {target_ip}:{ssh_port} was found in the PCAP.")
    else:
        warnings.append("No PCAP supplied; alerts will have no network SYN context.")

    if auth_log_path is not None:
        auth_first, auth_last, auth_sources = _scan(
            auth_events(auth_log_path, target=target_ip, year=year, local_tz=local_tz, metrics=metrics),
            "OpenSSH log", warnings,
        )
        if metrics.auth_failures + metrics.auth_successes == 0:
            warnings.append("No supported OpenSSH failed or accepted login lines were found in the log.")
        elif metrics.auth_failures == 0:
            warnings.append("No failed OpenSSH logins were found; a failure-burst alert cannot fire in this replay.")
    else:
        warnings.append("No OpenSSH log supplied; encrypted SSH traffic cannot reveal login failures.")

    gap_seconds = None
    if pcap_first is not None and auth_first is not None:
        gap_seconds = max(0.0, (auth_first - pcap_last).total_seconds(), (pcap_first - auth_last).total_seconds())
        if gap_seconds > 300:
            warnings.append(
                f"Relevant PCAP and log time ranges are {gap_seconds:.0f}s apart; check capture interval and log timezone."
            )
        if not (syn_sources.keys() & auth_sources.keys()):
            warnings.append("No source IP appears in both the protected-host SSH SYNs and parsed logins.")

    return {
        "schema_version": 1,
        "target_ip": target_ip,
        "ssh_port": ssh_port,
        "inputs": inputs,
        "counts": {
            "packets_seen": metrics.packets_seen,
            "target_ssh_syn_seen": metrics.ssh_syn_seen,
            "auth_failures": metrics.auth_failures,
            "auth_successes": metrics.auth_successes,
            "auth_lines_skipped": metrics.auth_lines_skipped,
        },
        "ranges_utc": {
            "target_ssh_syn": _range(pcap_first, pcap_last),
            "parsed_auth": _range(auth_first, auth_last),
            "gap_seconds": gap_seconds,
        },
        "sources": {
            "target_ssh_syn": [source for source, _ in syn_sources.most_common(10)],
            "parsed_auth": [source for source, _ in auth_sources.most_common(10)],
        },
        "warnings": warnings,
    }
