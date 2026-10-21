"""Merge chronologically ordered PCAP and authentication evidence."""

from __future__ import annotations

import heapq
import ipaddress
import time
from collections import deque
from datetime import tzinfo
from pathlib import Path

from ..detector import DetectorConfig, SSHFailureDFA
from ..ingest import auth_events, pcap_events
from ..models import Alert, EvidenceEvent, ReplayMetrics, ReplayResult
from ..monitoring import ActivityMonitor
from ..storage import AlertStore


def run_replay(
    *,
    pcap_path: str | Path | None,
    auth_log_path: str | Path | None,
    target_ip: str,
    year: int,
    local_tz: tzinfo,
    config: DetectorConfig,
    database_path: str | Path | None = None,
    max_recent_alerts: int = 500,
) -> ReplayResult:
    if pcap_path is None and auth_log_path is None:
        raise ValueError("provide a PCAP, an SSH authentication log, or both")
    if max_recent_alerts < 1:
        raise ValueError("max_recent_alerts must be positive")
    target_ip = str(ipaddress.ip_address(target_ip))

    metrics = ReplayMetrics()
    metrics.notes.append("Offline PCAP does not contain capture-drop counters; capture_loss is unknown.")
    detector = SSHFailureDFA(config, metrics)
    monitor = ActivityMonitor()
    sources: list = []
    if pcap_path is not None:
        sources.append(pcap_events(pcap_path, ssh_port=config.ssh_port, metrics=metrics, target_ip=target_ip))
    if auth_log_path is not None:
        sources.append(auth_events(auth_log_path, target=target_ip, year=year, local_tz=local_tz, metrics=metrics))

    recent: deque[Alert] = deque(maxlen=max_recent_alerts)
    store = AlertStore(database_path) if database_path is not None else None
    wall_start = time.perf_counter()
    cpu_start = time.process_time()
    peak_rss = 0
    completed = False
    try:
        try:
            import psutil

            process = psutil.Process()
        except ImportError:
            process = None
            metrics.notes.append("Peak RSS unavailable because psutil is not installed.")

        previous_timestamp = None
        for index, event in enumerate(heapq.merge(*sources, key=lambda item: item.timestamp)):
            if previous_timestamp is not None and event.timestamp < previous_timestamp:
                raise ValueError("input records must be ordered by timestamp")
            previous_timestamp = event.timestamp
            alert = detector.consume(event)
            monitor.observe(event, alert)
            if alert is not None:
                metrics.alerts_emitted += 1
                recent.append(alert)
                if store is not None:
                    store.add_alert(alert)
            if process is not None and index % 1000 == 0:
                peak_rss = max(peak_rss, process.memory_info().rss)
        completed = True
    finally:
        metrics.replay_seconds = time.perf_counter() - wall_start
        metrics.cpu_seconds = time.process_time() - cpu_start
        if peak_rss:
            metrics.peak_rss_mb = round(peak_rss / (1024 * 1024), 2)
        if store is not None:
            if completed:
                store.finish(metrics)
            store.close()

    return ReplayResult(
        alerts=tuple(recent),
        metrics=metrics,
        alerts_truncated=metrics.alerts_emitted > len(recent),
        monitoring=monitor.finish(),
    )
