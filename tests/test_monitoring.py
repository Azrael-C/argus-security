"""Monitoring must aggregate all replay events without changing detection."""

from datetime import datetime, timedelta, timezone

from argus_security.models import EvidenceEvent
from argus_security.monitoring import ActivityMonitor


def test_online_baseline_flags_spike_and_bounds_retained_windows():
    monitor = ActivityMonitor(max_windows=3, min_baseline_windows=5)
    start = datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc)
    for minute in range(5):
        stamp = start + timedelta(minutes=minute)
        monitor.observe(EvidenceEvent(stamp, "tcp_syn", "10.0.0.5", "10.0.0.10"), None)
        monitor.observe(EvidenceEvent(stamp + timedelta(seconds=1), "ssh_accepted", "10.0.0.5", "10.0.0.10"), None)
    attack = start + timedelta(minutes=5)
    for second in range(10):
        monitor.observe(EvidenceEvent(attack + timedelta(seconds=second), "ssh_failed", "10.0.0.6", "10.0.0.10"), None)
    summary = monitor.finish()
    assert summary.model_status == "Ready"
    assert summary.baseline_windows == 5
    assert summary.total_windows == 6
    assert summary.windows_truncated
    assert len(summary.windows) == 3
    assert summary.anomalous_windows == 1
    assert summary.windows[-1].assessment == "Anomalous"
    assert summary.windows[-1].top_contributor == "Failed logins"
    assert summary.windows[-1].auth_failures == 10


def test_model_remains_warming_without_benign_baseline():
    monitor = ActivityMonitor()
    stamp = datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc)
    monitor.observe(EvidenceEvent(stamp, "ssh_failed", "10.0.0.6", "10.0.0.10"), None)
    summary = monitor.finish()
    assert summary.model_status == "Warming"
    assert summary.windows[0].anomaly_score is None
    assert summary.anomalous_windows == 0
