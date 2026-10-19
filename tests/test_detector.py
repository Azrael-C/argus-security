from datetime import datetime, timedelta, timezone

from argus_security.detector import DetectorConfig, SSHFailureDFA
from argus_security.models import EvidenceEvent, ReplayMetrics


BASE = datetime(2026, 10, 19, 4, 0, tzinfo=timezone.utc)


def event(second: int, kind: str = "ssh_failed", source: str = "10.0.0.2") -> EvidenceEvent:
    return EvidenceEvent(BASE + timedelta(seconds=second), kind, source, "10.0.0.10")


def test_burst_alerts_once_then_rearms_after_quiet_period():
    metrics = ReplayMetrics()
    detector = SSHFailureDFA(DetectorConfig(failure_threshold=3, window_seconds=20, quiet_seconds=20), metrics)
    alerts = [detector.consume(event(second)) for second in (0, 2, 4, 6, 8, 40, 42, 44)]
    emitted = [alert for alert in alerts if alert is not None]
    assert len(emitted) == 2
    assert emitted[0].detection_latency_seconds == 4
    assert emitted[0].evidence_times[0] == BASE.isoformat()


def test_accepted_login_resets_failure_sequence():
    detector = SSHFailureDFA(DetectorConfig(failure_threshold=3), ReplayMetrics())
    assert detector.consume(event(0)) is None
    assert detector.consume(event(1)) is None
    assert detector.consume(event(2, "ssh_accepted")) is None
    assert detector.consume(event(3)) is None
    assert detector.consume(event(4)) is None
    assert detector.consume(event(5)) is not None


def test_capacity_eviction_is_counted_and_bounds_state():
    metrics = ReplayMetrics()
    detector = SSHFailureDFA(DetectorConfig(max_states=2), metrics)
    for index in range(3):
        detector.consume(event(index, source=f"10.0.0.{index + 1}"))
    assert metrics.state_evictions == 1
    assert metrics.peak_states == 2
    assert len(detector._states) == 2


def test_expired_state_is_counted():
    metrics = ReplayMetrics()
    detector = SSHFailureDFA(DetectorConfig(window_seconds=10, state_ttl_seconds=20), metrics)
    detector.consume(event(0, source="10.0.0.1"))
    detector.consume(event(30, source="10.0.0.2"))
    assert metrics.state_expirations == 1
    assert len(detector._states) == 1
