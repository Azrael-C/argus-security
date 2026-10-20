"""Deterministic SSH failure detector with bounded per-source state."""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .models import Alert, EvidenceEvent, ReplayMetrics


@dataclass(frozen=True, slots=True)
class DetectorConfig:
    failure_threshold: int = 5
    window_seconds: int = 60
    quiet_seconds: int = 60
    state_ttl_seconds: int = 300
    max_states: int = 10_000
    ssh_port: int = 22

    def __post_init__(self) -> None:
        for name in (
            "failure_threshold",
            "window_seconds",
            "quiet_seconds",
            "state_ttl_seconds",
            "max_states",
            "ssh_port",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be positive")
        if self.state_ttl_seconds < self.window_seconds:
            raise ValueError("state_ttl_seconds must be at least window_seconds")


@dataclass(slots=True)
class _Track:
    failures: deque[datetime] = field(default_factory=deque)
    last_seen: datetime | None = None
    last_failure: datetime | None = None
    alerted: bool = False
    last_syn: datetime | None = None


class SSHFailureDFA:
    """One alert per failure burst; acceptance or a quiet period rearms it."""

    def __init__(self, config: DetectorConfig, metrics: ReplayMetrics) -> None:
        self.config = config
        self.metrics = metrics
        self._states: OrderedDict[tuple[str, str], _Track] = OrderedDict()
        self._last_cleanup: datetime | None = None

    def _cleanup(self, timestamp: datetime) -> None:
        if self._last_cleanup is not None and timestamp - self._last_cleanup < timedelta(seconds=10):
            return
        cutoff = timestamp - timedelta(seconds=self.config.state_ttl_seconds)
        expired = [key for key, track in self._states.items() if track.last_seen is not None and track.last_seen < cutoff]
        for key in expired:
            del self._states[key]
            self.metrics.state_expirations += 1
        self._last_cleanup = timestamp

    def _track(self, key: tuple[str, str], timestamp: datetime) -> _Track:
        track = self._states.get(key)
        if track is None:
            if len(self._states) >= self.config.max_states:
                self._states.popitem(last=False)
                self.metrics.state_evictions += 1
            track = _Track()
            self._states[key] = track
            self.metrics.peak_states = max(self.metrics.peak_states, len(self._states))
        else:
            self._states.move_to_end(key)
        track.last_seen = timestamp
        return track

    def consume(self, event: EvidenceEvent) -> Alert | None:
        timestamp = event.timestamp.astimezone(timezone.utc)
        self._cleanup(timestamp)
        key = (event.source_ip, event.target)

        if event.kind == "tcp_syn":
            if event.destination_port == self.config.ssh_port:
                self._track(key, timestamp).last_syn = timestamp
            return None

        track = self._track(key, timestamp)
        if event.kind == "ssh_accepted":
            track.failures.clear()
            track.alerted = False
            track.last_failure = None
            return None

        if track.last_failure is not None and timestamp - track.last_failure > timedelta(seconds=self.config.quiet_seconds):
            track.failures.clear()
            track.alerted = False

        cutoff = timestamp - timedelta(seconds=self.config.window_seconds)
        while track.failures and track.failures[0] < cutoff:
            track.failures.popleft()
        if not track.failures:
            track.alerted = False

        track.failures.append(timestamp)
        while len(track.failures) > self.config.failure_threshold:
            track.failures.popleft()
        track.last_failure = timestamp

        if len(track.failures) < self.config.failure_threshold or track.alerted:
            return None

        track.alerted = True
        syn_seen = track.last_syn is not None and cutoff <= track.last_syn <= timestamp
        return Alert(
            timestamp=timestamp,
            source_ip=event.source_ip,
            target=event.target,
            rule="SSH_FAILURE_BURST_V1",
            severity="high",
            failure_count=len(track.failures),
            window_seconds=self.config.window_seconds,
            evidence_times=tuple(t.isoformat() for t in track.failures),
            detection_latency_seconds=(timestamp - track.failures[0]).total_seconds(),
            explanation=(
                f"OBSERVING → COUNTING → ALERT: {len(track.failures)} failed SSH authentications "
                f"from {event.source_ip} to {event.target} within {self.config.window_seconds} seconds."
            ),
            network_syn_seen=syn_seen,
        )
