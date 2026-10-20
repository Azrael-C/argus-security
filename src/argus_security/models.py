"""Small, versioned records shared by input, detector, and presentation layers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from .monitoring import MonitoringSummary


EventKind = Literal["ssh_failed", "ssh_accepted", "tcp_syn"]


@dataclass(frozen=True, slots=True)
class EvidenceEvent:
    timestamp: datetime
    kind: EventKind
    source_ip: str
    target: str
    username: str | None = None
    destination_port: int | None = None
    source: str = "unknown"

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError("event timestamps must include a timezone")


@dataclass(frozen=True, slots=True)
class Alert:
    timestamp: datetime
    source_ip: str
    target: str
    rule: str
    severity: str
    failure_count: int
    window_seconds: int
    evidence_times: tuple[str, ...]
    detection_latency_seconds: float
    explanation: str
    network_syn_seen: bool

    def to_dict(self) -> dict:
        result = asdict(self)
        result["timestamp"] = self.timestamp.astimezone(timezone.utc).isoformat()
        return result


@dataclass(slots=True)
class ReplayMetrics:
    packets_seen: int = 0
    ssh_syn_seen: int = 0
    auth_failures: int = 0
    auth_successes: int = 0
    auth_lines_skipped: int = 0
    alerts_emitted: int = 0
    state_expirations: int = 0
    state_evictions: int = 0
    peak_states: int = 0
    replay_seconds: float = 0.0
    cpu_seconds: float = 0.0
    peak_rss_mb: float | None = None
    capture_loss: int | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ReplayResult:
    alerts: tuple[Alert, ...]
    metrics: ReplayMetrics
    alerts_truncated: bool
    monitoring: MonitoringSummary | None = None

    def to_dict(self) -> dict:
        return {
            "schema_version": 1,
            "alerts": [alert.to_dict() for alert in self.alerts],
            "metrics": self.metrics.to_dict(),
            "alerts_truncated": self.alerts_truncated,
            "monitoring": self.monitoring.to_dict() if self.monitoring is not None else None,
        }
