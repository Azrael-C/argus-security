"""Bounded per-minute aggregation and a local online anomaly baseline."""

from __future__ import annotations

import math
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from .models import Alert, EvidenceEvent


FEATURES = ("Failed logins", "SSH SYN", "Failure ratio")
MODEL_VERSION = "online-zscore-v1"


@dataclass(frozen=True, slots=True)
class ActivityWindow:
    start_utc: datetime
    auth_failures: int
    auth_successes: int
    ssh_syn: int
    alerts: int
    anomaly_score: float | None
    assessment: str
    top_contributor: str | None

    def to_dict(self) -> dict:
        result = asdict(self)
        result["start_utc"] = self.start_utc.isoformat()
        return result


@dataclass(frozen=True, slots=True)
class MonitoringSummary:
    model_version: str
    model_status: str
    baseline_windows: int
    min_baseline_windows: int
    anomaly_threshold: float
    total_windows: int
    anomalous_windows: int
    windows_truncated: bool
    windows: tuple[ActivityWindow, ...]

    def to_dict(self) -> dict:
        result = asdict(self)
        result["windows"] = [window.to_dict() for window in self.windows]
        return result


class _RunningStats:
    def __init__(self) -> None:
        self.count = 0
        self.mean = 0.0
        self.m2 = 0.0

    def add(self, value: float) -> None:
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (value - self.mean)

    def positive_z(self, value: float) -> float:
        deviation = math.sqrt(self.m2 / (self.count - 1)) if self.count > 1 else 0.0
        return max(0.0, (value - self.mean) / max(1.0, deviation))


class ActivityMonitor:
    """Score each active minute before learning from eligible non-alert minutes."""

    def __init__(self, *, max_windows: int = 720, min_baseline_windows: int = 5, threshold: float = 3.0) -> None:
        if max_windows < 1 or min_baseline_windows < 1 or threshold <= 0:
            raise ValueError("monitor limits and anomaly threshold must be positive")
        self.max_windows = max_windows
        self.min_baseline_windows = min_baseline_windows
        self.threshold = threshold
        self._windows: deque[ActivityWindow] = deque(maxlen=max_windows)
        self._baseline = tuple(_RunningStats() for _ in FEATURES)
        self._start: datetime | None = None
        self._counts = [0, 0, 0, 0]
        self.total_windows = 0
        self.anomalous_windows = 0

    def observe(self, event: EvidenceEvent, alert: Alert | None) -> None:
        minute = event.timestamp.astimezone(timezone.utc).replace(second=0, microsecond=0)
        if self._start is not None and minute != self._start:
            if minute < self._start:
                raise ValueError("monitoring events must be chronological")
            self._finish_window()
        if self._start is None:
            self._start = minute
        if event.kind == "ssh_failed":
            self._counts[0] += 1
        elif event.kind == "ssh_accepted":
            self._counts[1] += 1
        elif event.kind == "tcp_syn":
            self._counts[2] += 1
        if alert is not None:
            self._counts[3] += 1

    def _finish_window(self) -> None:
        if self._start is None:
            return
        failures, successes, syns, alerts = self._counts
        vector = (float(failures), float(syns), failures / (successes + 1))
        ready = self._baseline[0].count >= self.min_baseline_windows
        zscores = tuple(model.positive_z(value) for model, value in zip(self._baseline, vector)) if ready else ()
        score = max(zscores) if zscores else None
        anomalous = score is not None and score >= self.threshold
        if not ready:
            assessment = "Warming"
        elif anomalous:
            assessment = "Anomalous"
        else:
            assessment = "Within baseline"
        contributor = FEATURES[zscores.index(max(zscores))] if anomalous else None
        self._windows.append(ActivityWindow(
            self._start, failures, successes, syns, alerts,
            round(score, 2) if score is not None else None, assessment, contributor,
        ))
        self.total_windows += 1
        if anomalous:
            self.anomalous_windows += 1
        if alerts == 0 and not anomalous:
            for model, value in zip(self._baseline, vector):
                model.add(value)
        self._start = None
        self._counts = [0, 0, 0, 0]

    def finish(self) -> MonitoringSummary:
        self._finish_window()
        learned = self._baseline[0].count
        return MonitoringSummary(
            model_version=MODEL_VERSION,
            model_status="Ready" if learned >= self.min_baseline_windows else "Warming",
            baseline_windows=learned,
            min_baseline_windows=self.min_baseline_windows,
            anomaly_threshold=self.threshold,
            total_windows=self.total_windows,
            anomalous_windows=self.anomalous_windows,
            windows_truncated=self.total_windows > len(self._windows),
            windows=tuple(self._windows),
        )
