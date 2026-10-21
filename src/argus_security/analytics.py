"""Bounded, off-path incident aggregation and baseline anomaly inference."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Iterable

from .efsm import TransitionRecord


FEATURE_NAMES = ("state_dwell_ms", "packet_interval_ms", "payload_length",
                 "mean_payload_length", "payload_length_variance", "auth_failures",
                 "transition_repeat_count", "protocol_flags")
SEVERITY = {"info": 0.0, "low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}


def feature_vector(record: TransitionRecord) -> list[float]:
    if len(record.feature_vector) == 8:
        return [float(value) if math.isfinite(value) else 0.0 for value in record.feature_vector]
    values = {**record.features, "state_dwell_ms": record.dwell_ms}
    vector: list[float] = []
    for name in FEATURE_NAMES:
        value = values.get(name, 0)
        vector.append(float(value) if isinstance(value, (float, int)) and not isinstance(value, bool) and math.isfinite(value) else 0.0)
    return vector


class VariableAnomalyModel:
    """Isolation Forest trained only from explicitly supplied benign baseline rows."""

    def __init__(self) -> None:
        self.model = None
        self.medians: list[float] | None = None
        self.scales: list[float] | None = None
        self.path_counts: Counter[int] = Counter()
        self.max_path_count = 0

    def fit(self, baseline: Iterable[TransitionRecord]) -> int:
        records = [record for record in baseline if not record.violation]
        rows = [feature_vector(record) for record in records]
        if len(rows) < 32:
            raise ValueError("at least 32 valid-path baseline transitions are required")
        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import RobustScaler

        scaler = RobustScaler()
        transformed = scaler.fit_transform(rows)
        self.medians = scaler.center_.tolist()
        self.scales = scaler.scale_.tolist()
        self.model = IsolationForest(n_estimators=100, max_samples=min(256, len(rows)), contamination="auto", random_state=7)
        self.model.fit(transformed)
        self.path_counts = Counter(record.path_code for record in records)
        self.max_path_count = max(self.path_counts.values())
        return len(rows)

    def score(self, record: TransitionRecord) -> float | None:
        if self.model is None or self.medians is None or self.scales is None:
            return None
        vector = feature_vector(record)
        scaled = [[(value - median) / scale for value, median, scale in zip(vector, self.medians, self.scales)]]
        margin = float(self.model.decision_function(scaled)[0])
        rarity = 1 - self.path_counts[record.path_code] / max(1, self.max_path_count)
        return round(min(1.0, max(0.0, -margin * 4, 0.5 * rarity)), 4)


@dataclass(frozen=True, slots=True)
class IncidentCard:
    id: str
    first_seen: str
    last_seen: str
    source_ip: str
    target_ip: str
    risk_score: float
    severity: str
    event_count: int
    rules: tuple[str, ...]
    states: tuple[str, ...]
    flow_ids: tuple[str, ...]
    anomaly_score: float
    velocity_per_minute: float

    def to_dict(self) -> dict:
        return asdict(self)


def risk_score(records: list[TransitionRecord], *, asset_criticality: float = 0.5,
               anomaly_score: float = 0.0) -> tuple[float, float]:
    if not 0 <= asset_criticality <= 1 or not 0 <= anomaly_score <= 1:
        raise ValueError("criticality and anomaly score must be in [0,1]")
    ordered = sorted(records, key=lambda item: item.timestamp)
    duration = max(1.0, (ordered[-1].timestamp - ordered[0].timestamp).total_seconds())
    velocity = min(1.0, len(records) / duration * 60 / 30)
    severity = max(SEVERITY[item.severity] for item in records)
    value = 100 * (0.4 * severity + 0.25 * velocity + 0.2 * asset_criticality + 0.15 * anomaly_score)
    return round(min(100.0, value), 1), round(len(records) / duration * 60, 2)


def cluster_incidents(records: Iterable[TransitionRecord], *, window_seconds: int = 120,
                      max_records: int = 5000, asset_criticality: dict[str, float] | None = None,
                      anomalies: dict[str, float] | None = None) -> list[IncidentCard]:
    """DBSCAN in time, separately per source and target; capped for its memory cost."""
    if window_seconds < 1:
        raise ValueError("window_seconds must be positive")
    batch = list(records)
    if len(batch) > max_records:
        raise ValueError("incident batch exceeds configured limit")
    if not batch:
        return []
    from sklearn.cluster import DBSCAN

    groups: dict[tuple[str, str], list[TransitionRecord]] = defaultdict(list)
    for item in batch:
        if item.violation or item.terminal or (anomalies or {}).get(item.flow_id, 0) > 0:
            groups[(item.source_ip, item.target_ip)].append(item)
    incidents: list[IncidentCard] = []
    for (source, target), items in groups.items():
        labels = DBSCAN(eps=window_seconds, min_samples=1).fit_predict(
            [[item.timestamp.timestamp()] for item in items]
        )
        clusters: dict[int, list[TransitionRecord]] = defaultdict(list)
        for item, label in zip(items, labels):
            clusters[int(label)].append(item)
        for cluster in clusters.values():
            ordered = sorted(cluster, key=lambda item: item.timestamp)
            anomaly = max(((anomalies or {}).get(item.flow_id, 0.0) for item in cluster), default=0.0)
            score, velocity = risk_score(
                cluster, asset_criticality=(asset_criticality or {}).get(target, 0.5), anomaly_score=anomaly
            )
            incidents.append(IncidentCard(
                id=f"{ordered[0].rule_id}:{source}:{target}:{int(ordered[0].timestamp.timestamp())}",
                first_seen=ordered[0].timestamp.isoformat(), last_seen=ordered[-1].timestamp.isoformat(),
                source_ip=source, target_ip=target, risk_score=score,
                severity=max((item.severity for item in cluster), key=SEVERITY.__getitem__),
                event_count=len(cluster), rules=tuple(sorted({item.rule_id for item in cluster})),
                states=tuple(dict.fromkeys(item.to_state for item in ordered)),
                flow_ids=tuple(sorted({item.flow_id for item in cluster})),
                anomaly_score=round(anomaly, 4), velocity_per_minute=velocity,
            ))
    return sorted(incidents, key=lambda item: (-item.risk_score, item.first_seen))
