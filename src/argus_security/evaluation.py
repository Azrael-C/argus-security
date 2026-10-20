"""Evaluate replay output against a labeled EVE-NG trial manifest."""

from __future__ import annotations

from datetime import datetime

from .models import Alert


def _time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("manifest timestamps must include a timezone")
    return parsed


def evaluate(alerts: tuple[Alert, ...], manifest: dict) -> dict:
    if manifest.get("schema_version") != 1:
        raise ValueError("manifest schema_version must be 1")
    expected = manifest.get("expected_alerts", [])
    benign = manifest.get("benign_trials", [])
    unmatched = set(range(len(alerts)))
    true_positives = 0
    detection_latencies: list[float] = []

    for case in expected:
        start, end = _time(case["start"]), _time(case["end"])
        matches = [
            index
            for index in unmatched
            if alerts[index].source_ip == case["source_ip"]
            and alerts[index].target == case["target"]
            and start <= alerts[index].timestamp <= end
        ]
        if matches:
            chosen = min(matches, key=lambda index: alerts[index].timestamp)
            unmatched.remove(chosen)
            true_positives += 1
            detection_latencies.append((alerts[chosen].timestamp - start).total_seconds())

    false_positives = len(unmatched)
    false_negatives = len(expected) - true_positives
    benign_with_alert = 0
    for trial in benign:
        start, end = _time(trial["start"]), _time(trial["end"])
        if any(start <= alerts[index].timestamp <= end for index in unmatched):
            benign_with_alert += 1

    return {
        "schema_version": 1,
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "precision": true_positives / (true_positives + false_positives) if true_positives + false_positives else None,
        "recall": true_positives / (true_positives + false_negatives) if true_positives + false_negatives else None,
        "benign_trial_false_alarm_rate": benign_with_alert / len(benign) if benign else None,
        "time_to_detect_from_trial_start_seconds": detection_latencies,
    }
