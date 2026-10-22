"""Frozen-input EVE-NG evaluation of EFSM, ML, hybrid, Suricata and Zeek output."""

from __future__ import annotations

import argparse
import bisect
import hashlib
import heapq
import json
import math
import re
import subprocess
import time
from datetime import datetime, timedelta, timezone
from importlib.resources import files
from pathlib import Path
from typing import Any, Iterator

from .efsm import EFSMEngine, EFSMEvent, TransitionRecord, load_rule
from .ingest import auth_events, parse_timezone
from .ml_runtime import AutoencoderModel
from .models import ReplayMetrics
from .multivector import MultiVectorFeatures
from .network import parse_frame
from .readers import OfflinePcapReader, PacketFrame


MAX_EVENTS = 1_000_000
CASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")


def _validate_manifest(manifest: dict[str, Any]) -> None:
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("scenarios"), list) or not manifest["scenarios"]:
        raise ValueError("manifest needs schema_version 1 and nonempty scenarios")
    seen: set[str] = set()
    for case in manifest["scenarios"]:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str) or not CASE_ID.fullmatch(case["id"]):
            raise ValueError("scenario id must be a simple unique directory name")
        if case["id"] in seen:
            raise ValueError("duplicate scenario id")
        seen.add(case["id"])
        if not isinstance(case.get("pcap"), str) or not case["pcap"]:
            raise ValueError("scenario pcap is required")
        if not isinstance(case.get("duration_seconds"), (int, float)) or not math.isfinite(case["duration_seconds"]) or case["duration_seconds"] <= 0:
            raise ValueError("scenario duration_seconds must be positive and finite")
        if not isinstance(case.get("labels"), list):
            raise ValueError("scenario labels must be a list")
        for label in case["labels"]:
            if not isinstance(label, dict) or not all(label.get(key) for key in ("start", "source_ip", "vector")):
                raise ValueError("each label needs start, source_ip, and vector")
            start = datetime.fromisoformat(label["start"])
            if start.tzinfo is None:
                raise ValueError("ground-truth times must include timezone")
            delay = label.get("max_delay_seconds", 120)
            if not isinstance(delay, (int, float)) or not math.isfinite(delay) or delay < 0:
                raise ValueError("max_delay_seconds must be nonnegative and finite")
    for name, threshold in manifest.get("thresholds", {}).items():
        if not isinstance(threshold, (int, float)) or not math.isfinite(threshold) or threshold < 0:
            raise ValueError(f"invalid threshold: {name}")


def _runtime_hashes() -> dict[str, str]:
    package = Path(__file__).resolve().parent
    names = ("benchmark.py", "efsm.py", "multivector.py", "ssh_bruteforce_v1.json",
             "port_scan_t1046.json", "password_spray_t1110_003.json", "efsm-rule.schema.json")
    return {name: _sha256(package / name) for name in names}


def _sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _inputs(manifest: dict[str, Any], root: Path) -> dict[str, str]:
    paths: set[Path] = set()
    for case in manifest["scenarios"]:
        paths.add((root / case["pcap"]).resolve())
        if case.get("auth_log"):
            paths.add((root / case["auth_log"]).resolve())
        if case.get("sensor_health"):
            paths.add((root / case["sensor_health"]).resolve())
    if manifest.get("model"):
        paths.add((root / manifest["model"]).resolve())
    return {str(path): _sha256(path) for path in sorted(paths)}


def freeze(manifest_path: Path, lock_path: Path) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    _validate_manifest(manifest)
    lock = {"schema_version": 1, "manifest": str(manifest_path.resolve()),
            "manifest_sha256": _sha256(manifest_path),
            "inputs": _inputs(manifest, manifest_path.parent),
            "runtime": _runtime_hashes()}
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if lock_path.exists():
        raise FileExistsError("evaluation lock already exists; use a new versioned lock")
    lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    return lock


def verify_lock(lock_path: Path) -> tuple[dict[str, Any], Path]:
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    manifest_path = Path(lock["manifest"])
    if _sha256(manifest_path) != lock["manifest_sha256"]:
        raise ValueError("frozen evaluation manifest changed")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    _validate_manifest(manifest)
    if _inputs(manifest, manifest_path.parent) != lock["inputs"]:
        raise ValueError("frozen evaluation input changed")
    if _runtime_hashes() != lock["runtime"]:
        raise ValueError("frozen evaluation runtime or rules changed")
    return manifest, manifest_path.parent


def _frames(path: Path) -> Iterator[tuple[datetime, str, PacketFrame]]:
    reader = OfflinePcapReader(path)
    try:
        for frame in reader:
            yield frame.timestamp, "frame", frame
    finally:
        reader.close()


def _auth(path: Path, case: dict[str, Any]) -> Iterator[tuple[datetime, str, Any]]:
    metrics = ReplayMetrics()
    for event in auth_events(path, target=case["target_ip"], year=case["log_year"],
                             local_tz=parse_timezone(case.get("log_timezone", "UTC")), metrics=metrics):
        yield event.timestamp.astimezone(timezone.utc), "auth", event


def _prediction(record: TransitionRecord) -> dict[str, Any]:
    return {"at": record.timestamp.isoformat(), "vector": record.rule_id,
            "source_ip": record.source_ip, "target_ip": record.target_ip,
            "flow_id": record.flow_id}


def replay_case(case: dict[str, Any], root: Path, model: AutoencoderModel | None) -> dict[str, Any]:
    import numpy as np

    engines = {
        "ssh": EFSMEngine(load_rule(files("argus_security").joinpath("ssh_bruteforce_v1.json"))),
        "scan": EFSMEngine(load_rule(files("argus_security").joinpath("port_scan_t1046.json"))),
        "spray": EFSMEngine(load_rule(files("argus_security").joinpath("password_spray_t1110_003.json"))),
    }
    features = MultiVectorFeatures()
    streams: list[Iterator[tuple[datetime, str, Any]]] = [_frames((root / case["pcap"]).resolve())]
    if case.get("auth_log"):
        streams.append(_auth((root / case["auth_log"]).resolve(), case))
    predictions: dict[str, list[dict[str, Any]]] = {"efsm": [], "ml": [], "hybrid": []}
    ml_last: dict[tuple[str, str], datetime] = {}
    latencies: list[float] = []
    packet_count = event_count = 0
    process_start = time.process_time()
    wall_start = time.perf_counter()
    try:
        for at, kind, item in heapq.merge(*streams, key=lambda row: row[0]):
            event_count += 1
            if event_count > MAX_EVENTS:
                raise ValueError(f"scenario exceeds {MAX_EVENTS} events")
            started = time.perf_counter_ns()
            records: list[TransitionRecord] = []
            if kind == "frame":
                packet_count += 1
                summary = parse_frame(item)
                if summary is not None and summary.target_ip == case["target_ip"]:
                    scan = features.scan(summary)
                    if scan is not None:
                        records.append(engines["scan"].consume(scan))
                    if summary.protocol == "TCP" and summary.destination_port == case.get("ssh_port", 22):
                        records.append(engines["ssh"].consume(EFSMEvent(
                            summary.timestamp, summary.flow_id, summary.source_ip, summary.target_ip,
                            summary.event_name, summary.destination_port,
                            {"payload_length": summary.payload_length, "protocol_flags": summary.tcp_flags})))
            else:
                evidence = item
                flow = f"{evidence.source_ip}>{evidence.target}:{case.get('ssh_port', 22)}"
                records.append(engines["ssh"].consume(EFSMEvent(
                    evidence.timestamp, flow, evidence.source_ip, evidence.target,
                    evidence.kind, case.get("ssh_port", 22))))
                spray = features.spray(evidence)
                if spray is not None:
                    records.append(engines["spray"].consume(spray))
            for record in records:
                if record.terminal:
                    predictions["efsm"].append(_prediction(record))
                if model is not None and len(record.feature_vector) == 8:
                    normalized = model.normalize(record.feature_vector)
                    score = float(model.score_cpu(np.asarray([normalized], dtype=np.float32))[0])
                    key = (record.rule_id, record.source_ip)
                    if score > model.threshold and (key not in ml_last or
                                                    record.timestamp - ml_last[key] >= timedelta(seconds=60)):
                        ml_last[key] = record.timestamp
                        predictions["ml"].append({**_prediction(record), "vector": "ML_ANOMALY",
                                                  "ml_score": score})
            latencies.append((time.perf_counter_ns() - started) / 1_000_000)
    finally:
        for engine in engines.values():
            engine.close()
        for stream in streams:
            stream.close()
    efsm_sources: dict[str, list[datetime]] = {}
    for row in predictions["efsm"]:
        efsm_sources.setdefault(row["source_ip"], []).append(datetime.fromisoformat(row["at"]))
    for values in efsm_sources.values():
        values.sort()
    novel_ml = []
    for row in predictions["ml"]:
        at = datetime.fromisoformat(row["at"])
        values = efsm_sources.get(row["source_ip"], [])
        index = bisect.bisect_left(values, at)
        adjacent = values[max(0, index - 1):index + 1]
        if not any(abs((at - neighbor).total_seconds()) <= 60 for neighbor in adjacent):
            novel_ml.append(row)
    predictions["hybrid"] = sorted((*predictions["efsm"], *novel_ml), key=lambda row: row["at"])
    latencies.sort()
    wall = max(1e-9, time.perf_counter() - wall_start)
    try:
        import resource
        peak_rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2)
    except ImportError:
        try:
            import psutil
            peak_rss_mb = round(psutil.Process().memory_info().rss / 1_000_000, 2)
        except ImportError:
            peak_rss_mb = None
    live_health = json.loads((root / case["sensor_health"]).read_text(encoding="utf-8")) if case.get("sensor_health") else None
    return {"predictions": predictions,
            "operational": {"packets": packet_count, "events": event_count,
                            "cpu_percent_of_one_core": round(100 * (time.process_time() - process_start) / wall, 2),
                            "peak_rss_mb": peak_rss_mb,
                            "p99_processing_ms": latencies[max(0, math.ceil(0.99 * len(latencies)) - 1)] if latencies else None,
                            "packet_drop_rate": (live_health["capture_loss_percent"] / 100
                                                 if live_health is not None else None),
                            "live_sensor_health": live_health,
                            "packet_drop_note": "from paired live sensor telemetry" if live_health is not None
                            else "offline PCAP cannot measure live capture loss"}}


def _match(predictions: list[dict[str, Any]], labels: list[dict[str, Any]],
           duration_seconds: float, *, require_vector: bool) -> dict[str, Any]:
    remaining = set(range(len(predictions)))
    delays = []
    matched = []
    for label in labels:
        start = datetime.fromisoformat(label["start"])
        if start.tzinfo is None:
            raise ValueError("ground-truth times must include timezone")
        tolerance = timedelta(seconds=label.get("max_delay_seconds", 120))
        choices = [(index, datetime.fromisoformat(prediction["at"]))
                   for index, prediction in enumerate(predictions)
                   if index in remaining and prediction["source_ip"] == label["source_ip"] and
                   (not require_vector or prediction["vector"] == label["vector"]) and
                   start <= datetime.fromisoformat(prediction["at"]) <= start + tolerance]
        if choices:
            index, at = min(choices, key=lambda pair: pair[1])
            remaining.remove(index)
            delays.append((at - start).total_seconds())
            matched.append(label["vector"])
    tp, fp, fn = len(delays), len(remaining), len(labels) - len(delays)
    return {"true_positives": tp, "false_positives": fp, "false_negatives": fn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "false_alerts_per_hour": round(fp * 3600 / duration_seconds, 4),
            "detection_delays_seconds": delays, "matched_vectors": matched}


def _json_lines(path: Path) -> Iterator[dict[str, Any]]:
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8", errors="replace") as source:
        for line in source:
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                yield value


def _baselines(case: dict[str, Any], root: Path, output: Path,
               suricata: str | None, zeek: str | None) -> dict[str, Any]:
    results: dict[str, Any] = {}
    pcap = (root / case["pcap"]).resolve()
    if suricata:
        directory = output / "suricata"
        directory.mkdir(parents=True, exist_ok=True)
        subprocess.run([suricata, "-r", str(pcap), "-l", str(directory)],
                       check=True, capture_output=True, text=True, timeout=600)
        alerts = []
        for row in _json_lines(directory / "eve.json"):
            if row.get("event_type") == "alert" and row.get("src_ip") and row.get("timestamp"):
                at = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
                if at.tzinfo is None:
                    at = at.replace(tzinfo=timezone.utc)
                alerts.append({"at": at.isoformat(), "source_ip": row["src_ip"],
                               "vector": str(row.get("alert", {}).get("signature_id", "unknown"))})
        results["suricata"] = _match(alerts, case["labels"], case["duration_seconds"], require_vector=False)
        results["suricata"]["comparison"] = "source/time overlap; signatures are not mapped to ARGUS vectors"
    if zeek:
        directory = output / "zeek"
        directory.mkdir(parents=True, exist_ok=True)
        subprocess.run([zeek, "-r", str(pcap), "LogAscii::use_json=T"],
                       cwd=directory, check=True, capture_output=True, text=True, timeout=600)
        connections = list(_json_lines(directory / "conn.log"))
        sources = {row.get("id.orig_h") for row in connections}
        covered = sum(label["source_ip"] in sources for label in case["labels"])
        results["zeek"] = {"connections": len(connections), "labels_with_source_visibility": covered,
                           "source_visibility_fraction": round(covered / len(case["labels"]), 4)
                           if case["labels"] else None,
                           "comparison": "conn.log is connection evidence, not an alert stream"}
    return results


def evaluate(lock_path: Path, output_dir: Path, *, suricata: str | None = None,
             zeek: str | None = None) -> dict[str, Any]:
    manifest, root = verify_lock(lock_path)
    model = AutoencoderModel.load((root / manifest["model"]).resolve()) if manifest.get("model") else None
    output_dir.mkdir(parents=True, exist_ok=True)
    cases = []
    for case in manifest["scenarios"]:
        result = replay_case(case, root, model)
        modes = {mode: _match(rows, case["labels"], case["duration_seconds"],
                              require_vector=mode != "ml")
                 for mode, rows in result["predictions"].items()}
        case_dir = output_dir / case["id"]
        case_dir.mkdir(exist_ok=True)
        baselines = _baselines(case, root, case_dir, suricata, zeek)
        cases.append({"id": case["id"], "modes": modes, "operational": result["operational"],
                      "baselines": baselines, "predictions": result["predictions"]})
    thresholds = manifest.get("thresholds", {})
    checks = []
    tp = sum(case["modes"]["hybrid"]["true_positives"] for case in cases)
    fp = sum(case["modes"]["hybrid"]["false_positives"] for case in cases)
    fn = sum(case["modes"]["hybrid"]["false_negatives"] for case in cases)
    hours = sum(scenario["duration_seconds"] for scenario in manifest["scenarios"]) / 3600
    overall = {"precision": tp / (tp + fp) if tp + fp else None,
               "recall": tp / (tp + fn) if tp + fn else None,
               "false_alerts_per_hour": fp / hours}
    for metric, threshold_name, comparison in (("precision", "min_precision", "min"),
                                               ("recall", "min_recall", "min"),
                                               ("false_alerts_per_hour", "max_false_alerts_per_hour", "max")):
        threshold = thresholds.get(threshold_name)
        if threshold is not None:
            value = overall[metric]
            checks.append({"metric": metric, "observed": value, "threshold": threshold,
                           "passed": value is not None and (value >= threshold if comparison == "min" else value <= threshold)})
    if thresholds.get("max_p99_processing_ms") is not None:
        for case in cases:
            value = case["operational"]["p99_processing_ms"]
            checks.append({"case": case["id"], "metric": "p99_processing_ms", "observed": value,
                           "threshold": thresholds["max_p99_processing_ms"],
                           "passed": value is not None and value <= thresholds["max_p99_processing_ms"]})
    for metric, threshold_name in (("packet_drop_rate", "max_packet_drop_rate"),
                                   ("peak_rss_mb", "max_peak_rss_mb"),
                                   ("cpu_percent_of_one_core", "max_cpu_percent_of_one_core")):
        if thresholds.get(threshold_name) is not None:
            for case in cases:
                value = case["operational"][metric]
                if metric != "packet_drop_rate" and case["operational"]["live_sensor_health"] is not None:
                    value = case["operational"]["live_sensor_health"].get(metric)
                checks.append({"case": case["id"], "metric": metric, "observed": value,
                               "threshold": thresholds[threshold_name],
                               "passed": value is not None and value <= thresholds[threshold_name]})
    report = {"schema_version": 1, "lock_sha256": _sha256(lock_path),
              "evaluated_at": datetime.now(timezone.utc).isoformat(), "cases": cases,
              "overall_hybrid": overall,
              "acceptance": {"passed": bool(checks) and all(item["passed"] for item in checks),
                             "checks": checks}}
    (output_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    frozen = sub.add_parser("freeze")
    frozen.add_argument("manifest", type=Path)
    frozen.add_argument("lock", type=Path)
    run = sub.add_parser("evaluate")
    run.add_argument("lock", type=Path)
    run.add_argument("output", type=Path)
    run.add_argument("--suricata")
    run.add_argument("--zeek")
    args = parser.parse_args()
    result = freeze(args.manifest, args.lock) if args.command == "freeze" else evaluate(
        args.lock, args.output, suricata=args.suricata, zeek=args.zeek)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
