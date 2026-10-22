"""Versioned local REST API for EFSM investigation and dashboard data."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import ipaddress
import re
import threading
from contextlib import asynccontextmanager
from collections import OrderedDict, deque
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .analytics import SEVERITY, VariableAnomalyModel, cluster_incidents, risk_score
from .efsm import EFSMEngine, EFSMEvent, TransitionRecord, load_rule, validate_rule
from .forensics import TransitionJournal
from .geo import GeoEnricher
from .pcap_window import PacketWindowRecorder
from .packet_inspection import PacketStore
from .network import parse_frame
from .readers import PacketFrame
from .query import QueryFilters, translate
from .response import ActionAudit, FirewallDriver, ResponseHooks
from .security import IntegrityMonitor, verify_signature


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EventRequest(StrictModel):
    timestamp: datetime
    flow_id: str = Field(min_length=1, max_length=256)
    source_ip: str
    target_ip: str
    event: str = Field(min_length=1, max_length=64)
    destination_port: int | None = Field(default=None, ge=1, le=65535)
    features: dict[str, str | int | float | bool | None] = Field(default_factory=dict, max_length=32)
    packet_b64: str | None = Field(default=None, max_length=90_000)

    @field_validator("timestamp")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamp needs timezone")
        return value.astimezone(timezone.utc)

    @field_validator("source_ip", "target_ip")
    @classmethod
    def ip_address(cls, value: str) -> str:
        import ipaddress
        return str(ipaddress.ip_address(value))


class EventResponse(StrictModel):
    transition: dict[str, Any]
    anomaly_score: float | None
    response_actions: list[dict[str, Any]]
    capture_id: str | None


class QueryRequest(StrictModel):
    text: str = Field(min_length=1, max_length=500)


class QueryResponse(StrictModel):
    source: str
    filters: QueryFilters
    transitions: list[dict[str, Any]]


class RuleResponse(StrictModel):
    rule: dict[str, Any]
    active_flows: int


class SignedRuleRequest(StrictModel):
    rule: dict[str, Any]
    signature_b64: str = Field(min_length=80, max_length=120)


class BaselineResponse(StrictModel):
    trained_rows: int
    feature_names: tuple[str, ...]


class ArmedRequest(StrictModel):
    armed: bool


class UnblockRequest(StrictModel):
    source_ip: str

    @field_validator("source_ip")
    @classmethod
    def valid_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))


@dataclass(slots=True)
class AppConfig:
    rule_path: Path
    database_path: Path
    capture_dir: Path
    token: str | None = None
    geoip_db: Path | None = None
    threat_feed: Path | None = None
    capture_enabled: bool = False
    response_enabled: bool = False
    public_key_path: Path | None = None
    manifest_path: Path | None = None
    integrity_root: Path | None = None
    management_ips: tuple[str, ...] = ()
    max_active_blocks: int = 256


def _record_from_dict(raw: dict[str, Any]) -> TransitionRecord:
    return TransitionRecord(
        timestamp=datetime.fromisoformat(raw["timestamp"]), rule_id=raw["rule_id"],
        flow_id=raw["flow_id"], source_ip=raw["source_ip"], target_ip=raw["target_ip"],
        destination_port=raw.get("destination_port"), event=raw["event"],
        from_state=raw["from_state"], to_state=raw["to_state"],
        guard_results=tuple(raw["guard_results"]), variables_before=raw["variables_before"],
        variables_after=raw["variables_after"], features=raw["features"],
        severity=raw["severity"], terminal=raw["terminal"], violation=raw["violation"],
        dwell_ms=raw["dwell_ms"],
        feature_vector=tuple(raw.get("feature_vector", ())), path_code=raw.get("path_code", 0),
        guard_mask=raw.get("guard_mask", 0),
        evidence_timestamp=datetime.fromisoformat(raw["evidence_timestamp"]) if raw.get("evidence_timestamp") else None,
        capture_id=raw.get("capture_id"), ml_score=raw.get("ml_score"),
        transition_id=raw.get("transition_id"),
    )


def create_app(config: AppConfig) -> FastAPI:
    if config.response_enabled and (not config.token or not config.public_key_path or not config.manifest_path):
        raise ValueError("active response requires token, public key, and signed manifest")
    if config.response_enabled and not config.management_ips:
        raise ValueError("active response requires at least one management IP allowlist entry")
    lock = threading.RLock()
    engine = EFSMEngine(load_rule(config.rule_path))
    journal = TransitionJournal(config.database_path, audit_path=config.database_path.with_suffix(".audit.zst"))
    journal.start_worker()
    anomaly = VariableAnomalyModel()
    geo = GeoEnricher(config.geoip_db, config.threat_feed)
    recorder = PacketWindowRecorder(config.capture_dir) if config.capture_enabled else None
    packets = PacketStore(config.database_path.with_suffix(".packets.sqlite")) if config.capture_enabled else None
    audit = ActionAudit(config.database_path.with_suffix(".prevention.jsonl"))
    firewall = FirewallDriver(enabled=config.response_enabled,
                              management_ips=("127.0.0.1", "::1", *config.management_ips),
                              max_active_blocks=config.max_active_blocks, audit=audit)
    hooks = ResponseHooks([firewall], threshold=65)
    public_key = config.public_key_path.read_bytes() if config.public_key_path else None
    integrity = (IntegrityMonitor(config.integrity_root or Path.cwd(), config.manifest_path, public_key)
                 if config.manifest_path is not None and public_key is not None else None)
    if integrity is not None:
        integrity.start()
    recent: deque[TransitionRecord] = deque(maxlen=5000)
    anomalies: dict[str, float] = {}
    activity: OrderedDict[tuple[str, str], deque[datetime]] = OrderedDict()

    def authorize(authorization: str | None = Header(default=None)) -> None:
        if config.token and not hmac.compare_digest(authorization or "", f"Bearer {config.token}"):
            raise HTTPException(status_code=401, detail="bearer token required")

    def snapshot(*, days: int = 7, limit: int = 5000) -> list[TransitionRecord]:
        journal.flush(limit=10_000)
        now = datetime.now(timezone.utc)
        filters = {"since": (now - timedelta(days=days)).isoformat(), "until": now.isoformat()}
        return [_record_from_dict(item) for item in journal.search(filters, limit=limit)]

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        try:
            yield
        finally:
            with lock:
                if recorder:
                    recorder.finalize_all()
                journal.close()
                engine.close()
                geo.close()
                if packets is not None:
                    packets.close()
                if integrity is not None:
                    integrity.close()

    app = FastAPI(title="ARGUS EFSM API", version="1.0.0-dev", docs_url="/api/docs", lifespan=lifespan)

    @app.get("/api/v1/health", dependencies=[Depends(authorize)])
    def health() -> dict[str, Any]:
        with lock:
            sensor_health = None
            health_path = config.database_path.with_suffix(".health.json")
            if health_path.is_file():
                try:
                    sensor_health = json.loads(health_path.read_text(encoding="utf-8"))
                    updated = datetime.fromisoformat(sensor_health["updated_at"])
                    sensor_health["stale"] = datetime.now(timezone.utc) - updated > timedelta(seconds=5)
                except (OSError, ValueError, KeyError, TypeError):
                    sensor_health = {"stale": True, "error": "sensor telemetry unavailable"}
            return {"status": "compromised" if integrity is not None and integrity.status != "healthy" else "ok",
                    "active_rule": engine.rule["id"], "active_flows": len(engine.flows),
                    "journal_backlog": len(journal.queue), "journal_dropped": journal.dropped,
                    "audit_error": journal.audit_error,
                    "baseline_trained": anomaly.model is not None, "capture_enabled": recorder is not None,
                    "response_enabled": config.response_enabled,
                    "response_armed": bool(firewall.armed) and (integrity is None or integrity.status == "healthy"),
                    "active_blocks": len(firewall.active_blocks), "prevention_audit_head": audit.head,
                    "sensor": sensor_health,
                    "integrity": integrity.status if integrity is not None else "unconfigured",
                    "integrity_detail": integrity.detail if integrity is not None else []}

    @app.get("/api/v1/prevention", dependencies=[Depends(authorize)])
    def prevention_status() -> dict[str, Any]:
        with lock:
            return {"configured": firewall.enabled, "armed": bool(firewall.armed),
                    "effective_armed": bool(firewall.armed) and
                    (integrity is None or integrity.status == "healthy"),
                    "active_blocks": len(firewall.active_blocks),
                    "max_active_blocks": firewall.max_active_blocks,
                    "management_ips": firewall.management_ips, "audit_head": audit.head}

    @app.post("/api/v1/prevention/armed", dependencies=[Depends(authorize)])
    def set_prevention_armed(body: ArmedRequest) -> dict[str, Any]:
        with lock:
            if not config.response_enabled:
                raise HTTPException(status_code=409, detail="active response is not configured")
            if body.armed and integrity is not None and integrity.status != "healthy":
                raise HTTPException(status_code=503, detail="file integrity check failed")
            audit.append("arm" if body.armed else "disarm", "local", "applied")
            firewall.armed = body.armed
            return {"armed": firewall.armed, "audit_head": audit.head}

    @app.post("/api/v1/prevention/unblock", dependencies=[Depends(authorize)])
    def manual_unblock(body: UnblockRequest) -> dict[str, Any]:
        with lock:
            if not config.response_enabled:
                raise HTTPException(status_code=409, detail="active response is not configured")
            return firewall.unblock(body.source_ip, operator="api")

    @app.get("/api/v1/rules", response_model=RuleResponse, dependencies=[Depends(authorize)])
    def get_rule() -> RuleResponse:
        with lock:
            return RuleResponse(rule=engine.rule, active_flows=len(engine.flows))

    @app.post("/api/v1/rules", response_model=RuleResponse, dependencies=[Depends(authorize)])
    def activate_rule(body: SignedRuleRequest) -> RuleResponse:
        nonlocal engine
        if public_key is None:
            raise HTTPException(status_code=503, detail="rule updates require a configured Ed25519 public key")
        try:
            verify_signature(body.rule, body.signature_b64, public_key)
            valid = validate_rule(body.rule)
            replacement = EFSMEngine(valid)
        except (ValueError, RuntimeError) as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        with lock:
            if integrity is not None and integrity.status != "healthy":
                raise HTTPException(status_code=503, detail="file integrity check failed")
            config.rule_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = config.rule_path.with_suffix(".tmp")
            temporary.write_text(json.dumps(valid, indent=2), encoding="utf-8")
            temporary.replace(config.rule_path)
            engine.close()
            engine = replacement
            return RuleResponse(rule=engine.rule, active_flows=0)

    @app.post("/api/v1/events", response_model=EventResponse, dependencies=[Depends(authorize)])
    def ingest_event(body: EventRequest) -> EventResponse:
        packet = None
        if body.packet_b64 is not None:
            if recorder is None:
                raise HTTPException(status_code=409, detail="packet recorder is disabled")
            try:
                packet = base64.b64decode(body.packet_b64, validate=True)
            except binascii.Error as error:
                raise HTTPException(status_code=422, detail="invalid packet_b64") from error
            if len(packet) > 65535:
                raise HTTPException(status_code=422, detail="packet exceeds PCAP snap length")
        event = EFSMEvent(timestamp=body.timestamp, flow_id=body.flow_id, source_ip=body.source_ip,
                          target_ip=body.target_ip, event=body.event,
                          destination_port=body.destination_port, features=body.features)
        frame = PacketFrame(body.timestamp, packet) if packet is not None else None
        summary = parse_frame(frame) if frame is not None else None
        if frame is not None and (summary is None or summary.source_ip != body.source_ip or summary.target_ip != body.target_ip):
            raise HTTPException(status_code=422, detail="packet headers do not match event source and target")
        with lock:
            if integrity is not None and integrity.status != "healthy":
                raise HTTPException(status_code=503, detail="file integrity check failed")
            if len(journal.queue) >= journal.queue_limit:
                raise HTTPException(status_code=503, detail="journal queue full")
            if packet is not None and recorder is not None:
                recorder.ingest(event.timestamp, packet)
            try:
                record = engine.consume(event)
            except ValueError as error:
                raise HTTPException(status_code=422, detail=str(error)) from error
            if frame is not None and summary is not None and packets is not None:
                packets.add(frame, summary, efsm_state=record.to_state, violation=record.violation)
            recent.append(record)
            score = anomaly.score(record) if not record.violation else None
            if score is not None:
                anomalies[record.flow_id] = score
            capture_id = None
            if recorder is not None and (record.violation or record.terminal or (score or 0) > 0.5):
                capture_id = f"{record.rule_id}-{int(record.timestamp.timestamp())}-{len(recent)}"
                if not recorder.trigger(capture_id, record.timestamp):
                    capture_id = None
            record = replace(record, capture_id=capture_id, ml_score=score)
            journal.append(record)
            key = (record.source_ip, record.target_ip)
            if key not in activity and len(activity) >= 100_000:
                activity.popitem(last=False)
            times = activity.setdefault(key, deque(maxlen=256))
            activity.move_to_end(key)
            times.append(record.timestamp)
            while times and times[0] < record.timestamp - timedelta(seconds=120):
                times.popleft()
            duration = max(1.0, (times[-1] - times[0]).total_seconds())
            velocity_weight = min(1.0, len(times) / duration * 2)
            incident_risk = round(100 * (0.4 * SEVERITY[record.severity] + 0.25 * velocity_weight
                                          + 0.2 * 0.5 + 0.15 * (score or 0)), 1)
            actions = hooks.trigger(record, incident_risk)
            return EventResponse(transition=record.to_dict(), anomaly_score=score,
                                 response_actions=actions, capture_id=capture_id)

    @app.get("/api/v1/alerts", dependencies=[Depends(authorize)])
    def alerts(since: datetime | None = None, until: datetime | None = None,
               attack_vector: str | None = None, min_risk: float = Query(default=0, ge=0, le=100),
               limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        start = since or now - timedelta(days=7)
        end = until or now
        if start.tzinfo is None or end.tzinfo is None or start > end:
            raise HTTPException(status_code=422, detail="valid timezone-aware time window required")
        filters: dict[str, Any] = {"since": start.isoformat(), "until": end.isoformat()}
        if attack_vector:
            filters["rule_id"] = attack_vector
        with lock:
            journal.flush(limit=journal.queue_limit)
            rows = journal.search(filters, limit=5000)
        selected = []
        for row in rows:
            if not (row["terminal"] or row["violation"]):
                continue
            record = _record_from_dict(row)
            score, _ = risk_score([record], anomaly_score=record.ml_score or 0.0)
            if score < min_risk:
                continue
            selected.append({"id": row["id"], "timestamp": row["timestamp"],
                             "attack_vector": row["rule_id"], "risk_score": score,
                             "severity": row["severity"], "source_ip": row["source_ip"],
                             "target_ip": row["target_ip"], "flow_id": row["flow_id"],
                             "efsm_state": row["to_state"], "ml_score": row.get("ml_score"),
                             "capture_id": row.get("capture_id")})
            if len(selected) >= limit:
                break
        return {"alerts": selected, "count": len(selected), "scanned": len(rows),
                "truncated_scan": len(rows) == 5000}

    @app.get("/api/v1/alerts/{transition_id}", dependencies=[Depends(authorize)])
    def alert_detail(transition_id: int) -> dict[str, Any]:
        with lock:
            journal.flush(limit=journal.queue_limit)
            row = journal.get(transition_id)
            if row is None or not (row["terminal"] or row["violation"]):
                raise HTTPException(status_code=404, detail="alert not found")
            stamp = datetime.fromisoformat(row["timestamp"])
            nearby = (packets.evidence(row["source_ip"], row["target_ip"],
                                       (stamp - timedelta(seconds=15)).isoformat(),
                                       (stamp + timedelta(seconds=15)).isoformat())
                      if packets is not None else [])
            capture_id = row.get("capture_id")
            capture_path = config.capture_dir / f"{capture_id}.pcap" if capture_id else None
            return {"alert": row, "timeline": journal.timeline(row["flow_id"]),
                    "packets": nearby, "pcap": {"id": capture_id,
                    "status": "ready" if capture_path and capture_path.is_file() else "pending" if capture_id else "unavailable"}}

    @app.get("/api/v1/transitions", dependencies=[Depends(authorize)])
    def transitions(since: datetime, until: datetime, rule_id: str | None = None,
                    source_ip: str | None = None, destination_port: int | None = None,
                    limit: int = Query(default=500, ge=1, le=5000)) -> list[dict[str, Any]]:
        filters = QueryFilters(since=since, until=until, rule_id=rule_id, source_ip=source_ip,
                               destination_port=destination_port)
        with lock:
            journal.flush(limit=10_000)
            return journal.search(filters.database_filters(), limit=limit)

    @app.get("/api/v1/timeline/{flow_id}", dependencies=[Depends(authorize)])
    def timeline(flow_id: str, limit: int = Query(default=1000, ge=1, le=5000)) -> dict[str, Any]:
        with lock:
            journal.flush(limit=10_000)
            return {"flow_id": flow_id, "steps": journal.timeline(flow_id, limit=limit)}

    @app.post("/api/v1/query", response_model=QueryResponse, dependencies=[Depends(authorize)])
    def natural_query(body: QueryRequest) -> QueryResponse:
        filters, source = translate(body.text, active_rule=engine.rule["id"])
        with lock:
            journal.flush(limit=10_000)
            rows = journal.search(filters.database_filters())
        return QueryResponse(source=source, filters=filters, transitions=rows)

    @app.post("/api/v1/baseline/train", response_model=BaselineResponse, dependencies=[Depends(authorize)])
    def train_baseline() -> BaselineResponse:
        from .analytics import FEATURE_NAMES
        with lock:
            records = [item for item in snapshot() if not item.violation]
            try:
                count = anomaly.fit(records)
            except ValueError as error:
                raise HTTPException(status_code=422, detail=str(error)) from error
        return BaselineResponse(trained_rows=count, feature_names=FEATURE_NAMES)

    @app.get("/api/v1/incidents", dependencies=[Depends(authorize)])
    def incidents() -> dict[str, Any]:
        with lock:
            cards = cluster_incidents(snapshot(), anomalies=anomalies)
        return {"incidents": [card.to_dict() for card in cards], "count": len(cards)}

    @app.get("/api/v1/analytics/paths", dependencies=[Depends(authorize)])
    def paths() -> dict[str, Any]:
        with lock:
            records = snapshot()
        counts: dict[tuple[str, str], int] = {}
        for item in records:
            if item.from_state != item.to_state:
                key = (item.from_state, item.to_state)
                counts[key] = counts.get(key, 0) + 1
        return {"links": [{"source": source, "target": target, "value": count}
                          for (source, target), count in counts.items()]}

    @app.get("/api/v1/analytics/heatmap", dependencies=[Depends(authorize)])
    def heatmap() -> dict[str, Any]:
        with lock:
            records = snapshot()
        midpoint = datetime.now(timezone.utc) - timedelta(hours=24)
        cells: dict[tuple[str, str], dict[str, int]] = {}
        for item in records:
            key = (item.from_state, item.to_state)
            cell = cells.setdefault(key, {"baseline": 0, "live": 0})
            cell["live" if item.timestamp >= midpoint else "baseline"] += 1
        return {"cells": [{"from": source, "to": target, **value} for (source, target), value in cells.items()],
                "baseline_window": "previous six days", "live_window": "last 24 hours"}

    @app.get("/api/v1/analytics/geo", dependencies=[Depends(authorize)])
    def geo_map() -> dict[str, Any]:
        with lock:
            records = snapshot()
            counts: dict[str, int] = {}
            for item in records:
                if item.terminal:
                    counts[item.source_ip] = counts.get(item.source_ip, 0) + 1
            points = [{**geo.enrich(ip), "count": count} for ip, count in counts.items()]
        return {"points": points, "geolocation_available": geo.reader is not None}

    @app.get("/api/v1/pcap/{capture_id}", dependencies=[Depends(authorize)])
    def capture(capture_id: str) -> FileResponse:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", capture_id):
            raise HTTPException(status_code=404, detail="capture not found")
        path = config.capture_dir / f"{capture_id}.pcap"
        if not path.is_file():
            raise HTTPException(status_code=404, detail="capture not found or post-window still open")
        return FileResponse(path, media_type="application/vnd.tcpdump.pcap")

    @app.get("/api/v1/packets", dependencies=[Depends(authorize)])
    def packet_list(display_filter: str = "", limit: int = Query(default=500, ge=1, le=5000)) -> dict[str, Any]:
        if packets is None:
            raise HTTPException(status_code=409, detail="packet inspection is disabled")
        try:
            return {"packets": packets.list(display_filter, limit=limit)}
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error

    @app.get("/api/v1/packets/{number}", dependencies=[Depends(authorize)])
    def packet_detail(number: int) -> dict[str, Any]:
        item = packets.detail(number) if packets is not None else None
        if item is None:
            raise HTTPException(status_code=404, detail="packet not found")
        return item

    @app.get("/api/v1/packets/{number}/stream", dependencies=[Depends(authorize)])
    def packet_stream(number: int) -> dict[str, Any]:
        try:
            item = packets.stream(number) if packets is not None else None
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        if item is None:
            raise HTTPException(status_code=404, detail="packet not found")
        return item

    return app
