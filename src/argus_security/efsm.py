"""Bounded, declarative EFSM runtime. No user supplied Python is evaluated."""

from __future__ import annotations

import json
import struct
import uuid
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from importlib.resources import files
from typing import Any, Mapping


Scalar = str | int | float | bool | None


@dataclass(frozen=True, slots=True)
class EFSMEvent:
    timestamp: datetime
    flow_id: str
    source_ip: str
    target_ip: str
    event: str
    destination_port: int | None = None
    features: Mapping[str, Scalar] = field(default_factory=dict)
    evidence_timestamp: datetime | None = None

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError("timestamp must be timezone aware")
        if self.evidence_timestamp is not None and self.evidence_timestamp.tzinfo is None:
            raise ValueError("evidence_timestamp must be timezone aware")
        if not self.flow_id or len(self.flow_id) > 256:
            raise ValueError("flow_id must contain 1 to 256 characters")


@dataclass(frozen=True, slots=True)
class TransitionRecord:
    timestamp: datetime
    rule_id: str
    flow_id: str
    source_ip: str
    target_ip: str
    destination_port: int | None
    event: str
    from_state: str
    to_state: str
    guard_results: tuple[dict[str, Any], ...]
    variables_before: dict[str, Scalar]
    variables_after: dict[str, Scalar]
    features: dict[str, Scalar]
    severity: str
    terminal: bool
    violation: bool
    dwell_ms: float
    feature_vector: tuple[float, ...] = ()
    path_code: int = 0
    guard_mask: int = 0
    evidence_timestamp: datetime | None = None
    capture_id: str | None = None
    ml_score: float | None = None
    transition_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["timestamp"] = self.timestamp.astimezone(timezone.utc).isoformat()
        value["evidence_timestamp"] = (self.evidence_timestamp.astimezone(timezone.utc).isoformat()
                                       if self.evidence_timestamp is not None else None)
        return value


def validate_rule(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate shape plus cross references before a rule can be activated."""
    try:
        import jsonschema
    except ImportError as error:
        raise RuntimeError("install argus-security[v1] for rule validation") from error
    schema = json.loads(files("argus_security").joinpath("efsm-rule.schema.json").read_text(encoding="utf-8"))
    try:
        jsonschema.Draft202012Validator(schema).validate(raw)
    except jsonschema.ValidationError as error:
        raise ValueError(f"invalid EFSM rule: {error.message}") from error
    rule = dict(raw)
    states = {state["id"] for state in rule["states"]}
    if len(states) != len(rule["states"]):
        raise ValueError("duplicate state id")
    if rule["initial_state"] not in states:
        raise ValueError("initial_state is not declared")
    names = set(rule["variables"])
    for transition in rule["transitions"]:
        if transition["from"] not in states or transition["to"] not in states:
            raise ValueError("transition references an unknown state")
        for guard in transition.get("guards", []):
            if guard["field"].startswith("state.") and guard["field"][6:] not in names:
                raise ValueError("guard references an unknown state variable")
            if guard["op"] == "in" and not isinstance(guard["value"], list):
                raise ValueError("in guard requires an array")
        for action in transition.get("actions", []):
            name = action["variable"]
            if name not in names:
                raise ValueError("action references an unknown state variable")
            if action["op"] == "increment" and not isinstance(rule["variables"][name], (float, int)):
                raise ValueError("increment requires a numeric variable")
            if action["op"] in {"set", "increment"} and "value" not in action:
                raise ValueError("set and increment require value")
            if action["op"] == "increment" and (isinstance(action["value"], bool) or not isinstance(action["value"], (float, int))):
                raise ValueError("increment requires a numeric value")
    return rule


def load_rule(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    content = source.read_text(encoding="utf-8")
    if source.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml
        except ImportError as error:
            raise RuntimeError("install argus-security[v1] for YAML rules") from error
        return validate_rule(yaml.safe_load(content))
    return validate_rule(json.loads(content))


@dataclass(frozen=True, slots=True)
class StateFeatureVector:
    """Little-endian 40-byte boundary type shared with the native core."""

    values: tuple[float, float, float, float, float, float, float, float]
    path_code: int
    guard_mask: int

    def pack(self) -> bytes:
        return struct.pack("<8fII", *self.values, self.path_code, self.guard_mask)

    @classmethod
    def unpack(cls, data: bytes) -> "StateFeatureVector":
        if len(data) != 40:
            raise ValueError("StateFeatureVector requires exactly 40 bytes")
        fields = struct.unpack("<8fII", data)
        return cls(fields[:8], fields[8], fields[9])


def _compare(actual: Scalar, op: str, expected: Scalar | list[Scalar]) -> bool:
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op == "in":
        return actual in expected if isinstance(expected, list) else False
    if isinstance(actual, bool) or isinstance(expected, bool):
        return False
    if not isinstance(actual, (int, float)) or not isinstance(expected, (int, float)):
        return False
    return {"gt": actual > expected, "gte": actual >= expected,
            "lt": actual < expected, "lte": actual <= expected}.get(op, False)


@dataclass(slots=True)
class _Flow:
    state: str
    variables: dict[str, Scalar]
    entered_at: datetime
    last_seen: datetime
    values: list[float]
    packet_count: int = 0
    payload_sum: float = 0.0
    payload_sum_sq: float = 0.0
    last_edge_id: int = 0
    repeat_count: int = 0
    path_code: int = 2166136261


class EFSMEngine:
    """O(1) indexed edge lookup and amortized O(1) bounded LRU flow state."""

    def __init__(self, rule: Mapping[str, Any], *, max_flows: int = 100_000, ttl_seconds: int = 300) -> None:
        if max_flows < 1 or ttl_seconds < 1:
            raise ValueError("max_flows and ttl_seconds must be positive")
        self.rule = validate_rule(rule)
        self.max_flows = max_flows
        self.ttl = timedelta(seconds=ttl_seconds)
        self.states = {item["id"]: item for item in self.rule["states"]}
        self.state_ids = {name: index + 1 for index, name in enumerate(self.states)}
        edges: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for transition in self.rule["transitions"]:
            bucket = edges.setdefault((transition["from"], transition["event"]), [])
            if len(bucket) >= 16:
                raise ValueError("at most 16 candidate transitions per state/event")
            bucket.append(transition)
        self.edges = edges
        self.edge_ids = {id(edge): index + 1 for index, edge in enumerate(self.rule["transitions"])}
        self.flows: OrderedDict[str, _Flow] = OrderedDict()
        self.evictions = 0
        self.session_id = uuid.uuid4().hex
        self.sequence = 0
        from .native_core import NativeFeatureEngine
        self.native = NativeFeatureEngine.from_environment()

    def close(self) -> None:
        if self.native is not None:
            self.native.close()

    def consume(self, event: EFSMEvent) -> TransitionRecord:
        now = event.timestamp.astimezone(timezone.utc)
        flow = self.flows.get(event.flow_id)
        if flow is not None and (now < flow.last_seen or now - flow.last_seen > self.ttl):
            if now < flow.last_seen:
                raise ValueError("out-of-order event for flow")
            del self.flows[event.flow_id]
            flow = None
        if flow is None:
            if len(self.flows) >= self.max_flows:
                self.flows.popitem(last=False)
                self.evictions += 1
            flow = _Flow(self.rule["initial_state"], dict(self.rule["variables"]), now, now, [0.0] * 8)
            self.flows[event.flow_id] = flow
        else:
            self.flows.move_to_end(event.flow_id)

        interval_ms = max(0.0, (now - flow.last_seen).total_seconds() * 1000)
        before = dict(flow.variables)
        old_state = flow.state
        dwell_ms = max(0.0, (now - flow.entered_at).total_seconds() * 1000)
        guard_results: list[dict[str, Any]] = []
        guard_mask = 0
        guard_index = 0
        selected = None
        reset_window = False
        for edge in self.edges.get((old_state, event.event), ()):
            passed = True
            for guard in edge.get("guards", ()):
                namespace, name = guard["field"].split(".", 1)
                actual = (dwell_ms if name == "state_dwell_ms" else event.features.get(name)) if namespace == "event" else flow.variables.get(name)
                matched = _compare(actual, guard["op"], guard["value"])
                guard_results.append({"field": guard["field"], "op": guard["op"],
                                      "expected": guard["value"], "actual": actual, "passed": matched})
                if matched and guard_index < 32:
                    guard_mask |= 1 << guard_index
                guard_index += 1
                passed &= matched
            if passed:
                selected = edge
                break
        if selected is not None:
            reset_window = any(action["op"] == "reset" for action in selected.get("actions", ()))
            for action in selected.get("actions", ()):
                name = action["variable"]
                if action["op"] == "reset":
                    flow.variables[name] = self.rule["variables"][name]
                elif action["op"] == "set":
                    flow.variables[name] = action["value"]
                else:
                    flow.variables[name] = flow.variables[name] + action["value"]  # type: ignore[operator]
            flow.state = selected["to"]
            if flow.state != old_state or reset_window:
                flow.entered_at = now
        flow.last_seen = now
        edge_id = self.edge_ids[id(selected)] if selected is not None else 0
        flow.path_code = ((flow.path_code ^ edge_id) * 16777619) & 0xFFFFFFFF
        flow.repeat_count = flow.repeat_count + 1 if edge_id == flow.last_edge_id else 1
        flow.last_edge_id = edge_id
        payload = event.features.get("payload_length", 0)
        payload_length = float(payload) if isinstance(payload, (int, float)) and not isinstance(payload, bool) else 0.0
        flow.packet_count += 1
        flow.payload_sum += payload_length
        flow.payload_sum_sq += payload_length * payload_length
        mean = flow.payload_sum / flow.packet_count
        variance = max(0.0, flow.payload_sum_sq / flow.packet_count - mean * mean)
        flags = event.features.get("protocol_flags", 0)
        flow.values[0] = dwell_ms
        flow.values[1] = interval_ms
        flow.values[2] = payload_length
        flow.values[3] = mean
        flow.values[4] = variance
        flow.values[5] = float(flow.variables.get("failures", 0) or 0)
        flow.values[6] = float(flow.repeat_count)
        flow.values[7] = float(flags) if isinstance(flags, (float, int)) and not isinstance(flags, bool) else 0.0
        vector = StateFeatureVector(tuple(flow.values), flow.path_code, guard_mask)
        if self.native is not None:
            native_vector = self.native.update(
                flow_id=event.flow_id, timestamp_us=int(now.timestamp() * 1_000_000),
                payload_length=max(0, min(int(payload_length), 0xFFFFFFFF)), edge_id=edge_id,
                guard_mask=guard_mask, state_id=self.state_ids[flow.state],
                flags=max(0, min(int(flow.values[7]), 255)),
                auth_flags=(1 if event.event == "ssh_failed" else 0) | (2 if reset_window else 0)
                           | (4 if reset_window else 0),
            )
            if native_vector is not None:
                vector = native_vector
        state = self.states[flow.state]
        self.sequence += 1
        return TransitionRecord(
            timestamp=now, rule_id=self.rule["id"], flow_id=event.flow_id,
            source_ip=event.source_ip, target_ip=event.target_ip,
            destination_port=event.destination_port, event=event.event,
            from_state=old_state, to_state=flow.state,
            guard_results=tuple(guard_results), variables_before=before,
            variables_after=dict(flow.variables), features=dict(event.features),
            severity=state.get("severity", "info"), terminal=bool(state.get("terminal", False) and old_state != flow.state),
            violation=selected is None, dwell_ms=dwell_ms,
            feature_vector=vector.values, path_code=vector.path_code, guard_mask=vector.guard_mask,
            evidence_timestamp=event.evidence_timestamp,
            transition_id=f"{self.session_id}:{self.sequence}",
        )
