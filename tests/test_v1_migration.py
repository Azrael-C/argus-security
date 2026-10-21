import base64
import json
from datetime import datetime, timedelta, timezone
from dataclasses import replace
import sqlite3
from argparse import Namespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP, wrpcap

from argus_security.api import AppConfig, create_app
from argus_security.efsm import EFSMEngine, EFSMEvent, StateFeatureVector, load_rule
from argus_security.forensics import TransitionJournal
from argus_security.network import parse_frame
from argus_security.ml_runtime import AutoencoderModel, BatchInferenceWorker
from argus_security.models import EvidenceEvent
from argus_security.packet_inspection import PacketStore, compile_display_filter
from argus_security.pcap_window import PacketWindowRecorder
from argus_security.readers import PacketFrame
from argus_security.response import FirewallDriver, ResponseHooks
from argus_security.security import canonical_json, file_sha256, verify_manifest, verify_signature
from argus_security.sensor import LiveSensor
from argus_security.v1_cli import replay


RULE = "rules/ssh_bruteforce_v1.json"


def _event(at, name="ssh_failed"):
    return EFSMEvent(at, "10.0.0.2>10.0.0.10:22", "10.0.0.2", "10.0.0.10", name, 22)


def test_efsm_fifth_failure_terminal_and_window_reset():
    engine = EFSMEngine(load_rule(RULE))
    start = datetime(2026, 10, 21, tzinfo=timezone.utc)
    records = [engine.consume(_event(start + timedelta(seconds=i))) for i in range(5)]
    assert [item.to_state for item in records] == ["counting"] * 4 + ["alert"]
    assert sum(item.terminal for item in records) == 1
    assert records[-1].variables_after["failures"] == 5
    assert len(records[-1].feature_vector) == 8
    assert records[-1].path_code != 0
    assert not engine.consume(_event(start + timedelta(seconds=5))).terminal
    assert engine.consume(_event(start + timedelta(seconds=6), "ssh_accepted")).to_state == "observing"
    assert engine.consume(_event(start + timedelta(seconds=7))).variables_after["failures"] == 1
    engine.close()

    engine = EFSMEngine(load_rule(RULE))
    engine.consume(_event(start))
    reset = engine.consume(_event(start + timedelta(seconds=61)))
    assert reset.variables_after["failures"] == 1
    assert reset.to_state == "counting"
    after_gap = [engine.consume(_event(start + timedelta(seconds=62 + i))) for i in range(4)]
    assert after_gap[-1].terminal
    engine.close()


def test_fixed_feature_serialization_and_bounded_journal(tmp_path):
    vector = StateFeatureVector((1., 2., 3., 4., 5., 6., 7., 8.), 12, 3)
    assert StateFeatureVector.unpack(vector.pack()) == vector
    engine = EFSMEngine(load_rule(RULE), max_flows=1)
    record = engine.consume(_event(datetime.now(timezone.utc)))
    journal = TransitionJournal(tmp_path / "events.sqlite", queue_limit=1, audit_path=tmp_path / "audit.zst")
    assert journal.append(record)
    assert not journal.append(record)
    assert journal.dropped == 1
    assert journal.flush() == 1
    assert journal.timeline(record.flow_id)[0]["guard_mask"] == record.guard_mask
    journal.close()
    engine.close()
    assert (tmp_path / "audit.zst").stat().st_size > 0


def test_packet_inspection_filter_stream_and_capture(tmp_path):
    start = datetime(2026, 10, 21, tzinfo=timezone.utc)
    raw = bytes(Ether() / IP(src="10.0.0.2", dst="10.0.0.10") /
                TCP(sport=40100, dport=22, flags="PA", seq=100) / b"hello")
    frame = PacketFrame(start, raw)
    summary = parse_frame(frame)
    assert summary is not None and summary.payload_length == 5
    assert summary.event_name == "tcp_data"
    packets = PacketStore(tmp_path / "packets.sqlite")
    number = packets.add(frame, summary, efsm_state="counting", violation=True)
    assert packets.list("ip.src == 10.0.0.2 and guard.violation == true")[0]["no"] == number
    assert packets.detail(number)["bytes"]["rows"]
    assert packets.stream(number)["ascii"] == "hello"
    packets.close()
    try:
        compile_display_filter("ip.src == 10.0.0.2 or 1 == 1")
    except ValueError:
        pass
    else:
        raise AssertionError("unsafe display filter accepted")

    recorder = PacketWindowRecorder(tmp_path / "captures", pre_seconds=1, post_seconds=1)
    recorder.ingest(start, raw)
    assert recorder.trigger("test", start)
    saved = recorder.ingest(start + timedelta(seconds=1), raw)
    assert len(saved) == 1
    assert saved[0].read_bytes()[:4] == b"\xd4\xc3\xb2\xa1"


def test_signed_rule_and_manifest_reject_tampering(tmp_path):
    private = Ed25519PrivateKey.generate()
    public_bytes = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    rule = load_rule(RULE)
    signature = base64.b64encode(private.sign(canonical_json(rule))).decode()
    verify_signature(rule, signature, public_bytes)
    tampered = {**rule, "id": "OTHER"}
    try:
        verify_signature(tampered, signature, public_bytes)
    except ValueError:
        pass
    else:
        raise AssertionError("tampered rule accepted")
    file = tmp_path / "sensor.py"
    file.write_text("original", encoding="utf-8")
    manifest = {"files": [{"path": "sensor.py", "sha256": file_sha256(file)}]}
    manifest["signature"] = base64.b64encode(private.sign(canonical_json(manifest))).decode()
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    assert verify_manifest(tmp_path, path, public_bytes) == []
    file.write_text("changed", encoding="utf-8")
    assert verify_manifest(tmp_path, path, public_bytes) == ["sensor.py"]


def test_api_transition_timeline_query_and_packet_panes(tmp_path):
    rule_file = tmp_path / "rule.json"
    rule_file.write_text(json.dumps(load_rule(RULE)), encoding="utf-8")
    app = create_app(AppConfig(rule_file, tmp_path / "events.sqlite", tmp_path / "captures",
                               capture_enabled=True))
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=10)
    raw = bytes(Ether() / IP(src="10.0.0.2", dst="10.0.0.10") /
                TCP(sport=40000, dport=22, flags="S"))
    with TestClient(app) as client:
        for index in range(5):
            body = {"timestamp": (start + timedelta(seconds=index)).isoformat(),
                    "flow_id": "10.0.0.2>10.0.0.10:22", "source_ip": "10.0.0.2",
                    "target_ip": "10.0.0.10", "event": "ssh_failed", "destination_port": 22}
            if index == 0:
                body["packet_b64"] = base64.b64encode(raw).decode()
            response = client.post("/api/v1/events", json=body)
            assert response.status_code == 200, response.text
        assert response.json()["transition"]["terminal"] is True
        assert response.json()["response_actions"][0]["status"] == "dry_run"
        timeline = client.get("/api/v1/timeline/10.0.0.2>10.0.0.10:22")
        assert len(timeline.json()["steps"]) == 5
        query = client.post("/api/v1/query", json={"text": "Show SSH brute-force on port 22 in the last 2 hours"})
        assert query.status_code == 200
        assert len(query.json()["transitions"]) == 5
        assert len(client.get("/api/v1/incidents").json()["incidents"]) >= 1
        packet_list = client.get("/api/v1/packets").json()["packets"]
        assert len(packet_list) == 1
        detail = client.get(f"/api/v1/packets/{packet_list[0]['no']}").json()
        assert detail["tree"][0]["name"] == "Ethernet"


def test_cpu_ml_worker_and_live_auth_pipeline(tmp_path):
    artifact = {"w1": [0.] * 32, "b1": [0.] * 4, "w2": [0.] * 32,
                "b2": [0.] * 8, "center": [0.] * 8, "scale": [1.] * 8, "threshold": 0.5}
    model_path = tmp_path / "model.json"
    model_path.write_text(json.dumps(artifact), encoding="utf-8")
    worker = BatchInferenceWorker(AutoencoderModel.load(model_path), pattern=b"bad")
    assert worker.submit((1.,) * 8, b"bad payload")
    worker.close()
    assert worker.processed == 1
    assert worker.last["backend"] == "cpu"
    assert worker.last["dpi_match"] is True

    database = tmp_path / "live.sqlite"
    sensor = LiveSensor(interface="unused", target_ip="10.0.0.10", rule=load_rule(RULE),
                        database=database, capture_dir=tmp_path / "captures")
    start = datetime.now(timezone.utc)
    for i in range(5):
        sensor._process_auth(EvidenceEvent(start + timedelta(seconds=i), "ssh_failed",
                                           "10.0.0.2", "10.0.0.10"))
    sensor.close()
    assert sensor.metrics["terminal_transitions"] == 1
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM transitions").fetchone()[0] == 5


def test_live_writer_drains_and_active_response_requires_integrity(tmp_path):
    start = datetime.now(timezone.utc)
    raw = bytes(Ether() / IP(src="10.0.0.2", dst="10.0.0.10") /
                TCP(sport=40100, dport=22, flags="S"))
    frame = PacketFrame(start, raw)
    summary = parse_frame(frame)
    assert summary is not None
    database = tmp_path / "packets.sqlite"
    packets = PacketStore(database)
    packets.start_worker()
    for _ in range(100):
        assert packets.offer(frame, summary, efsm_state="observing", violation=False)
    packets.close()
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM packets").fetchone()[0] == 100

    try:
        LiveSensor(interface="unused", target_ip="10.0.0.10", rule=load_rule(RULE),
                   database=tmp_path / "live.sqlite", capture_dir=tmp_path / "captures",
                   enable_response=True)
    except ValueError as error:
        assert "signed integrity manifest" in str(error)
    else:
        raise AssertionError("active response accepted without an integrity manifest")


def test_response_cooldown_is_bounded():
    engine = EFSMEngine(load_rule(RULE))
    start = datetime.now(timezone.utc)
    terminal = [engine.consume(_event(start + timedelta(seconds=i))) for i in range(5)][-1]
    assert terminal.terminal
    hooks = ResponseHooks([FirewallDriver()], max_cooldown_keys=2)
    assert hooks.trigger(terminal, 100)[0]["status"] == "dry_run"
    assert hooks.trigger(terminal, 100)[0]["status"] == "cooldown"
    hooks.trigger(replace(terminal, source_ip="10.0.0.3"), 100)
    hooks.trigger(replace(terminal, source_ip="10.0.0.4"), 100)
    assert len(hooks.last_run) == 2
    assert hooks.trigger(terminal, 100)[0]["status"] == "dry_run"
    engine.close()


def test_live_terminal_response_tracks_failures_and_bounds_sources(tmp_path):
    sensor = LiveSensor(interface="unused", target_ip="10.0.0.10", rule=load_rule(RULE),
                        database=tmp_path / "live.sqlite", capture_dir=tmp_path / "captures")
    sensor.recent_limit = 2
    start = datetime.now(timezone.utc)
    for index in range(5):
        record = sensor.engine.consume(_event(start + timedelta(seconds=12 * index)))
        sensor._post_transition(record)
    assert record.terminal
    assert sensor.metrics["response_actions"] == 1
    assert len(sensor.recent[("10.0.0.2", "10.0.0.10")]) == 5
    sensor._post_transition(replace(record, source_ip="10.0.0.3"))
    sensor._post_transition(replace(record, source_ip="10.0.0.4"))
    assert len(sensor.recent) == 2
    sensor.close()


def test_api_rejects_unsigned_and_accepts_signed_rule(tmp_path):
    private = Ed25519PrivateKey.generate()
    public_bytes = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    key_path = tmp_path / "pub.key"
    key_path.write_bytes(public_bytes)
    rule = load_rule(RULE)
    rule_path = tmp_path / "active.json"
    rule_path.write_text(json.dumps(rule), encoding="utf-8")
    app = create_app(AppConfig(rule_path, tmp_path / "events.sqlite", tmp_path / "captures",
                               public_key_path=key_path))
    with TestClient(app) as client:
        bad = client.post("/api/v1/rules", json={"rule": rule,
                          "signature_b64": base64.b64encode(b"\0" * 64).decode()})
        assert bad.status_code == 422
        signature = base64.b64encode(private.sign(canonical_json(rule))).decode()
        good = client.post("/api/v1/rules", json={"rule": rule, "signature_b64": signature})
        assert good.status_code == 200, good.text


def test_v1_offline_replay_produces_timeline_and_targeted_pcap(tmp_path):
    start = datetime(2026, 10, 21, 12, 0, tzinfo=timezone.utc)
    packet = Ether() / IP(src="10.0.0.2", dst="10.0.0.10") / TCP(sport=40000, dport=22, flags="S")
    packet.time = start.timestamp()
    pcap = tmp_path / "traffic.pcap"
    wrpcap(str(pcap), [packet])
    auth = tmp_path / "auth.log"
    auth.write_text("".join(
        f"Oct 21 12:00:0{i} target sshd[100]: Failed password for demo from 10.0.0.2 port 40000 ssh2\n"
        for i in range(1, 6)
    ), encoding="utf-8")
    db = tmp_path / "replay.sqlite"
    result = replay(Namespace(auth_log=auth, pcap=pcap, rule=RULE, target="10.0.0.10", year=2026,
                              timezone="UTC", database=db, captures=tmp_path / "captures",
                              pre_seconds=15, post_seconds=15))
    assert result["terminal_transitions"] == 1
    assert result["transitions"] == 5
    assert result["packets"] == 1
    assert len(result["captures"]) == 1
    assert (tmp_path / "captures" / "transition-5.pcap").exists()
