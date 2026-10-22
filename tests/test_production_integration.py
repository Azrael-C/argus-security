"""Checks for the new live rule paths, analyst API, and mitigation guardrails."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP, wrpcap

from argus_security.api import AppConfig, create_app
from argus_security.benchmark import evaluate, freeze, verify_lock
from argus_security.efsm import load_rule
from argus_security.forensics import TransitionJournal
from argus_security.models import EvidenceEvent
from argus_security.readers import PacketFrame
from argus_security.response import ActionAudit, FirewallDriver
from argus_security.sensor import LiveSensor


def test_multivector_rules_detect_distinct_ports_and_accounts(tmp_path: Path) -> None:
    database = tmp_path / "live.sqlite"
    sensor = LiveSensor(interface="unused", target_ip="10.0.0.10",
                        rule=load_rule("rules/ssh_bruteforce_v1.json"),
                        database=database, capture_dir=tmp_path / "captures")
    start = datetime.now(timezone.utc).replace(microsecond=0)
    for index in range(20):
        packet = bytes(Ether() / IP(src="10.0.0.2", dst="10.0.0.10") /
                       TCP(sport=41000 + index, dport=1000 + index, flags="S"))
        sensor._process_frame(PacketFrame(start + timedelta(seconds=index), packet))
    for index in range(5):
        sensor._process_auth(EvidenceEvent(
            start + timedelta(seconds=index), "ssh_failed", f"10.0.0.{20 + index}",
            "10.0.0.10", username=f"account{index}"))
    sensor.close()
    with sqlite3.connect(database) as connection:
        terminal = connection.execute(
            "SELECT rule_id FROM transitions WHERE terminal=1 ORDER BY id"
        ).fetchall()
    assert terminal == [("PORT_SCAN_T1046",), ("PASSWORD_SPRAY_T1110_003",)]
    health = json.loads(database.with_suffix(".health.json").read_text())
    assert health["running"] is False
    assert health["active_rules"] == ["SSH_BRUTE_FORCE_V1", "PORT_SCAN_T1046", "PASSWORD_SPRAY_T1110_003"]
    assert health["multivector_evictions"] == 0


def test_prevention_allowlist_limit_unblock_and_audit(tmp_path: Path) -> None:
    path = tmp_path / "prevention.jsonl"
    audit = ActionAudit(path)
    firewall = FirewallDriver(enabled=True, armed=True, allow_private=True,
                              management_ips=("10.0.0.1",), max_active_blocks=1, audit=audit)
    with patch("argus_security.response.subprocess.run") as run:
        run.return_value.returncode = 0
        run.return_value.stderr = ""
        assert firewall.execute("10.0.0.1", "incident-1")["status"] == "skipped_management_ip"
        assert firewall.execute("10.0.0.2", "incident-2")["status"] == "applied"
        assert firewall.execute("10.0.0.3", "incident-3")["status"] == "block_limit"
        firewall.armed = False
        assert firewall.execute("10.0.0.4", "incident-4")["status"] == "dry_run"
        assert firewall.unblock("10.0.0.2", operator="analyst")["status"] == "removed"
        assert run.call_count == 2
    assert len(firewall.active_blocks) == 0
    assert ActionAudit(path).head == audit.head
    path.write_text(path.read_text().replace("incident-2", "altered"), encoding="utf-8")
    with pytest.raises(ValueError, match="audit chain"):
        ActionAudit(path)


def test_alert_filter_detail_and_pcap_link(tmp_path: Path) -> None:
    rule = tmp_path / "rule.json"
    rule.write_text(json.dumps(load_rule("rules/ssh_bruteforce_v1.json")), encoding="utf-8")
    app = create_app(AppConfig(rule, tmp_path / "events.sqlite", tmp_path / "captures",
                               capture_enabled=True))
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=15)
    with TestClient(app) as client:
        last = None
        for index in range(5):
            last = client.post("/api/v1/events", json={
                "timestamp": (start + timedelta(seconds=index)).isoformat(),
                "flow_id": "10.0.0.2>10.0.0.10:22", "source_ip": "10.0.0.2",
                "target_ip": "10.0.0.10", "event": "ssh_failed", "destination_port": 22,
            })
        assert last is not None and last.status_code == 200
        alerts = client.get("/api/v1/alerts", params={
            "attack_vector": "SSH_BRUTE_FORCE_V1", "min_risk": 50,
        }).json()["alerts"]
        assert len(alerts) == 1
        assert alerts[0]["capture_id"] == last.json()["capture_id"]
        detail = client.get(f"/api/v1/alerts/{alerts[0]['id']}").json()
        assert len(detail["timeline"]) == 5
        assert detail["alert"]["ml_score"] is None
        assert detail["pcap"]["status"] == "pending"
        assert client.get("/api/v1/alerts", params={"min_risk": 99}).json()["count"] == 0
        assert client.post("/api/v1/prevention/armed", json={"armed": True}).status_code == 409
    assert (tmp_path / "captures" / f"{alerts[0]['capture_id']}.pcap").is_file()


def test_frozen_eve_harness_detects_scan_and_spray(tmp_path: Path) -> None:
    start = datetime(2026, 10, 21, 12, 0, tzinfo=timezone.utc)
    packets = []
    for index in range(20):
        packet = (Ether() / IP(src="10.0.0.2", dst="10.0.0.10") /
                  TCP(sport=41000 + index, dport=1000 + index, flags="S"))
        packet.time = (start + timedelta(seconds=index)).timestamp()
        packets.append(packet)
    pcap = tmp_path / "scenario.pcap"
    wrpcap(str(pcap), packets)
    log = tmp_path / "auth.log"
    log.write_text("".join(
        f"Oct 21 12:00:{20 + index:02d} target sshd[100]: Failed password for account{index} "
        f"from 10.0.0.{20 + index} port 40000 ssh2\n"
        for index in range(5)), encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({
        "schema_version": 1,
        "thresholds": {"min_precision": 0.9, "min_recall": 0.9,
                       "max_false_alerts_per_hour": 0, "max_p99_processing_ms": 1000},
        "scenarios": [{"id": "scan-and-spray", "pcap": pcap.name, "auth_log": log.name,
                       "target_ip": "10.0.0.10", "log_year": 2026,
                       "duration_seconds": 120,
                       "labels": [{"vector": "PORT_SCAN_T1046", "source_ip": "10.0.0.2",
                                   "start": start.isoformat()},
                                  {"vector": "PASSWORD_SPRAY_T1110_003", "source_ip": "10.0.0.24",
                                   "start": (start + timedelta(seconds=20)).isoformat()}]}],
    }), encoding="utf-8")
    lock = tmp_path / "locked.json"
    freeze(manifest, lock)
    report = evaluate(lock, tmp_path / "results")
    assert report["acceptance"]["passed"] is True
    assert report["overall_hybrid"]["precision"] == 1
    assert report["overall_hybrid"]["recall"] == 1
    assert report["cases"][0]["operational"]["packet_drop_rate"] is None
    manifest.write_text(manifest.read_text() + " ", encoding="utf-8")
    with pytest.raises(ValueError, match="manifest changed"):
        verify_lock(lock)


def test_live_inference_score_is_joined_to_efsm_transition(tmp_path: Path) -> None:
    artifact = {"w1": [0.] * 32, "b1": [0.] * 4, "w2": [0.] * 32,
                "b2": [0.] * 8, "center": [0.] * 8, "scale": [1.] * 8,
                "threshold": 0.5}
    model = tmp_path / "model.json"
    model.write_text(json.dumps(artifact), encoding="utf-8")
    database = tmp_path / "live.sqlite"
    sensor = LiveSensor(interface="unused", target_ip="10.0.0.10",
                        rule=load_rule("rules/ssh_bruteforce_v1.json"),
                        database=database, capture_dir=tmp_path / "captures", ml_model=model)
    sensor._process_auth(EvidenceEvent(datetime.now(timezone.utc), "ssh_failed",
                                       "10.0.0.2", "10.0.0.10"))
    sensor.close()
    journal = TransitionJournal(database)
    rows = journal.search({"since": "2020", "until": "2030"})
    assert len(rows) == 1
    assert rows[0]["transition_id"]
    assert rows[0]["ml_backend"] == "cpu"
    assert rows[0]["ml_score"] is not None
    assert rows[0]["ml_error"] >= 0
    journal.close()
