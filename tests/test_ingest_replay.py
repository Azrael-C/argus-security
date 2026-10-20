import json
import sqlite3
from datetime import datetime, timezone

from scapy.all import Dot1Q, Ether, IP, IPv6, IPv6ExtHdrHopByHop, TCP, wrpcap
from scapy.utils import PcapNgWriter

from argus_security.capture_metadata import load_capture_metadata
from argus_security.cli import main
from argus_security.detector import DetectorConfig
from argus_security.evaluation import evaluate
from argus_security.ingest import auth_events, parse_timezone, pcap_events
from argus_security.inspection import inspect_evidence
from argus_security.models import ReplayMetrics
from argus_security.monitoring import ActivityMonitor
from argus_security.replay import run_replay


def _fixture(tmp_path):
    pcap = tmp_path / "eve-ng.pcap"
    packet = Ether() / IP(src="10.10.20.5", dst="10.10.20.10") / TCP(sport=45000, dport=22, flags="S")
    packet.time = datetime(2026, 10, 19, 12, 0, 0, tzinfo=timezone.utc).timestamp()
    wrpcap(str(pcap), [packet])
    auth = tmp_path / "auth.log"
    auth.write_text(
        "".join(
            f"Oct 19 12:00:0{i} target sshd[100]: Failed password for invalid user demo from 10.10.20.5 port 45000 ssh2\n"
            for i in range(1, 6)
        )
        + "Oct 19 12:00:06 target sshd[101]: Accepted password for student from 10.10.20.6 port 45001 ssh2\n",
        encoding="utf-8",
    )
    return pcap, auth


def test_auth_parser_records_failure_and_success(tmp_path):
    _, auth = _fixture(tmp_path)
    metrics = ReplayMetrics()
    events = list(auth_events(auth, target="10.10.20.10", year=2026, local_tz=timezone.utc, metrics=metrics))
    assert [event.kind for event in events] == ["ssh_failed"] * 5 + ["ssh_accepted"]
    assert events[0].username == "demo"
    assert metrics.auth_failures == 5
    assert metrics.auth_successes == 1


def test_auth_parser_applies_explicit_timezone(tmp_path):
    _, auth = _fixture(tmp_path)
    event = next(auth_events(auth, target="10.10.20.10", year=2026, local_tz=parse_timezone("+08:00"), metrics=ReplayMetrics()))
    assert event.timestamp.astimezone(timezone.utc).hour == 4


def test_auth_parser_accepts_sshd_session_process_name(tmp_path):
    auth = tmp_path / "auth.log"
    auth.write_text(
        "2026-10-19T12:00:01+08:00 target sshd-session[42]: Failed publickey for student from 10.10.20.5 port 45000 ssh2\n",
        encoding="utf-8",
    )
    events = list(auth_events(auth, target="10.10.20.10", year=2026, local_tz=timezone.utc, metrics=ReplayMetrics()))
    assert len(events) == 1
    assert events[0].timestamp.astimezone(timezone.utc).hour == 4


def test_auth_parser_accepts_journalctl_short_iso_offset(tmp_path):
    auth = tmp_path / "journal.log"
    auth.write_text(
        "2026-10-19T20:00:01+0800 target sshd[42]: Failed password for demo from 10.10.20.5 port 45000 ssh2\n",
        encoding="utf-8",
    )
    events = list(auth_events(auth, target="10.10.20.10", year=2026,
                              local_tz=timezone.utc, metrics=ReplayMetrics()))
    assert len(events) == 1
    assert events[0].timestamp.astimezone(timezone.utc).hour == 12


def test_replay_pcap_log_and_sqlite(tmp_path):
    pcap, auth = _fixture(tmp_path)
    database = tmp_path / "alerts.sqlite"
    result = run_replay(
        pcap_path=pcap,
        auth_log_path=auth,
        target_ip="10.10.20.10",
        year=2026,
        local_tz=parse_timezone("UTC"),
        config=DetectorConfig(),
        database_path=database,
    )
    assert result.metrics.packets_seen == 1
    assert result.metrics.ssh_syn_seen == 1
    assert result.metrics.alerts_emitted == 1
    assert result.metrics.capture_loss is None
    assert result.alerts[0].network_syn_seen
    assert result.alerts[0].detection_latency_seconds == 4
    assert result.monitoring.total_windows == 1
    assert result.monitoring.windows[0].auth_failures == 5
    assert result.monitoring.windows[0].alerts == 1
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM alerts").fetchone()[0] == 1
        saved = json.loads(connection.execute("SELECT alert_json FROM alerts").fetchone()[0])
        assert saved["source_ip"] == "10.10.20.5"


def test_preflight_reports_hashes_counts_and_time_alignment(tmp_path):
    pcap, auth = _fixture(tmp_path)
    report = inspect_evidence(
        pcap_path=pcap, auth_log_path=auth, target_ip="10.10.20.10",
        year=2026, local_tz=timezone.utc,
    )
    assert report["counts"]["target_ssh_syn_seen"] == 1
    assert report["counts"]["auth_failures"] == 5
    assert len(report["inputs"]["pcap"]["sha256"]) == 64
    assert report["ranges_utc"]["gap_seconds"] == 1.0
    assert report["warnings"] == []


def test_dhcp_capture_metadata_drives_inspect_and_replay_without_target_flags(tmp_path):
    pcap, auth = _fixture(tmp_path)
    metadata_path = tmp_path / "capture-metadata.txt"
    metadata_path.write_text(
        "capture_start=2026-10-19 12:00:00\n"
        "target_ip=10.10.20.10\nssh_port=22\nlog_timezone=+0000\n",
        encoding="utf-8",
    )
    metadata = load_capture_metadata(metadata_path)
    assert (metadata.target_ip, metadata.year, metadata.log_timezone) == ("10.10.20.10", 2026, "+00:00")
    preflight = tmp_path / "preflight.json"
    result = tmp_path / "replay.json"
    assert main(["inspect", "--pcap", str(pcap), "--auth-log", str(auth),
                 "--metadata", str(metadata_path), "--output", str(preflight)]) == 0
    assert main(["replay", "--pcap", str(pcap), "--auth-log", str(auth),
                 "--metadata", str(metadata_path), "--output", str(result)]) == 0
    assert json.loads(preflight.read_text(encoding="utf-8"))["target_ip"] == "10.10.20.10"
    assert json.loads(result.read_text(encoding="utf-8"))["metrics"]["alerts_emitted"] == 1
    assert main(["inspect", "--pcap", str(pcap), "--metadata", str(metadata_path),
                 "--target", "10.10.20.99"]) == 2


def test_pcap_ignores_ssh_to_another_target(tmp_path):
    pcap, _ = _fixture(tmp_path)
    other = Ether() / IP(src="10.10.20.6", dst="10.10.20.99") / TCP(sport=45001, dport=22, flags="S")
    other.time = datetime(2026, 10, 19, 12, 0, 1, tzinfo=timezone.utc).timestamp()
    wrpcap(str(pcap), [other], append=True)
    metrics = ReplayMetrics()
    events = list(pcap_events(pcap, ssh_port=22, target_ip="10.10.20.10", metrics=metrics))
    assert metrics.packets_seen == 2
    assert metrics.ssh_syn_seen == 1
    assert [event.target for event in events] == ["10.10.20.10"]


def test_pcapng_export_can_be_replayed(tmp_path):
    pcapng = tmp_path / "eve-ng.pcapng"
    packet = Ether() / IP(src="10.10.20.5", dst="10.10.20.10") / TCP(sport=45000, dport=22, flags="S")
    packet.time = datetime(2026, 10, 19, 12, 0, tzinfo=timezone.utc).timestamp()
    with PcapNgWriter(str(pcapng)) as writer:
        writer.write(packet)
    metrics = ReplayMetrics()
    events = list(pcap_events(pcapng, ssh_port=22, target_ip="10.10.20.10", metrics=metrics))
    assert metrics.ssh_syn_seen == 1
    assert events[0].timestamp == datetime(2026, 10, 19, 12, 0, tzinfo=timezone.utc)


def test_fast_header_reader_handles_vlan_and_ipv6_extensions(tmp_path):
    pcap = tmp_path / "mixed.pcap"
    ethernet = {"src": "02:00:00:00:00:05", "dst": "02:00:00:00:00:10"}
    ipv4 = Ether(**ethernet) / Dot1Q(vlan=12) / IP(src="10.10.20.5", dst="10.10.20.10") / TCP(dport=22, flags="S")
    ipv6 = Ether(**ethernet) / IPv6(src="2001:db8::5", dst="2001:db8::10") / TCP(dport=22, flags="S")
    extended = Ether(**ethernet) / IPv6(src="2001:db8::6", dst="2001:db8::10") / IPv6ExtHdrHopByHop() / TCP(dport=22, flags="S")
    for index, packet in enumerate((ipv4, ipv6, extended)):
        packet.time = datetime(2026, 10, 19, 12, 0, index, tzinfo=timezone.utc).timestamp()
    wrpcap(str(pcap), [ipv4, ipv6, extended])
    v4 = list(pcap_events(pcap, ssh_port=22, target_ip="10.10.20.10", metrics=ReplayMetrics()))
    v6 = list(pcap_events(pcap, ssh_port=22, target_ip="2001:db8::10", metrics=ReplayMetrics()))
    assert [item.source_ip for item in v4] == ["10.10.20.5"]
    assert [item.source_ip for item in v6] == ["2001:db8::5", "2001:db8::6"]


def test_evaluation_counts_expected_and_benign_cases(tmp_path):
    pcap, auth = _fixture(tmp_path)
    result = run_replay(
        pcap_path=pcap,
        auth_log_path=auth,
        target_ip="10.10.20.10",
        year=2026,
        local_tz=timezone.utc,
        config=DetectorConfig(),
    )
    manifest = {
        "schema_version": 1,
        "expected_alerts": [
            {"source_ip": "10.10.20.5", "target": "10.10.20.10", "start": "2026-10-19T12:00:01+00:00", "end": "2026-10-19T12:00:10+00:00"}
        ],
        "benign_trials": [{"start": "2026-10-19T12:00:06+00:00", "end": "2026-10-19T12:00:30+00:00"}],
    }
    score = evaluate(result.alerts, manifest)
    assert score["true_positives"] == 1
    assert score["false_positives"] == 0
    assert score["false_negatives"] == 0
    assert score["precision"] == 1.0
    assert score["recall"] == 1.0
    assert score["benign_trial_false_alarm_rate"] == 0.0
