import json
import sqlite3
from datetime import datetime, timezone

from scapy.all import Ether, IP, TCP, wrpcap

from argus_security.detector import DetectorConfig
from argus_security.evaluation import evaluate
from argus_security.ingest import auth_events, parse_timezone
from argus_security.models import ReplayMetrics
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
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM alerts").fetchone()[0] == 1
        saved = json.loads(connection.execute("SELECT alert_json FROM alerts").fetchone()[0])
        assert saved["source_ip"] == "10.10.20.5"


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
