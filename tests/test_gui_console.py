"""Cross-page consistency checks for the offline investigation console."""

import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication

from argus_security.gui import MainWindow
from argus_security.models import Alert, ReplayMetrics, ReplayResult
from argus_security.monitoring import ActivityWindow, MonitoringSummary


def test_console_pages_and_filters_share_the_replay_result(tmp_path):
    app = QApplication.instance() or QApplication([])
    now = datetime(2026, 10, 19, 12, 0, tzinfo=timezone.utc)
    alerts = (
        Alert(now, "10.10.20.5", "10.10.20.10", "SSH_FAILURE_BURST_V1", "high", 5, 60,
              tuple((now + timedelta(seconds=i)).isoformat() for i in range(5)), 4.0,
              "Five failed SSH authentications from 10.10.20.5", True),
        Alert(now + timedelta(minutes=1), "10.10.20.15", "10.10.20.10", "TEST_RULE_V1", "medium", 7, 60,
              (now.isoformat(),), 1.0, "Other source generated a test alert", False),
    )
    monitoring = MonitoringSummary(
        "online-zscore-v1", "Ready", 5, 5, 3.0, 2, 1, False,
        (
            ActivityWindow(now, 1, 0, 1, 0, None, "Warming", None),
            ActivityWindow(now + timedelta(minutes=1), 11, 0, 0, 2, 6.0, "Anomalous", "Failed logins"),
        ),
    )
    result = ReplayResult(alerts, ReplayMetrics(alerts_emitted=2, auth_failures=12, ssh_syn_seen=1), False, monitoring)
    window = MainWindow()
    window.show()
    window.finish_replay(result)
    app.processEvents()

    assert window.cards["alerts"].value.text() == "2"
    assert window.dashboard_sources.rowCount() == 2
    assert len(window.dashboard_chart.times) == 2

    window._nav_to(1)
    assert window.report_table.rowCount() == 2
    window.report_source_filter.setCurrentIndex(window.report_source_filter.findData("10.10.20.5"))
    assert window.report_table.rowCount() == 1
    window._report_to(1)
    assert len(window.report_source_chart.alerts) == 1
    window._report_to(2)
    assert len(window.report_mix.alerts) == 1

    window._nav_to(2)
    assert window.correlation_table.rowCount() == 2
    assert len(window.correlation_chart.times) == 6

    window._nav_to(3)
    assert window.table.rowCount() == len(window.alert_cards) == 2
    window.attack_filter.setCurrentIndex(window.attack_filter.findData("SSH_FAILURE_BURST_V1"))
    assert window.table.rowCount() == 1
    assert window.evidence_count.text() == "1 of 2 alerts"
    window.alert_filter.setText("192.0.2.1")
    assert window.table.rowCount() == 0
    assert window.evidence_count.text() == "0 of 2 alerts"

    window._nav_to(4)
    assert window.pages.currentIndex() == 4
    assert window.threshold.value() == 5
    metadata_path = tmp_path / "capture-metadata.txt"
    metadata_path.write_text(
        "capture_start=2026-10-19 20:00:00\n"
        "target_ip=10.10.20.10\nssh_port=2222\nlog_timezone=+08:00\n",
        encoding="utf-8",
    )
    window.capture_metadata.setText(str(metadata_path))
    window._apply_capture_metadata()
    assert window.target.text() == "10.10.20.10"
    assert window.ssh_port.value() == 2222
    assert window.timezone.text() == "+08:00"
    window._nav_to(5)
    assert window.pages.currentIndex() == 5
    assert window.monitor_cards["status"].value.text() == "Ready"
    assert window.monitor_table.rowCount() == 2
    assert len(window.monitor_chart.windows) == 2
    window.monitor_filter.setCurrentIndex(1)
    assert window.monitor_table.rowCount() == 1
    window._nav_to(6)
    assert window.pages.currentIndex() == 6
    assert window.live_start_button.isEnabled() is (sys.platform == "linux")
    assert window.live_cards["loss"].value.text() == "—"
    window.close()
