"""Tabbed desktop console for local SSH evidence investigation."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from importlib.resources import files
from pathlib import Path

from PySide6.QtCore import QPointF, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QKeySequence, QPainter, QPainterPath, QPen, QPolygonF, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLayout,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .detector import DetectorConfig
from .capture_metadata import load_capture_metadata
from .ingest import parse_timezone
from .models import Alert, ReplayMetrics, ReplayResult
from .monitoring import ActivityWindow
from .replay import run_replay


_LIGHT_STYLE = """
QWidget#root { background: #f5f7f8; color: #26353d; font-family: "Segoe UI", "Noto Sans"; }
QLabel { color: #26353d; }
QLabel#muted { color: #71828a; font-size: 11px; }
QLabel#eyebrow { color: #5d993c; font-size: 10px; font-weight: 800; }
QLabel#pageTitle { color: #25363e; font-size: 21px; font-weight: 700; }
QLabel#sectionTitle { color: #26353d; font-size: 14px; font-weight: 700; }
QLabel#fieldLabel { color: #51636c; font-size: 11px; font-weight: 700; }
QLabel#navContext { color: #b8c8ce; font-size: 10px; font-weight: 800; letter-spacing: 1px; }
QLabel#statusPill { color: #43802a; background: #e8f4e4; border: 1px solid #c4dfb9;
                    border-radius: 4px; padding: 4px 9px; font-size: 10px; font-weight: 800; }
QFrame#topbar { background: #3c4c54; border: none; }
QFrame#subbar { background: #ffffff; border-bottom: 1px solid #dce3e6; }
QFrame#footer { background: #ffffff; border-top: 1px solid #dce3e6; }
QFrame#surface, QFrame#metric, QFrame#evidenceCard {
    background: #ffffff; border: 1px solid #dce4e7; border-radius: 3px;
}
QFrame#sideRail { background: #edf1f2; border-right: 1px solid #d9e2e5; }
QWidget#evidenceBody { background: #ffffff; }
QLabel#metricValue { color: #273a42; font-size: 27px; font-weight: 700; }
QLabel#metricLabel { color: #596a73; font-size: 11px; font-weight: 700; }
QLabel#metricDetail { color: #87969d; font-size: 10px; }
QLabel#cardTitle { color: #26353d; font-size: 12px; font-weight: 700; }
QLabel#cardMeta, QLabel#cardTime { color: #73858e; font-size: 10px; }
QLabel#cardEvidence { color: #34454d; font-size: 11px; }
QLabel#severityHigh { color: #d35149; font-size: 10px; font-weight: 800; }
QLabel#severityOther { color: #4290aa; font-size: 10px; font-weight: 800; }
QPushButton { background: #ffffff; color: #34464e; border: 1px solid #cbd6da;
              border-radius: 3px; padding: 7px 11px; font-weight: 600; }
QPushButton:hover { background: #f0f5f6; border-color: #9eb4bd; }
QPushButton:disabled { background: #f0f2f3; color: #9ba9ae; border-color: #dce3e6; }
QPushButton#primary { background: #77bc49; color: #ffffff; border-color: #6baa40; font-weight: 800; }
QPushButton#primary:hover { background: #68ad3c; }
QPushButton#nav { background: transparent; color: #e5ecef; border: none; border-radius: 0;
                  padding: 15px 15px; font-size: 11px; }
QPushButton#nav:hover { background: #506169; }
QPushButton#nav:checked { background: #ffffff; color: #293942; }
QPushButton#sideItem { background: transparent; border: none; border-left: 3px solid transparent;
                       border-radius: 0; text-align: left; padding: 9px 14px; color: #43545c; }
QPushButton#sideItem:hover { background: #e2e9eb; }
QPushButton#sideItem:checked { background: #ffffff; border-left: 3px solid #75b94b;
                               color: #2c5136; font-weight: 700; }
QLineEdit, QSpinBox, QComboBox { background: #ffffff; color: #293b43; border: 1px solid #c9d5d9;
                                border-radius: 3px; padding: 7px; selection-background-color: #d7edca; }
QLineEdit:focus, QSpinBox:focus, QComboBox:focus { border-color: #78b94d; }
QLineEdit::placeholder { color: #9aa9ae; }
QComboBox QAbstractItemView { background: #ffffff; color: #293b43; selection-background-color: #e5f1df; }
QTableWidget { background: #ffffff; color: #34454d; border: none; gridline-color: #e8edef;
               alternate-background-color: #f7f9f9; selection-background-color: #edf5e8; }
QTableWidget::item { padding: 5px 8px; }
QHeaderView::section { background: #596a72; color: #ffffff; border: none;
                       border-right: 1px solid #708087; padding: 8px; font-size: 10px; font-weight: 700; }
QScrollArea { background: transparent; border: none; }
QScrollBar:vertical { background: #f1f4f5; width: 9px; }
QScrollBar::handle:vertical { background: #bccacf; border-radius: 3px; min-height: 20px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QSplitter::handle { background: #e1e8ea; height: 5px; }
QProgressBar { background: #e3ebee; border: none; }
QProgressBar::chunk { background: #77bc49; }
"""

_DARK_STYLE = _LIGHT_STYLE + """
QWidget#root { background: #111b22; color: #e8eff2; }
QLabel { color: #e8eff2; }
QLabel#muted, QLabel#cardMeta, QLabel#cardTime { color: #9aabb4; }
QLabel#pageTitle, QLabel#sectionTitle, QLabel#metricValue, QLabel#cardTitle { color: #f1f6f7; }
QLabel#fieldLabel, QLabel#metricLabel { color: #bfd0d6; }
QLabel#metricDetail { color: #8fa3ad; }
QLabel#cardEvidence { color: #d4e1e6; }
QFrame#topbar { background: #283a43; }
QFrame#subbar, QFrame#footer { background: #1a2a32; border-color: #334750; }
QFrame#surface, QFrame#metric, QFrame#evidenceCard { background: #1b2b34; border-color: #354a54; }
QFrame#sideRail { background: #1c2d35; border-color: #354a54; }
QWidget#evidenceBody { background: #1b2b34; }
QPushButton { background: #283b44; color: #e8f0f2; border-color: #4b626d; }
QPushButton:hover { background: #344b55; }
QPushButton#nav:checked { background: #111b22; color: #ffffff; }
QPushButton#sideItem { color: #c1d0d5; }
QPushButton#sideItem:checked { background: #263d34; color: #cdebbb; }
QLineEdit, QSpinBox, QComboBox { background: #15242c; color: #e8f0f2; border-color: #4b626d; }
QComboBox QAbstractItemView { background: #1b2b34; color: #e8f0f2; }
QTableWidget { background: #1b2b34; color: #e8f0f2; alternate-background-color: #22343e;
               gridline-color: #354a54; }
QHeaderView::section { background: #415762; color: #f1f6f7; border-color: #536a74; }
QScrollBar:vertical { background: #1a2931; }
QScrollBar::handle:vertical { background: #607782; }
QSplitter::handle { background: #354a54; }
"""


def _attack_name(rule: str) -> str:
    return "SSH failure burst" if rule == "SSH_FAILURE_BURST_V1" else rule.replace("_", " ").title()


def _evidence_time(value: str) -> str:
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            return value
        return stamp.astimezone(timezone.utc).strftime("%m-%d %H:%M:%S")
    except ValueError:
        return value


def _ip_sort_key(value: str) -> tuple[int, int | str]:
    try:
        address = ipaddress.ip_address(value)
        return address.version, int(address)
    except ValueError:
        return 0, value.casefold()


class SortableItem(QTableWidgetItem):
    def __init__(self, text: str, sort_key: object) -> None:
        super().__init__(text)
        self.sort_key = sort_key

    def __lt__(self, other: QTableWidgetItem) -> bool:
        return self.sort_key < getattr(other, "sort_key", other.text())


class ReplayWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, settings: dict) -> None:
        super().__init__()
        self.settings = settings

    def run(self) -> None:
        try:
            self.completed.emit(run_replay(**self.settings))
        except Exception as error:
            self.failed.emit(str(error))


class LiveWorker(QThread):
    """Own the AF_PACKET sensor outside the Qt event thread."""

    alert = Signal(object)
    failed = Signal(str)

    def __init__(self, settings: dict) -> None:
        super().__init__()
        self.settings = settings
        self.sensor = None
        self.stop_requested = False

    def run(self) -> None:
        try:
            from .efsm import load_rule
            from .sensor import LiveSensor
            self.sensor = LiveSensor(
                interface=self.settings["interface"], target_ip=self.settings["target"],
                rule=load_rule(self.settings["rule"]), database=self.settings["database"],
                capture_dir=self.settings["captures"], auth_log=self.settings["auth_log"],
                journal_unit=self.settings["journal_unit"],
                auth_timezone=self.settings["timezone"],
                ml_model=self.settings["ml_model"], cuda_library=self.settings["cuda_library"],
                on_transition=lambda record: self.alert.emit(record) if record.terminal or record.violation else None,
            )
            if self.stop_requested:
                self.sensor.close()
                return
            self.sensor.run()
        except Exception as error:
            self.failed.emit(str(error))

    def stop(self) -> None:
        self.stop_requested = True
        if self.sensor is not None:
            self.sensor.stop()


class MetricCard(QFrame):
    def __init__(self, label: str, detail: str) -> None:
        super().__init__()
        self.setObjectName("metric")
        box = QVBoxLayout(self)
        box.setContentsMargins(16, 11, 16, 10)
        box.setSpacing(1)
        title = QLabel(label.upper())
        title.setObjectName("metricLabel")
        self.value = QLabel("—")
        self.value.setObjectName("metricValue")
        note = QLabel(detail)
        note.setObjectName("metricDetail")
        box.addWidget(title)
        box.addWidget(self.value)
        box.addWidget(note)


class TrendChart(QWidget):
    """Compact UTC count trend for alert or failure-evidence timestamps."""

    def __init__(self, empty_text: str = "No alert data yet") -> None:
        super().__init__()
        self.times: tuple[datetime, ...] = ()
        self.light = True
        self.empty_text = empty_text
        self.setMinimumHeight(90)

    def set_data(self, times: tuple[datetime, ...], light: bool) -> None:
        self.times = times
        self.light = light
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        text_color = QColor("#73858e" if self.light else "#aabac1")
        grid_color = QColor("#e3e9eb" if self.light else "#3c515a")
        line_color = QColor("#2499c6" if self.light else "#65c8e8")
        painter.setFont(QFont("Segoe UI", 8))
        if not self.times:
            painter.setPen(text_color)
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.empty_text)
            return

        stamps = [stamp.astimezone(timezone.utc).timestamp() for stamp in self.times]
        first, last = min(stamps), max(stamps)
        bucket_count = 1 if first == last else min(16, max(5, len(stamps)))
        counts = [0] * bucket_count
        for stamp in stamps:
            bucket = 0 if first == last else min(bucket_count - 1, int((stamp - first) / (last - first) * bucket_count))
            counts[bucket] += 1
        left, right = 37.0, max(80.0, float(self.width() - 14))
        top, bottom = 15.0, max(45.0, float(self.height() - 28))
        maximum = max(1, max(counts))
        painter.setPen(QPen(grid_color, 1))
        for step in range(3):
            y = bottom - (bottom - top) * step / 2
            painter.drawLine(QPointF(left, y), QPointF(right, y))
            painter.setPen(text_color)
            painter.drawText(1, int(y + 3), 32, 12, Qt.AlignmentFlag.AlignRight, f"{maximum * step / 2:g}")
            painter.setPen(QPen(grid_color, 1))
        points = [
            QPointF(left + (right - left) * (index + 0.5) / bucket_count,
                    bottom - (bottom - top) * count / maximum)
            for index, count in enumerate(counts)
        ]
        if len(points) > 1:
            area = QPainterPath()
            area.moveTo(points[0].x(), bottom)
            for point in points:
                area.lineTo(point)
            area.lineTo(points[-1].x(), bottom)
            area.closeSubpath()
            fill = QColor(line_color)
            fill.setAlpha(50)
            painter.fillPath(area, fill)
            painter.setPen(QPen(line_color, 2))
            painter.drawPolyline(QPolygonF(points))
        painter.setPen(QPen(line_color, 2))
        painter.setBrush(line_color)
        for point in points:
            painter.drawEllipse(point, 3, 3)
        painter.setPen(text_color)
        label_format = "%m-%d %H:%M:%S UTC" if last - first < 60 else "%m-%d %H:%M UTC"
        first_label = datetime.fromtimestamp(first, timezone.utc).strftime(label_format)
        last_label = datetime.fromtimestamp(last, timezone.utc).strftime(label_format)
        painter.drawText(int(left), int(bottom + 7), int(right - left), 17, Qt.AlignmentFlag.AlignLeft, first_label)
        if first != last:
            painter.drawText(int(left), int(bottom + 7), int(right - left), 17, Qt.AlignmentFlag.AlignRight, last_label)


class MonitoringChart(QWidget):
    """Bounded failure/SYN activity trend with marked anomaly minutes."""

    def __init__(self) -> None:
        super().__init__()
        self.windows: tuple[ActivityWindow, ...] = ()
        self.light = True
        self.setMinimumHeight(145)

    def set_data(self, windows: tuple[ActivityWindow, ...], light: bool) -> None:
        self.windows = windows[-60:]
        self.light = light
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setFont(QFont("Segoe UI", 8))
        text = QColor("#647780" if self.light else "#b3c3ca")
        grid = QColor("#e3e9eb" if self.light else "#3c515a")
        failures = QColor("#d58b3a" if self.light else "#f2ae63")
        syns = QColor("#2499c6" if self.light else "#65c8e8")
        anomaly = QColor("#d35149" if self.light else "#e67b70")
        if not self.windows:
            painter.setPen(text)
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Run a replay to see per-minute activity")
            return
        left, right = 40.0, max(90.0, float(self.width() - 15))
        top, bottom = 23.0, max(50.0, float(self.height() - 29))
        maximum = max(1, *(max(window.auth_failures, window.ssh_syn) for window in self.windows))
        painter.setPen(QPen(grid, 1))
        for step in range(3):
            y = bottom - (bottom - top) * step / 2
            painter.drawLine(QPointF(left, y), QPointF(right, y))
            painter.setPen(text)
            painter.drawText(1, int(y + 3), 33, 12, Qt.AlignmentFlag.AlignRight, f"{maximum * step / 2:g}")
            painter.setPen(QPen(grid, 1))
        for color, value, label, legend_x in (
            (failures, "auth_failures", "Failures", left),
            (syns, "ssh_syn", "SSH SYN", left + 90),
        ):
            painter.setPen(QPen(color, 2))
            painter.drawLine(QPointF(legend_x, 9), QPointF(legend_x + 17, 9))
            painter.setPen(text)
            painter.drawText(int(legend_x + 22), 2, 66, 15, Qt.AlignmentFlag.AlignLeft, label)
            points = [
                QPointF(left + (right - left) * (index + 0.5) / len(self.windows),
                        bottom - (bottom - top) * getattr(window, value) / maximum)
                for index, window in enumerate(self.windows)
            ]
            painter.setPen(QPen(color, 2))
            if len(points) > 1:
                painter.drawPolyline(QPolygonF(points))
            painter.setBrush(color)
            for point in points:
                painter.drawEllipse(point, 2.5, 2.5)
        painter.setPen(QPen(anomaly, 1))
        painter.setBrush(anomaly)
        for index, window in enumerate(self.windows):
            if window.assessment == "Anomalous":
                x = left + (right - left) * (index + 0.5) / len(self.windows)
                painter.drawEllipse(QPointF(x, top - 6), 4, 4)
        painter.setPen(text)
        first = self.windows[0].start_utc.strftime("%m-%d %H:%M UTC")
        last = self.windows[-1].start_utc.strftime("%m-%d %H:%M UTC")
        painter.drawText(int(left), int(bottom + 7), int(right - left), 17, Qt.AlignmentFlag.AlignLeft, first)
        if len(self.windows) > 1:
            painter.drawText(int(left), int(bottom + 7), int(right - left), 17, Qt.AlignmentFlag.AlignRight, last)


class BreakdownChart(QWidget):
    def __init__(self, group_by: str = "rule") -> None:
        super().__init__()
        self.alerts: tuple[Alert, ...] = ()
        self.light = True
        self.group_by = group_by
        self.setMinimumHeight(100)

    def set_data(self, alerts: tuple[Alert, ...], light: bool) -> None:
        self.alerts = alerts
        self.light = light
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setFont(QFont("Segoe UI", 8))
        text_color = QColor("#647780" if self.light else "#b3c3ca")
        bar_color = QColor("#38a4c3" if self.light else "#65c8e8")
        track_color = QColor("#edf1f2" if self.light else "#334851")
        painter.setPen(text_color)
        if not self.alerts:
            painter.drawText(
                self.rect(), Qt.AlignmentFlag.AlignCenter,
                "No sources in this replay" if self.group_by == "source" else "No attack types in this replay",
            )
            return
        groups = Counter(
            alert.source_ip if self.group_by == "source" else alert.rule for alert in self.alerts
        ).most_common(5)
        maximum = max(count for _, count in groups)
        row_height = min(29.0, max(20.0, (self.height() - 8) / len(groups)))
        label_width = min(160.0, self.width() * 0.42)
        bar_left = label_width + 9
        bar_width = max(20.0, self.width() - bar_left - 31)
        metrics = QFontMetrics(painter.font())
        for index, (group, count) in enumerate(groups):
            y = 6.0 + index * row_height
            name = group if self.group_by == "source" else _attack_name(group)
            label = metrics.elidedText(name, Qt.TextElideMode.ElideRight, int(label_width - 12))
            painter.drawText(5, int(y), int(label_width - 8), int(row_height), Qt.AlignmentFlag.AlignVCenter, label)
            bar_y = y + (row_height - 9) / 2
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(track_color)
            painter.drawRoundedRect(bar_left, bar_y, bar_width, 9, 3, 3)
            painter.setBrush(bar_color)
            painter.drawRoundedRect(bar_left, bar_y, bar_width * count / maximum, 9, 3, 3)
            painter.setPen(text_color)
            painter.drawText(int(self.width() - 25), int(y), 22, int(row_height), Qt.AlignmentFlag.AlignVCenter, str(count))


class AlertEvidenceCard(QFrame):
    def __init__(self, alert: Alert, number: int) -> None:
        super().__init__()
        self.setObjectName("evidenceCard")
        box = QVBoxLayout(self)
        box.setContentsMargins(11, 8, 11, 9)
        box.setSpacing(4)
        row = QHBoxLayout()
        title = QLabel(f"{number:03d}  {_attack_name(alert.rule)}")
        title.setObjectName("cardTitle")
        severity = QLabel(alert.severity.upper())
        severity.setObjectName("severityHigh" if alert.severity.lower() in {"critical", "high"} else "severityOther")
        timestamp = QLabel(alert.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
        timestamp.setObjectName("cardTime")
        row.addWidget(title)
        row.addWidget(severity)
        row.addStretch()
        row.addWidget(timestamp)
        box.addLayout(row)
        meta = QLabel(
            f"{alert.source_ip} → {alert.target}   ·   {alert.failure_count} failures   ·   "
            f"SSH SYN {'seen' if alert.network_syn_seen else 'not observed'}   ·   "
            f"{alert.detection_latency_seconds:.1f}s to alert"
        )
        meta.setObjectName("cardMeta")
        meta.setWordWrap(True)
        box.addWidget(meta)
        explanation = QLabel(alert.explanation)
        explanation.setObjectName("cardEvidence")
        explanation.setTextFormat(Qt.TextFormat.PlainText)
        explanation.setWordWrap(True)
        explanation.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        box.addWidget(explanation)
        self.explanation = explanation
        timeline = QLabel("Failures (UTC): " + "  ·  ".join(_evidence_time(item) for item in alert.evidence_times))
        timeline.setObjectName("cardTime")
        timeline.setTextFormat(Qt.TextFormat.PlainText)
        timeline.setWordWrap(True)
        timeline.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        box.addWidget(timeline)
        self.timeline = timeline


class MainWindow(QMainWindow):
    PAGE_NAMES = ("Dashboard", "Reports", "Correlation", "Alerts", "Settings", "AI/ML", "Live")

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Intrusion investigation")
        self.resize(1280, 840)
        self.setMinimumSize(1040, 690)
        self.worker: ReplayWorker | None = None
        self.result: ReplayResult | None = None
        self.alerts: tuple[Alert, ...] = ()
        self.visible_alert_indices: list[int] = []
        self.alert_cards: dict[int, AlertEvidenceCard] = {}
        self.report_mode = 0
        self.live_worker: LiveWorker | None = None
        self.live_mode = False
        self.live_metrics = ReplayMetrics()
        data_root = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "argus"
        self.live_database = data_root / "argus-v1.sqlite"

        self.root = QWidget()
        self.root.setObjectName("root")
        self.root.setStyleSheet(_LIGHT_STYLE)
        shell = QVBoxLayout(self.root)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)
        shell.addWidget(self._topbar())
        shell.addWidget(self._subbar())
        self.pages = QStackedWidget()
        for page in (
            self._dashboard_page(),
            self._reports_page(),
            self._correlation_page(),
            self._alerts_page(),
            self._settings_page(),
            self._monitoring_page(),
            self._live_page(),
        ):
            self.pages.addWidget(page)
        shell.addWidget(self.pages, 1)
        shell.addWidget(self._footer())
        self.setCentralWidget(self.root)
        self._nav_to(0)
        self._refresh_all()
        QShortcut(QKeySequence("F5"), self).activated.connect(self.start_replay)
        QShortcut(QKeySequence.StandardKey.Find, self).activated.connect(self._focus_search)
        QShortcut(QKeySequence("Ctrl+E"), self).activated.connect(self.export_json)
        self.live_timer = QTimer(self)
        self.live_timer.setInterval(1000)
        self.live_timer.timeout.connect(self._refresh_live_health)

    @staticmethod
    def _label(text: str, role: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName(role)
        return label

    @staticmethod
    def _spin(low: int, high: int, value: int) -> QSpinBox:
        spin = QSpinBox()
        spin.setRange(low, high)
        spin.setValue(value)
        return spin

    @staticmethod
    def _page() -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        box = QVBoxLayout(page)
        box.setContentsMargins(22, 17, 22, 17)
        box.setSpacing(13)
        return page, box

    @staticmethod
    def _surface(title: str) -> tuple[QFrame, QVBoxLayout]:
        panel = QFrame()
        panel.setObjectName("surface")
        box = QVBoxLayout(panel)
        box.setContentsMargins(14, 11, 14, 12)
        box.setSpacing(9)
        heading = QLabel(title)
        heading.setObjectName("sectionTitle")
        box.addWidget(heading)
        return panel, box

    @staticmethod
    def _table(headers: tuple[str, ...], widths: tuple[int, ...]) -> QTableWidget:
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        table.horizontalHeader().setStretchLastSection(True)
        for index, width in enumerate(widths):
            table.setColumnWidth(index, width)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(31)
        table.setAlternatingRowColors(True)
        table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSortingEnabled(True)
        return table

    def _topbar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("topbar")
        bar.setFixedHeight(48)
        row = QHBoxLayout(bar)
        row.setContentsMargins(17, 0, 15, 0)
        row.setSpacing(0)
        context = self._label("LOCAL  /  EVE-NG", "navContext")
        context.setFixedWidth(156)
        row.addWidget(context)
        self.nav_buttons: list[QPushButton] = []
        for index, name in enumerate(self.PAGE_NAMES):
            button = QPushButton(name)
            button.setObjectName("nav")
            button.setCheckable(True)
            button.clicked.connect(lambda _=False, i=index: self._nav_to(i))
            row.addWidget(button)
            self.nav_buttons.append(button)
        row.addStretch()
        self.theme_button = QPushButton("Dark mode")
        self.theme_button.setCheckable(True)
        self.theme_button.toggled.connect(self._toggle_theme)
        row.addWidget(self.theme_button)
        row.addSpacing(8)
        self.run_button = QPushButton("+  Run replay")
        self.run_button.setObjectName("primary")
        self.run_button.clicked.connect(self.start_replay)
        row.addWidget(self.run_button)
        return bar

    def _subbar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("subbar")
        bar.setFixedHeight(35)
        row = QHBoxLayout(bar)
        row.setContentsMargins(23, 0, 23, 0)
        self.breadcrumb = self._label("Dashboard  /  Events overview", "fieldLabel")
        row.addWidget(self.breadcrumb)
        row.addStretch()
        self.status_pill = self._label("READY FOR REPLAY", "statusPill")
        row.addWidget(self.status_pill)
        row.addSpacing(13)
        self.export_button = QPushButton("Export JSON")
        self.export_button.setEnabled(False)
        self.export_button.clicked.connect(self.export_json)
        row.addWidget(self.export_button)
        return bar

    def _footer(self) -> QFrame:
        footer = QFrame()
        footer.setObjectName("footer")
        footer.setFixedHeight(30)
        row = QHBoxLayout(footer)
        row.setContentsMargins(22, 0, 22, 0)
        row.setSpacing(10)
        self.status = self._label("Ready. Configure evidence in Settings, then run a replay.", "muted")
        row.addWidget(self.status, 1)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedSize(110, 4)
        self.progress.hide()
        row.addWidget(self.progress)
        return footer

    def _dashboard_page(self) -> QWidget:
        page, box = self._page()
        title = self._label("Events overview", "pageTitle")
        box.addWidget(title)
        self.dashboard_subtitle = self._label("Local replay summary from the imported SSH log and PCAP.", "muted")
        box.addWidget(self.dashboard_subtitle)
        metrics = QHBoxLayout()
        metrics.setSpacing(9)
        self.cards = {
            "alerts": MetricCard("All alerts", "Detected failure bursts"),
            "failures": MetricCard("Auth failures", "OpenSSH log events"),
            "syn": MetricCard("SSH SYN", "PCAP observations"),
            "evictions": MetricCard("State evictions", "Detector capacity"),
        }
        for card in self.cards.values():
            metrics.addWidget(card, 1)
        box.addLayout(metrics)

        upper = QHBoxLayout()
        upper.setSpacing(9)
        trend_panel, trend_box = self._surface("Alert trend  ·  UTC")
        self.dashboard_chart = TrendChart()
        trend_box.addWidget(self.dashboard_chart, 1)
        upper.addWidget(trend_panel, 5)

        sources_panel, sources_box = self._surface("Top sources")
        self.dashboard_sources = self._table(("SOURCE", "ALERTS"), (145, 70))
        sources_box.addWidget(self.dashboard_sources, 1)
        upper.addWidget(sources_panel, 3)

        recent_panel, recent_box = self._surface("Recent alerts")
        recent_scroll = QScrollArea()
        recent_scroll.setWidgetResizable(True)
        recent_content = QWidget()
        recent_content.setObjectName("evidenceBody")
        self.recent_layout = QVBoxLayout(recent_content)
        self.recent_layout.setContentsMargins(0, 0, 5, 0)
        self.recent_layout.setSpacing(6)
        self.recent_layout.addStretch()
        recent_scroll.setWidget(recent_content)
        recent_box.addWidget(recent_scroll, 1)
        upper.addWidget(recent_panel, 4)
        box.addLayout(upper, 3)

        lower = QHBoxLayout()
        lower.setSpacing(9)
        mix_panel, mix_box = self._surface("Attack types")
        self.dashboard_mix = BreakdownChart()
        mix_box.addWidget(self.dashboard_mix, 1)
        lower.addWidget(mix_panel, 5)

        health_panel, health_box = self._surface("Replay health")
        self.health = self._label("Run health appears after replay. Capture loss is unknown for offline PCAPs.", "muted")
        self.health.setWordWrap(True)
        health_box.addWidget(self.health)
        self.dashboard_sources_note = self._label("Evidence: no files selected", "muted")
        self.dashboard_sources_note.setWordWrap(True)
        health_box.addWidget(self.dashboard_sources_note)
        health_box.addStretch()
        lower.addWidget(health_panel, 7)
        box.addLayout(lower, 2)
        return page

    def _side_rail(self, heading: str, items: tuple[str, ...], handler) -> tuple[QFrame, list[QPushButton]]:
        rail = QFrame()
        rail.setObjectName("sideRail")
        rail.setFixedWidth(198)
        box = QVBoxLayout(rail)
        box.setContentsMargins(0, 16, 0, 13)
        box.setSpacing(1)
        label = self._label(heading.upper(), "eyebrow")
        label.setContentsMargins(16, 0, 0, 9)
        box.addWidget(label)
        buttons = []
        for index, text in enumerate(items):
            button = QPushButton(text)
            button.setObjectName("sideItem")
            button.setCheckable(True)
            button.clicked.connect(lambda _=False, i=index: handler(i))
            box.addWidget(button)
            buttons.append(button)
        box.addStretch()
        return rail, buttons

    def _reports_page(self) -> QWidget:
        page = QWidget()
        row = QHBoxLayout(page)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        rail, self.report_buttons = self._side_rail(
            "Event reports", ("All events", "Source activity", "Attack types"), self._report_to
        )
        row.addWidget(rail)
        content, box = self._page()
        self.report_title = self._label("All events", "pageTitle")
        box.addWidget(self.report_title)
        filters = QHBoxLayout()
        filters.addWidget(self._label("Source", "fieldLabel"))
        self.report_source_filter = QComboBox()
        self.report_source_filter.addItem("All sources", None)
        self.report_source_filter.setMinimumWidth(185)
        self.report_source_filter.currentIndexChanged.connect(self._refresh_reports)
        filters.addWidget(self.report_source_filter)
        filters.addStretch()
        self.report_count = self._label("0 events", "muted")
        filters.addWidget(self.report_count)
        box.addLayout(filters)
        chart_panel, chart_box = self._surface("Chart")
        self.report_chart = TrendChart()
        self.report_source_chart = BreakdownChart("source")
        self.report_mix = BreakdownChart()
        chart_box.addWidget(self.report_chart, 1)
        chart_box.addWidget(self.report_source_chart, 1)
        chart_box.addWidget(self.report_mix, 1)
        box.addWidget(chart_panel, 3)
        table_panel, table_box = self._surface("Event summary")
        self.report_table = self._table(
            ("TIME (UTC)", "SOURCE", "TARGET", "ATTACK", "SEVERITY", "FAILURES"),
            (160, 135, 135, 170, 95, 80),
        )
        table_box.addWidget(self.report_table, 1)
        box.addWidget(table_panel, 2)
        row.addWidget(content, 1)
        self._report_to(0)
        return page

    def _correlation_page(self) -> QWidget:
        page = QWidget()
        row = QHBoxLayout(page)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        rail, self.correlation_buttons = self._side_rail(
            "Detection rules", ("SSH brute force",), lambda _: None
        )
        self.correlation_buttons[0].setChecked(True)
        row.addWidget(rail)
        content, box = self._page()
        box.addWidget(self._label("SSH brute force", "pageTitle"))
        box.addWidget(self._label("Failed authentication evidence grouped into bounded detection windows.", "muted"))
        trend_panel, trend_box = self._surface("Failure evidence trend  ·  UTC")
        self.correlation_chart = TrendChart("No failure evidence in emitted alerts")
        trend_box.addWidget(self.correlation_chart, 1)
        box.addWidget(trend_panel, 3)
        table_panel, table_box = self._surface("Detection history")
        self.correlation_table = self._table(
            ("END TIME (UTC)", "SOURCE", "TARGET", "FAILURES", "WINDOW", "LATENCY", "SSH SYN"),
            (165, 130, 130, 85, 85, 90, 90),
        )
        table_box.addWidget(self.correlation_table, 1)
        box.addWidget(table_panel, 2)
        row.addWidget(content, 1)
        return page

    def _alerts_page(self) -> QWidget:
        page, box = self._page()
        box.addWidget(self._label("Alerts", "pageTitle"))
        summary = QHBoxLayout()
        summary.setSpacing(9)
        self.alert_summary = {
            "high": MetricCard("High / critical", "Actionable findings"),
            "medium": MetricCard("Medium", "Moderate severity"),
            "low": MetricCard("Low", "Lower severity"),
            "all": MetricCard("All alerts", "Current replay"),
        }
        for card in self.alert_summary.values():
            summary.addWidget(card, 1)
        box.addLayout(summary)

        filters = QHBoxLayout()
        filters.setSpacing(7)
        self.alert_filter = QLineEdit()
        self.alert_filter.setPlaceholderText("Search alerts…")
        self.alert_filter.setClearButtonEnabled(True)
        self.alert_filter.setAccessibleName("Search alerts")
        self.alert_filter.textChanged.connect(self._apply_filters)
        filters.addWidget(self.alert_filter, 1)
        self.search_scope = QComboBox()
        self.search_scope.setAccessibleName("Search field")
        for label, field in (
            ("All fields", "all"), ("Source", "source"), ("Target", "target"),
            ("Rule", "rule"), ("Explanation", "explanation"),
        ):
            self.search_scope.addItem(label, field)
        self.search_scope.setFixedWidth(130)
        self.search_scope.currentIndexChanged.connect(self._apply_filters)
        filters.addWidget(self.search_scope)
        self.attack_filter = QComboBox()
        self.attack_filter.setAccessibleName("Attack type")
        self.attack_filter.addItem("All attacks", None)
        self.attack_filter.setFixedWidth(180)
        self.attack_filter.currentIndexChanged.connect(self._apply_filters)
        filters.addWidget(self.attack_filter)
        box.addLayout(filters)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        table_panel, table_box = self._surface("Alert list")
        self.table = self._table(
            ("TIME (UTC)", "SEVERITY", "RULE", "SOURCE", "TARGET", "FAILURES", "SSH SYN"),
            (160, 95, 185, 135, 135, 85, 90),
        )
        self.table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
        table_box.addWidget(self.table, 1)
        self.table_hint = self._label("No replay yet. Alerts will appear here after analysis.", "muted")
        table_box.addWidget(self.table_hint)
        splitter.addWidget(table_panel)

        evidence_panel, evidence_box = self._surface("All alert evidence")
        self.evidence_count = self._label("0 alerts", "muted")
        evidence_box.addWidget(self.evidence_count)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        container = QWidget()
        container.setObjectName("evidenceBody")
        self.evidence_layout = QVBoxLayout(container)
        self.evidence_layout.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        self.evidence_layout.setContentsMargins(0, 0, 4, 0)
        self.evidence_layout.setSpacing(7)
        self.evidence_empty = self._label("No replay yet. Alert evidence will appear here.", "muted")
        self.evidence_layout.addWidget(self.evidence_empty)
        self.evidence_layout.addStretch()
        scroll.setWidget(container)
        evidence_box.addWidget(scroll, 1)
        splitter.addWidget(evidence_panel)
        splitter.setSizes([290, 220])
        box.addWidget(splitter, 1)
        return page

    def _settings_page(self) -> QWidget:
        page = QWidget()
        row = QHBoxLayout(page)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        rail, self.settings_buttons = self._side_rail(
            "Replay setup", ("Evidence sources", "Detection rule"), self._settings_to
        )
        row.addWidget(rail)
        self.settings_stack = QStackedWidget()
        self.settings_stack.addWidget(self._evidence_settings())
        self.settings_stack.addWidget(self._detector_settings())
        row.addWidget(self.settings_stack, 1)
        self._settings_to(0)
        return page

    def _monitoring_page(self) -> QWidget:
        page, box = self._page()
        box.addWidget(self._label("AI/ML activity monitor", "pageTitle"))
        note = self._label(
            "Offline replay · one-minute UTC aggregation · local unsupervised anomaly assist. "
            "Scores need five eligible baseline minutes and do not block traffic.", "muted",
        )
        note.setWordWrap(True)
        box.addWidget(note)
        metrics = QHBoxLayout()
        metrics.setSpacing(9)
        self.monitor_cards = {
            "status": MetricCard("Model", "Warming or ready"),
            "baseline": MetricCard("Baseline minutes", "Eligible observed minutes"),
            "anomalies": MetricCard("Anomalies", "Scored activity windows"),
            "cpu": MetricCard("Replay CPU", "Processing time"),
        }
        for card in self.monitor_cards.values():
            metrics.addWidget(card, 1)
        box.addLayout(metrics)
        chart_panel, chart_box = self._surface("Activity trend  ·  latest 60 active minutes")
        self.monitor_chart = MonitoringChart()
        chart_box.addWidget(self.monitor_chart, 1)
        box.addWidget(chart_panel, 2)
        table_panel, table_box = self._surface("Aggregated activity")
        filter_row = QHBoxLayout()
        self.monitor_note = self._label("No replay yet", "muted")
        filter_row.addWidget(self.monitor_note, 1)
        self.monitor_filter = QComboBox()
        self.monitor_filter.addItems(("All minutes", "Anomalies only"))
        self.monitor_filter.setAccessibleName("Activity filter")
        self.monitor_filter.currentIndexChanged.connect(self._refresh_monitor)
        filter_row.addWidget(self.monitor_filter)
        table_box.addLayout(filter_row)
        self.monitor_table = self._table(
            ("MINUTE (UTC)", "FAILURES", "ACCEPTED", "SSH SYN", "ALERTS", "SCORE", "ASSESSMENT", "TOP SIGNAL"),
            (160, 85, 85, 85, 75, 75, 125, 120),
        )
        self.monitor_table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
        table_box.addWidget(self.monitor_table, 1)
        box.addWidget(table_panel, 3)
        return page

    def _live_page(self) -> QWidget:
        page, box = self._page()
        box.addWidget(self._label("Live sensor", "pageTitle"))
        note = self._label(
            "Linux AF_PACKET capture runs in this desktop process. Detection is armed for alerts; "
            "firewall prevention stays disarmed in the desktop preview.", "muted")
        note.setWordWrap(True)
        box.addWidget(note)
        panel, form = self._surface("Capture source")
        grid = QGridLayout()
        self.live_interface = QComboBox()
        self.live_interface.setEditable(True)
        for _, name in socket.if_nameindex() if sys.platform == "linux" else []:
            if name != "lo":
                self.live_interface.addItem(name)
        if self.live_interface.count() == 0:
            self.live_interface.addItem("eth0")
        self.live_target = QLineEdit()
        self.live_target.setPlaceholderText("Protected host IP from EVE-NG / DHCP")
        self.live_auth_log = QLineEdit()
        self.live_auth_log.setPlaceholderText("/var/log/auth.log (optional)")
        self.live_journal_unit = QLineEdit()
        self.live_journal_unit.setPlaceholderText("sshd (optional; use one auth source)")
        self.live_rule = QLineEdit(str(files("argus_security").joinpath("ssh_bruteforce_v1.json")))
        self.live_ml_model = QLineEdit()
        self.live_ml_model.setPlaceholderText("Optional trained autoencoder JSON")
        self.live_cuda_library = QLineEdit()
        self.live_cuda_library.setPlaceholderText("Optional CUDA library; CPU fallback is automatic")
        grid.addLayout(self._field("Capture interface", self.live_interface), 0, 0)
        grid.addLayout(self._field("Protected host IP", self.live_target), 0, 1)
        grid.addLayout(self._field("OpenSSH log", self.live_auth_log), 1, 0)
        grid.addLayout(self._field("Journal unit", self.live_journal_unit), 1, 1)
        grid.addLayout(self._field("EFSM rule file", self.live_rule), 2, 0, 1, 2)
        grid.addLayout(self._field("ML model", self.live_ml_model), 3, 0)
        grid.addLayout(self._field("CUDA library", self.live_cuda_library), 3, 1)
        form.addLayout(grid)
        actions = QHBoxLayout()
        self.live_start_button = QPushButton("Start live capture")
        self.live_start_button.setObjectName("primary")
        self.live_start_button.clicked.connect(self.start_live)
        self.live_stop_button = QPushButton("Stop capture")
        self.live_stop_button.setEnabled(False)
        self.live_stop_button.clicked.connect(self.stop_live)
        actions.addWidget(self.live_start_button)
        actions.addWidget(self.live_stop_button)
        actions.addStretch()
        form.addLayout(actions)
        box.addWidget(panel)
        metrics = QHBoxLayout()
        self.live_cards = {
            "frames": MetricCard("Captured", "Raw frames received"),
            "loss": MetricCard("Capture loss", "Queue and kernel drops"),
            "latency": MetricCard("p99 processing", "Measured event loop time"),
            "alerts": MetricCard("Alerts", "Terminal transitions"),
        }
        for card in self.live_cards.values():
            metrics.addWidget(card, 1)
        box.addLayout(metrics)
        status_panel, status_box = self._surface("Sensor health")
        self.live_status = self._label("Stopped · IDS only · prevention DISARMED", "muted")
        self.live_status.setWordWrap(True)
        status_box.addWidget(self.live_status)
        open_alerts = QPushButton("Open alert queue")
        open_alerts.clicked.connect(lambda: self._nav_to(3))
        status_box.addWidget(open_alerts)
        box.addWidget(status_panel)
        box.addStretch()
        if sys.platform != "linux":
            self.live_start_button.setEnabled(False)
            self.live_status.setText("Live AF_PACKET capture requires Linux. Replay and investigation are available here.")
        return page

    def _evidence_settings(self) -> QWidget:
        page, box = self._page()
        box.addWidget(self._label("Evidence sources", "pageTitle"))
        box.addWidget(self._label("Choose a saved EVE-NG capture, a protected host's OpenSSH log, or both.", "muted"))
        form_panel, form = self._surface("Replay inputs")
        self.capture_metadata = QLineEdit()
        self.capture_metadata.setPlaceholderText("capture-metadata.txt (fills DHCP target and time settings)")
        form.addLayout(self._file_input("Capture metadata", self.capture_metadata, "Metadata files (*.txt);;All files (*)"))
        self.pcap = QLineEdit()
        self.pcap.setPlaceholderText("eve-ng-capture.pcap")
        form.addLayout(self._file_input("EVE-NG PCAP", self.pcap, "PCAP files (*.pcap *.pcapng);;All files (*)"))
        self.auth_log = QLineEdit()
        self.auth_log.setPlaceholderText("auth.log")
        form.addLayout(self._file_input("OpenSSH auth.log", self.auth_log, "Log files (*.log *.txt);;All files (*)"))
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        self.target = QLineEdit()
        self.target.setPlaceholderText("10.10.20.10")
        self.year = self._spin(2000, 2100, datetime.now().year)
        self.timezone = QLineEdit("UTC")
        grid.addLayout(self._field("Protected host IP", self.target), 0, 0, 1, 2)
        grid.addLayout(self._field("Log year", self.year), 1, 0)
        grid.addLayout(self._field("Log timezone", self.timezone), 1, 1)
        form.addLayout(grid)
        box.addWidget(form_panel)
        source_panel, source_box = self._surface("Configured sources")
        self.source_table = self._table(("SOURCE", "PATH", "STATE"), (160, 460, 100))
        self.source_table.setSortingEnabled(False)
        self.source_table.setRowCount(2)
        source_box.addWidget(self.source_table, 1)
        box.addWidget(source_panel, 1)
        note = self._label("Analysis is local. Offline replay does not block traffic.", "muted")
        box.addWidget(note)
        self.pcap.textChanged.connect(self._refresh_source_table)
        self.auth_log.textChanged.connect(self._refresh_source_table)
        self._refresh_source_table()
        return page

    def _detector_settings(self) -> QWidget:
        page, box = self._page()
        box.addWidget(self._label("Detection rule", "pageTitle"))
        box.addWidget(self._label("One deterministic SSH failure-burst rule is available in v1.", "muted"))
        panel, form = self._surface("SSH failure burst")
        grid = QGridLayout()
        grid.setHorizontalSpacing(15)
        grid.setVerticalSpacing(14)
        self.threshold = self._spin(1, 1000, 5)
        self.window_seconds = self._spin(1, 86_400, 60)
        self.quiet_seconds = self._spin(1, 86_400, 60)
        self.state_ttl_seconds = self._spin(1, 86_400, 300)
        self.max_states = self._spin(1, 1_000_000, 10_000)
        self.ssh_port = self._spin(1, 65_535, 22)
        for index, (label, widget) in enumerate((
            ("Failed logins to alert", self.threshold),
            ("Failure window (seconds)", self.window_seconds),
            ("Rearm after quiet (seconds)", self.quiet_seconds),
            ("State lifetime (seconds)", self.state_ttl_seconds),
            ("Maximum tracked sources", self.max_states),
            ("SSH destination port", self.ssh_port),
        )):
            grid.addLayout(self._field(label, widget), index // 2, index % 2)
        form.addLayout(grid)
        box.addWidget(panel)
        box.addStretch()
        return page

    def _field(self, label: str, widget: QWidget) -> QVBoxLayout:
        field = QVBoxLayout()
        field.setSpacing(5)
        field.addWidget(self._label(label, "fieldLabel"))
        field.addWidget(widget)
        return field

    def _file_input(self, label: str, field: QLineEdit, filter_text: str) -> QVBoxLayout:
        group = QVBoxLayout()
        group.setSpacing(5)
        group.addWidget(self._label(label, "fieldLabel"))
        row = QHBoxLayout()
        row.setSpacing(7)
        row.addWidget(field, 1)
        browse = QPushButton("Browse")
        browse.clicked.connect(lambda: self._browse(field, filter_text))
        row.addWidget(browse)
        group.addLayout(row)
        return group

    def _browse(self, field: QLineEdit, filter_text: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose evidence file", "", filter_text)
        if path:
            field.setText(path)
            if field is self.capture_metadata:
                try:
                    self._apply_capture_metadata()
                except (OSError, ValueError) as error:
                    QMessageBox.warning(self, "Invalid capture metadata", str(error))

    def _apply_capture_metadata(self) -> None:
        metadata = load_capture_metadata(self.capture_metadata.text().strip())
        self.target.setText(metadata.target_ip)
        self.year.setValue(metadata.year)
        self.timezone.setText(metadata.log_timezone)
        self.ssh_port.setValue(metadata.ssh_port)

    def _nav_to(self, index: int) -> None:
        self.pages.setCurrentIndex(index)
        for number, button in enumerate(self.nav_buttons):
            button.setChecked(number == index)
        section = ("Events overview", "Event reports", "SSH brute force", "Alert queue",
                   "Replay setup", "Activity monitor", "Capture controls")[index]
        self.breadcrumb.setText(f"{self.PAGE_NAMES[index]}  /  {section}")

    def _report_to(self, index: int) -> None:
        self.report_mode = index
        for number, button in enumerate(self.report_buttons):
            button.setChecked(number == index)
        self.report_title.setText(("All events", "Source activity", "Attack types")[index])
        self._refresh_reports()

    def _settings_to(self, index: int) -> None:
        self.settings_stack.setCurrentIndex(index)
        for number, button in enumerate(self.settings_buttons):
            button.setChecked(number == index)

    def _focus_search(self) -> None:
        self._nav_to(3)
        self.alert_filter.setFocus()

    def _toggle_theme(self, dark: bool) -> None:
        self.root.setStyleSheet(_DARK_STYLE if dark else _LIGHT_STYLE)
        self.theme_button.setText("Light mode" if dark else "Dark mode")
        self._refresh_charts()
        self._refresh_monitor()
        self._color_table_severity(self.table, 1)
        self._color_table_severity(self.report_table, 4)

    def _severity_color(self, severity: str) -> QColor:
        if severity.lower() in {"critical", "high"}:
            return QColor("#e67b70" if self.theme_button.isChecked() else "#d35149")
        return QColor("#70c5db" if self.theme_button.isChecked() else "#3386a5")

    def _color_table_severity(self, table: QTableWidget, column: int) -> None:
        for row in range(table.rowCount()):
            item = table.item(row, column)
            if item is not None:
                item.setForeground(self._severity_color(item.text()))

    def _refresh_source_table(self) -> None:
        for row, (name, value) in enumerate((("EVE-NG PCAP", self.pcap.text().strip()),
                                             ("OpenSSH auth.log", self.auth_log.text().strip()))):
            for column, text in enumerate((name, value or "—", "Selected" if value else "Not set")):
                self.source_table.setItem(row, column, QTableWidgetItem(text))
        sources = [name for name, value in (("PCAP", self.pcap.text().strip()),
                                            ("auth.log", self.auth_log.text().strip())) if value]
        if hasattr(self, "dashboard_sources_note"):
            self.dashboard_sources_note.setText("Evidence: " + (" + ".join(sources) if sources else "no files selected"))

    def _clear_recent(self) -> None:
        while self.recent_layout.count() > 1:
            item = self.recent_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

    def _clear_alert_cards(self) -> None:
        for card in self.alert_cards.values():
            self.evidence_layout.removeWidget(card)
            card.setParent(None)
            card.deleteLater()
        self.alert_cards.clear()

    def _build_alert_cards(self) -> None:
        self._clear_alert_cards()
        ordered = sorted(range(len(self.alerts)), key=lambda index: self.alerts[index].timestamp, reverse=True)
        for number, index in enumerate(ordered, 1):
            card = AlertEvidenceCard(self.alerts[index], number)
            self.evidence_layout.insertWidget(self.evidence_layout.count() - 1, card)
            self.alert_cards[index] = card

    def _refresh_dashboard(self) -> None:
        metrics = self.result.metrics if self.result is not None else None
        for key, value in (
            ("alerts", metrics.alerts_emitted if metrics else None),
            ("failures", metrics.auth_failures if metrics else None),
            ("syn", metrics.ssh_syn_seen if metrics else None),
            ("evictions", metrics.state_evictions if metrics else None),
        ):
            self.cards[key].value.setText(str(value) if value is not None else "—")

        counts = Counter(alert.source_ip for alert in self.alerts)
        self.dashboard_sources.setSortingEnabled(False)
        self.dashboard_sources.setRowCount(0)
        for source, count in counts.most_common(5):
            row = self.dashboard_sources.rowCount()
            self.dashboard_sources.insertRow(row)
            self.dashboard_sources.setItem(row, 0, SortableItem(source, _ip_sort_key(source)))
            self.dashboard_sources.setItem(row, 1, SortableItem(str(count), count))
        self.dashboard_sources.setSortingEnabled(True)

        self._clear_recent()
        recent = sorted(self.alerts, key=lambda alert: alert.timestamp, reverse=True)[:6]
        if not recent:
            self.recent_layout.insertWidget(0, self._label("No alerts in this replay.", "muted"))
        else:
            for alert in recent:
                item = QFrame()
                item.setObjectName("evidenceCard")
                line = QVBoxLayout(item)
                line.setContentsMargins(8, 6, 8, 6)
                line.setSpacing(2)
                label = self._label(f"{_attack_name(alert.rule)}  ·  {alert.source_ip}", "cardTitle")
                label.setWordWrap(True)
                line.addWidget(label)
                line.addWidget(self._label(
                    alert.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"), "cardTime"
                ))
                self.recent_layout.insertWidget(self.recent_layout.count() - 1, item)

        self.dashboard_subtitle.setText(
            "Live sensor alerts and packet health from the selected interface." if self.live_mode else
            "Local replay summary from the imported SSH log and PCAP.")
        if self.live_mode:
            self.health.setText(
                f"{metrics.packets_seen if metrics else 0} captured frames · "
                f"{metrics.auth_successes if metrics else 0} accepted logins · "
                "Live packet loss and p99 latency are shown in the Live tab.")
        elif metrics is None:
            self.health.setText("Run health appears after replay. Capture loss is unknown for offline PCAPs.")
        else:
            memory = f"{metrics.peak_rss_mb:.1f} MB" if metrics.peak_rss_mb is not None else "unavailable"
            self.health.setText(
                f"{metrics.packets_seen} packets read  ·  {metrics.auth_successes} accepted logins  ·  "
                f"{metrics.state_expirations} expired states  ·  peak memory {memory}\n"
                "Offline PCAP capture loss: unknown."
            )

    def _update_source_filter(self) -> None:
        current = self.report_source_filter.currentData()
        sources = sorted({alert.source_ip for alert in self.alerts}, key=_ip_sort_key)
        self.report_source_filter.blockSignals(True)
        self.report_source_filter.clear()
        self.report_source_filter.addItem("All sources", None)
        for source in sources:
            self.report_source_filter.addItem(source, source)
        if current in sources:
            self.report_source_filter.setCurrentIndex(sources.index(current) + 1)
        self.report_source_filter.blockSignals(False)

    def _update_attack_filter(self) -> None:
        current = self.attack_filter.currentData()
        rules = sorted({alert.rule for alert in self.alerts}, key=_attack_name)
        self.attack_filter.blockSignals(True)
        self.attack_filter.clear()
        self.attack_filter.addItem("All attacks", None)
        for rule in rules:
            self.attack_filter.addItem(_attack_name(rule), rule)
        if current in rules:
            self.attack_filter.setCurrentIndex(rules.index(current) + 1)
        self.attack_filter.blockSignals(False)

    def _refresh_reports(self) -> None:
        source = self.report_source_filter.currentData()
        alerts = tuple(alert for alert in self.alerts if source is None or alert.source_ip == source)
        self.report_count.setText(f"{len(alerts)} retained alerts")
        self.report_chart.setVisible(self.report_mode == 0)
        self.report_source_chart.setVisible(self.report_mode == 1)
        self.report_mix.setVisible(self.report_mode == 2)
        light = not self.theme_button.isChecked()
        self.report_chart.set_data(tuple(alert.timestamp for alert in alerts), light)
        self.report_source_chart.set_data(alerts, light)
        self.report_mix.set_data(alerts, light)
        self.report_table.setSortingEnabled(False)
        self.report_table.setRowCount(0)
        for alert in alerts:
            row = self.report_table.rowCount()
            self.report_table.insertRow(row)
            values = (
                alert.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                alert.source_ip, alert.target, _attack_name(alert.rule), alert.severity.upper(), str(alert.failure_count),
            )
            keys = (
                alert.timestamp.timestamp(), _ip_sort_key(alert.source_ip), _ip_sort_key(alert.target),
                alert.rule.casefold(),
                {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(alert.severity.lower(), 4),
                alert.failure_count,
            )
            for column, (value, key) in enumerate(zip(values, keys)):
                self.report_table.setItem(row, column, SortableItem(value, key))
        self.report_table.setSortingEnabled(True)
        self._color_table_severity(self.report_table, 4)

    def _refresh_correlation(self) -> None:
        times = []
        for alert in self.alerts:
            for raw in alert.evidence_times:
                try:
                    stamp = datetime.fromisoformat(raw)
                    if stamp.tzinfo is not None:
                        times.append(stamp)
                except ValueError:
                    continue
        self.correlation_chart.set_data(tuple(times), not self.theme_button.isChecked())
        self.correlation_table.setSortingEnabled(False)
        self.correlation_table.setRowCount(0)
        for alert in self.alerts:
            row = self.correlation_table.rowCount()
            self.correlation_table.insertRow(row)
            values = (
                alert.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                alert.source_ip, alert.target, str(alert.failure_count), f"{alert.window_seconds}s",
                f"{alert.detection_latency_seconds:.1f}s", "Seen" if alert.network_syn_seen else "Not seen",
            )
            keys = (alert.timestamp.timestamp(), _ip_sort_key(alert.source_ip), _ip_sort_key(alert.target),
                    alert.failure_count, alert.window_seconds, alert.detection_latency_seconds,
                    int(alert.network_syn_seen))
            for column, (value, key) in enumerate(zip(values, keys)):
                self.correlation_table.setItem(row, column, SortableItem(value, key))
        self.correlation_table.setSortingEnabled(True)

    def _matches_filters(self, alert: Alert) -> bool:
        rule = self.attack_filter.currentData()
        if rule is not None and alert.rule != rule:
            return False
        query = self.alert_filter.text().strip().casefold()
        if not query:
            return True
        fields = {
            "source": alert.source_ip,
            "target": alert.target,
            "rule": f"{alert.rule} {_attack_name(alert.rule)}",
            "explanation": alert.explanation,
        }
        scope = self.search_scope.currentData()
        haystack = fields.get(scope, " ".join((*fields.values(), alert.severity, *alert.evidence_times)))
        return query in haystack.casefold()

    def _apply_filters(self) -> None:
        self.visible_alert_indices = [index for index, alert in enumerate(self.alerts) if self._matches_filters(alert)]
        visible = set(self.visible_alert_indices)
        for index, card in self.alert_cards.items():
            card.setVisible(index in visible)
        shown = len(visible)
        self.evidence_count.setText(f"{shown} of {len(self.alerts)} alerts")
        self.evidence_empty.setVisible(shown == 0)
        if shown == 0:
            self.evidence_empty.setText(
                "No alerts match these filters." if self.alerts else
                "No alerts found in this replay." if self.result is not None else
                "No replay yet. Alert evidence will appear here."
            )
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        for index in self.visible_alert_indices:
            alert = self.alerts[index]
            row = self.table.rowCount()
            self.table.insertRow(row)
            values = (
                alert.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                alert.severity.upper(), alert.rule, alert.source_ip, alert.target,
                str(alert.failure_count), "Seen" if alert.network_syn_seen else "Not seen",
            )
            keys = (
                alert.timestamp.timestamp(),
                {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(alert.severity.lower(), 4),
                alert.rule.casefold(), _ip_sort_key(alert.source_ip), _ip_sort_key(alert.target),
                alert.failure_count, int(alert.network_syn_seen),
            )
            for column, (value, key) in enumerate(zip(values, keys)):
                item = SortableItem(value, key)
                item.setData(Qt.ItemDataRole.UserRole, index)
                self.table.setItem(row, column, item)
        self.table.setSortingEnabled(True)
        self._color_table_severity(self.table, 1)
        self.table_hint.setText(
            f"Showing {shown} of {len(self.alerts)} retained alerts."
            if self.alerts else "No alerts found in this replay."
            if self.result is not None else "No replay yet. Alerts will appear here after analysis."
        )

    def _refresh_charts(self) -> None:
        light = not self.theme_button.isChecked()
        self.dashboard_chart.set_data(tuple(alert.timestamp for alert in self.alerts), light)
        self.dashboard_mix.set_data(self.alerts, light)
        self._refresh_reports()
        self._refresh_correlation()

    def _refresh_monitor(self) -> None:
        summary = self.result.monitoring if self.result is not None else None
        metrics = self.result.metrics if self.result is not None else None
        values = {
            "status": summary.model_status if summary else "—",
            "baseline": f"{summary.baseline_windows}/{summary.min_baseline_windows}" if summary else "—",
            "anomalies": str(summary.anomalous_windows) if summary else "—",
            "cpu": f"{metrics.cpu_seconds:.2f}s" if metrics else "—",
        }
        for key, value in values.items():
            self.monitor_cards[key].value.setText(value)
        windows = summary.windows if summary else ()
        self.monitor_chart.set_data(windows, not self.theme_button.isChecked())
        if summary is None:
            self.monitor_note.setText("No replay yet")
        else:
            retained = len(windows)
            suffix = " · older windows discarded from view" if summary.windows_truncated else ""
            self.monitor_note.setText(
                f"{summary.total_windows} active minutes · {retained} retained · "
                f"score ≥ {summary.anomaly_threshold:g} marks anomaly{suffix}"
            )
        self.monitor_table.setSortingEnabled(False)
        self.monitor_table.setRowCount(0)
        for window in windows:
            if self.monitor_filter.currentIndex() == 1 and window.assessment != "Anomalous":
                continue
            row = self.monitor_table.rowCount()
            self.monitor_table.insertRow(row)
            values = (
                window.start_utc.strftime("%Y-%m-%d %H:%M"),
                str(window.auth_failures), str(window.auth_successes), str(window.ssh_syn),
                str(window.alerts), f"{window.anomaly_score:.2f}" if window.anomaly_score is not None else "—",
                window.assessment, window.top_contributor or "—",
            )
            keys = (
                window.start_utc.timestamp(), window.auth_failures, window.auth_successes,
                window.ssh_syn, window.alerts, window.anomaly_score or 0.0,
                window.assessment, window.top_contributor or "",
            )
            for column, (value, key) in enumerate(zip(values, keys)):
                item = SortableItem(value, key)
                if column == 6 and window.assessment == "Anomalous":
                    item.setForeground(self._severity_color("high"))
                self.monitor_table.setItem(row, column, item)
        self.monitor_table.setSortingEnabled(True)

    def _refresh_all(self) -> None:
        self._refresh_dashboard()
        counts = Counter(alert.severity.lower() for alert in self.alerts)
        self.alert_summary["high"].value.setText(str(counts["high"] + counts["critical"]))
        self.alert_summary["medium"].value.setText(str(counts["medium"]))
        self.alert_summary["low"].value.setText(str(counts["low"]))
        self.alert_summary["all"].value.setText(
            str(self.result.metrics.alerts_emitted) if self.result is not None else "—"
        )
        self._update_source_filter()
        self._update_attack_filter()
        self._build_alert_cards()
        self._apply_filters()
        self._refresh_charts()
        self._refresh_monitor()

    def start_live(self) -> None:
        if sys.platform != "linux" or self.live_worker is not None and self.live_worker.isRunning():
            return
        if self.worker is not None and self.worker.isRunning():
            QMessageBox.warning(self, "Replay in progress", "Wait for the replay before starting live capture.")
            return
        target = self.live_target.text().strip() or self.target.text().strip()
        try:
            ipaddress.ip_address(target)
            local_tz = parse_timezone(self.timezone.text().strip())
            auth_log = Path(self.live_auth_log.text().strip()) if self.live_auth_log.text().strip() else None
            journal_unit = self.live_journal_unit.text().strip() or None
            if auth_log is not None and journal_unit is not None:
                raise ValueError("Select one OpenSSH auth source, either a file or a journal unit")
            rule = Path(self.live_rule.text().strip())
            if not rule.is_file():
                raise ValueError("EFSM rule file not found")
            ml_model = Path(self.live_ml_model.text().strip()) if self.live_ml_model.text().strip() else None
            cuda_library = Path(self.live_cuda_library.text().strip()) if self.live_cuda_library.text().strip() else None
            if ml_model is not None and not ml_model.is_file():
                raise ValueError("ML model file not found")
            if cuda_library is not None and (ml_model is None or not cuda_library.is_file()):
                raise ValueError("CUDA library requires an ML model and an existing library file")
        except ValueError as error:
            QMessageBox.warning(self, "Invalid live settings", str(error))
            return
        self.live_mode = True
        self.alerts = ()
        self.live_metrics = ReplayMetrics()
        self.result = ReplayResult(self.alerts, self.live_metrics, False)
        self._refresh_all()
        self.run_button.setEnabled(False)
        self.export_button.setEnabled(True)
        self.live_start_button.setEnabled(False)
        self.live_stop_button.setEnabled(True)
        self.status_pill.setText("LIVE CAPTURE")
        self.status.setText(f"Starting capture on {self.live_interface.currentText()}…")
        self.live_worker = LiveWorker({
            "interface": self.live_interface.currentText().strip(), "target": target,
            "auth_log": auth_log, "journal_unit": journal_unit, "timezone": local_tz,
            "rule": rule, "database": self.live_database,
            "captures": self.live_database.parent / "captures",
            "ml_model": ml_model, "cuda_library": cuda_library,
        })
        self.live_worker.alert.connect(self._live_alert)
        self.live_worker.failed.connect(self._live_failed)
        self.live_worker.finished.connect(self._live_finished)
        self.live_worker.start()
        self.live_timer.start()

    def stop_live(self) -> None:
        self.live_stop_button.setEnabled(False)
        if self.live_worker is not None:
            self.live_worker.stop()
        self.live_status.setText("Stopping capture…")

    def _live_alert(self, record) -> None:
        failures = record.variables_after.get("failures", 0)
        alert = Alert(
            timestamp=record.timestamp, source_ip=record.source_ip, target=record.target_ip,
            rule=record.rule_id, severity=record.severity,
            failure_count=int(failures) if isinstance(failures, (int, float)) else 0,
            window_seconds=60, evidence_times=(record.timestamp.isoformat(),),
            detection_latency_seconds=record.dwell_ms / 1000,
            explanation=f"{record.event}: {record.from_state} → {record.to_state}. "
                        f"Flow {record.flow_id}; PCAP {record.capture_id or 'unavailable'}.",
            network_syn_seen=record.event == "tcp_syn",
        )
        self.alerts = (*self.alerts, alert)[-500:]
        self.live_metrics.alerts_emitted += 1
        self.result = ReplayResult(self.alerts, self.live_metrics, False)
        self._refresh_all()

    def _refresh_live_health(self) -> None:
        try:
            health = json.loads(self.live_database.with_suffix(".health.json").read_text(encoding="utf-8"))
            updated = datetime.fromisoformat(health["updated_at"])
            if datetime.now(timezone.utc) - updated > timedelta(seconds=5):
                self.live_status.setText("Sensor telemetry is stale; check capture status.")
                return
        except (OSError, ValueError, KeyError, TypeError):
            self.live_status.setText("Waiting for sensor telemetry…")
            return
        self.live_metrics.packets_seen = int(health.get("frames_captured", 0))
        self.live_metrics.auth_failures = int(health.get("auth_failures", 0))
        self.live_metrics.auth_successes = int(health.get("auth_successes", 0))
        self.live_metrics.ssh_syn_seen = int(health.get("ssh_syn_seen", 0))
        self.live_metrics.state_evictions = int(health.get("state_evictions", 0))
        self.live_cards["frames"].value.setText(str(self.live_metrics.packets_seen))
        self.live_cards["loss"].value.setText(f"{health.get('capture_loss_percent', 0):.2f}%")
        latency = health.get("p99_processing_ms")
        self.live_cards["latency"].value.setText(f"{latency:.2f} ms" if latency is not None else "—")
        self.live_cards["alerts"].value.setText(str(health.get("terminal_transitions", 0)))
        self.live_status.setText(
            f"{'Running' if health.get('running') else 'Stopped'} · "
            f"ML {health.get('ml_status', 'disabled')} · "
            f"queue drops {health.get('frames_dropped', 0)} · "
            f"kernel drops {health.get('kernel_drops', 0)} · "
            "prevention DISARMED")
        self.status.setText(f"Live capture · {self.live_metrics.packets_seen} frames · "
                            f"{self.live_metrics.alerts_emitted} alerts")
        self._refresh_dashboard()
        self.monitor_cards["status"].value.setText(str(health.get("ml_status", "disabled")).upper())

    def _live_failed(self, message: str) -> None:
        self.live_status.setText(f"Capture failed: {message}")
        QMessageBox.critical(self, "Live capture failed", message)

    def _live_finished(self) -> None:
        self.live_timer.stop()
        self.live_mode = False
        self.live_start_button.setEnabled(sys.platform == "linux")
        self.live_stop_button.setEnabled(False)
        self.run_button.setEnabled(True)
        self.status_pill.setText("CAPTURE STOPPED")
        self.live_worker = None
        self.status.setText("Live capture stopped. Retained alerts remain available for investigation.")

    def closeEvent(self, event) -> None:
        if self.live_worker is not None and self.live_worker.isRunning():
            self.live_worker.stop()
            if not self.live_worker.wait(5000):
                event.ignore()
                return
        super().closeEvent(event)

    def start_replay(self) -> None:
        if self.live_mode:
            QMessageBox.warning(self, "Live capture running", "Stop live capture before starting a replay.")
            return
        if self.worker is not None and self.worker.isRunning():
            return
        if self.capture_metadata.text().strip():
            try:
                self._apply_capture_metadata()
            except (OSError, ValueError) as error:
                self._nav_to(4)
                self._settings_to(0)
                QMessageBox.warning(self, "Invalid capture metadata", str(error))
                return
        if not self.target.text().strip() or not (self.pcap.text().strip() or self.auth_log.text().strip()):
            self._nav_to(4)
            self._settings_to(0)
            QMessageBox.warning(self, "Missing input", "Enter a protected host IP and select at least one evidence file.")
            return
        try:
            ipaddress.ip_address(self.target.text().strip())
            local_tz = parse_timezone(self.timezone.text().strip())
            config = DetectorConfig(
                failure_threshold=self.threshold.value(),
                window_seconds=self.window_seconds.value(),
                quiet_seconds=self.quiet_seconds.value(),
                state_ttl_seconds=self.state_ttl_seconds.value(),
                max_states=self.max_states.value(),
                ssh_port=self.ssh_port.value(),
            )
        except ValueError as error:
            self._nav_to(4)
            QMessageBox.warning(self, "Invalid replay settings", str(error))
            return
        settings = {
            "pcap_path": self.pcap.text().strip() or None,
            "auth_log_path": self.auth_log.text().strip() or None,
            "target_ip": self.target.text().strip(),
            "year": self.year.value(),
            "local_tz": local_tz,
            "config": config,
        }
        self.result = None
        self.alerts = ()
        self.alert_filter.blockSignals(True)
        self.alert_filter.clear()
        self.alert_filter.blockSignals(False)
        self.search_scope.setCurrentIndex(0)
        self._refresh_all()
        self.run_button.setEnabled(False)
        self.export_button.setEnabled(False)
        self.progress.show()
        self.status_pill.setText("ANALYZING")
        self.status.setText("Replaying evidence…")
        self.worker = ReplayWorker(settings)
        self.worker.completed.connect(self.finish_replay)
        self.worker.failed.connect(self.fail_replay)
        self.worker.start()

    def finish_replay(self, result: ReplayResult) -> None:
        self.result = result
        self.alerts = result.alerts
        self.run_button.setEnabled(True)
        self.export_button.setEnabled(True)
        self.progress.hide()
        self.status_pill.setText("REPLAY COMPLETE")
        suffix = " Latest 500 alerts retained." if result.alerts_truncated else ""
        self.status.setText(
            f"Replay complete in {result.metrics.replay_seconds:.2f}s · "
            f"{result.metrics.alerts_emitted} alert(s).{suffix}"
        )
        self._refresh_all()

    def fail_replay(self, message: str) -> None:
        self.run_button.setEnabled(True)
        self.export_button.setEnabled(self.result is not None)
        self.progress.hide()
        self.status_pill.setText("REPLAY FAILED")
        self.status.setText("Replay failed. Check the evidence files and settings.")
        QMessageBox.critical(self, "Replay error", message)

    def export_json(self) -> None:
        if self.result is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export replay JSON", "argus-replay.json", "JSON files (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as stream:
                json.dump(self.result.to_dict(), stream, indent=2)
                stream.write("\n")
        except OSError as error:
            QMessageBox.critical(self, "Export failed", str(error))
            return
        self.status.setText(f"Replay JSON exported to {path}")


def launch() -> int:
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    window.show()
    return app.exec()
