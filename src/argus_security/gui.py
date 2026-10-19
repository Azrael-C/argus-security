"""Local investigation dashboard for offline EVE-NG evidence replay."""

from __future__ import annotations

import json
import ipaddress
from collections import Counter
from datetime import datetime, timezone

from PySide6.QtCore import Qt, QRectF, QThread, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QKeySequence, QPainter, QPen, QShortcut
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
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .detector import DetectorConfig
from .ingest import parse_timezone
from .models import Alert, ReplayResult
from .replay import run_replay


_STYLE = """
QWidget#root { background: #080f1d; color: #e8f0fa; font-family: "Segoe UI", "Noto Sans"; }
QLabel { color: #e8f0fa; }
QLabel#eyebrow { color: #55d5e9; font-size: 10px; font-weight: 800; letter-spacing: 1px; }
QLabel#sectionTitle { color: #eef5ff; font-size: 17px; font-weight: 700; }
QLabel#fieldLabel { color: #a7bad3; font-size: 11px; font-weight: 600; }
QLabel#muted { color: #8fa3bf; font-size: 11px; }
QLabel#status { color: #a8bdd5; font-size: 12px; }
QLabel#statusPill { background: #123c47; border: 1px solid #236978; border-radius: 10px;
                    color: #69dbe8; padding: 6px 12px; font-size: 10px; font-weight: 800; }
QFrame#sidebar, QFrame#surface, QFrame#metricCard {
    background: #111c2d; border: 1px solid #25354b; border-radius: 13px;
}
QFrame#metricCard { background: #132136; }
QWidget#sidebarBody { background: #111c2d; }
QWidget#evidenceBody { background: #111c2d; }
QLabel#metricValue { color: #f4f9ff; font-size: 27px; font-weight: 800; }
QLabel#metricLabel { color: #a8bdd6; font-size: 11px; font-weight: 700; }
QLabel#metricDetail { color: #7f95b1; font-size: 10px; }
QFrame#alertCard { background: #132136; border: 1px solid #2c425c; border-radius: 9px; }
QLabel#cardTitle { color: #f4f9ff; font-size: 12px; font-weight: 750; }
QLabel#cardMeta { color: #a8bdd6; font-size: 11px; }
QLabel#cardEvidence { color: #dce8f5; font-size: 11px; }
QLabel#cardTime { color: #90a9c2; font-size: 10px; }
QLabel#severityHigh { color: #ffb77b; font-size: 10px; font-weight: 800; }
QLabel#severityOther { color: #79dbe7; font-size: 10px; font-weight: 800; }
QLineEdit, QSpinBox, QComboBox {
    background: #0c1728; color: #e8f0fa; border: 1px solid #31445d;
    border-radius: 7px; padding: 8px; selection-background-color: #146e81;
}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus { border-color: #51cfe2; }
QLineEdit::placeholder { color: #7389a4; }
QPushButton { background: #1b2d44; color: #e1edf9; border: 1px solid #36506d;
              border-radius: 7px; padding: 8px 12px; font-weight: 650; }
QPushButton:hover { background: #29415d; border-color: #5b819e; }
QPushButton:disabled { background: #192538; color: #6f8197; border-color: #2d3d50; }
QPushButton#primary { background: #37c5da; color: #051522; border: 1px solid #61dbe9;
                      font-size: 12px; font-weight: 800; padding: 11px; }
QPushButton#primary:hover { background: #6cdeeb; }
QPushButton#primary:disabled { background: #416775; color: #a7c5ce; }
QToolButton { background: transparent; color: #a7c3db; border: none; padding: 6px 0;
              text-align: left; font-weight: 700; }
QToolButton:hover { color: #5cdbeb; }
QTableWidget { background: #101c2e; color: #e8f0fa; border: none;
               alternate-background-color: #142239; gridline-color: #26364d; }
QTableWidget::item { padding: 7px; }
QTableWidget::item:selected { background: #1c5368; color: #ffffff; }
QComboBox QAbstractItemView { background: #111c2d; color: #e8f0fa; selection-background-color: #1c5368; }
QHeaderView::section { background: #17263b; color: #9fb6ce; border: none;
                       border-bottom: 1px solid #31435b; padding: 9px; font-size: 11px;
                       font-weight: 700; }
QScrollArea { background: transparent; border: none; }
QScrollBar:vertical { background: #0d1829; width: 9px; }
QScrollBar::handle:vertical { background: #3d536c; border-radius: 4px; min-height: 20px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QSplitter::handle { background: #22364d; height: 5px; }
QProgressBar { background: #17263b; border: none; border-radius: 2px; }
QProgressBar::chunk { background: #37c5da; border-radius: 2px; }
"""

_LIGHT_STYLE = """
QWidget#root { background: #f2f4f7; color: #1d2834; font-family: "Segoe UI", "Noto Sans"; }
QLabel { color: #1d2834; }
QLabel#eyebrow { color: #08778a; font-size: 10px; font-weight: 800; letter-spacing: 1px; }
QLabel#sectionTitle { color: #172638; font-size: 17px; font-weight: 700; }
QLabel#fieldLabel { color: #536b82; font-size: 11px; font-weight: 600; }
QLabel#muted { color: #60778d; font-size: 11px; }
QLabel#status { color: #526a80; font-size: 12px; }
QLabel#statusPill { background: #e1f7f8; border: 1px solid #9dcdd4; border-radius: 10px;
                    color: #087386; padding: 6px 12px; font-size: 10px; font-weight: 800; }
QFrame#sidebar, QFrame#surface, QFrame#metricCard {
    background: #ffffff; border: 1px solid #cad5df; border-radius: 13px;
}
QFrame#metricCard { background: #fafdff; }
QWidget#sidebarBody { background: #ffffff; }
QWidget#evidenceBody { background: #ffffff; }
QLabel#metricValue { color: #172638; font-size: 27px; font-weight: 800; }
QLabel#metricLabel { color: #49637a; font-size: 11px; font-weight: 700; }
QLabel#metricDetail { color: #667f94; font-size: 10px; }
QFrame#alertCard { background: #fafdff; border: 1px solid #c8d6e1; border-radius: 9px; }
QLabel#cardTitle { color: #172638; font-size: 12px; font-weight: 750; }
QLabel#cardMeta { color: #506a80; font-size: 11px; }
QLabel#cardEvidence { color: #253b4e; font-size: 11px; }
QLabel#cardTime { color: #667f94; font-size: 10px; }
QLabel#severityHigh { color: #a53d2d; font-size: 10px; font-weight: 800; }
QLabel#severityOther { color: #087386; font-size: 10px; font-weight: 800; }
QLineEdit, QSpinBox, QComboBox { background: #ffffff; color: #172638; border: 1px solid #aebfcc;
                      border-radius: 7px; padding: 8px; selection-background-color: #bce9ef; }
QLineEdit:focus, QSpinBox:focus, QComboBox:focus { border-color: #168da0; }
QLineEdit::placeholder { color: #7e91a2; }
QPushButton { background: #ecf2f7; color: #203749; border: 1px solid #adbfce;
              border-radius: 7px; padding: 8px 12px; font-weight: 650; }
QPushButton:hover { background: #dbeaf0; border-color: #6ba7b6; }
QPushButton:disabled { background: #edf1f3; color: #8c9dac; border-color: #d5dfe6; }
QPushButton#primary { background: #1b9db1; color: #ffffff; border: 1px solid #168ca0;
                      font-size: 12px; font-weight: 800; padding: 11px; }
QPushButton#primary:hover { background: #087e93; }
QPushButton#primary:disabled { background: #9ac6ce; color: #e8f2f4; }
QToolButton { background: transparent; color: #406479; border: none; padding: 6px 0;
              text-align: left; font-weight: 700; }
QToolButton:hover { color: #08778a; }
QTableWidget { background: #ffffff; color: #1d2834; border: none;
               alternate-background-color: #f2f6f9; gridline-color: #d6e0e8; }
QTableWidget::item { padding: 7px; }
QTableWidget::item:selected { background: #c8eaf0; color: #122b37; }
QComboBox QAbstractItemView { background: #ffffff; color: #1d2834; selection-background-color: #c8eaf0; }
QHeaderView::section { background: #edf3f7; color: #4b647a; border: none;
                       border-bottom: 1px solid #becdd9; padding: 9px; font-size: 11px;
                       font-weight: 700; }
QScrollArea { background: transparent; border: none; }
QScrollBar:vertical { background: #e8eef3; width: 9px; }
QScrollBar::handle:vertical { background: #aebfcb; border-radius: 4px; min-height: 20px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QSplitter::handle { background: #d7e2e9; height: 5px; }
QProgressBar { background: #dbe9ef; border: none; border-radius: 2px; }
QProgressBar::chunk { background: #1b9db1; border-radius: 2px; }
"""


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


class MetricCard(QFrame):
    def __init__(self, label: str, detail: str) -> None:
        super().__init__()
        self.setObjectName("metricCard")
        box = QVBoxLayout(self)
        box.setContentsMargins(15, 12, 15, 12)
        box.setSpacing(3)
        title = QLabel(label.upper())
        title.setObjectName("metricLabel")
        self.value = QLabel("—")
        self.value.setObjectName("metricValue")
        note = QLabel(detail)
        note.setObjectName("metricDetail")
        box.addWidget(title)
        box.addWidget(self.value)
        box.addWidget(note)


def _attack_name(rule: str) -> str:
    return "SSH failure burst" if rule == "SSH_FAILURE_BURST_V1" else rule.replace("_", " ").title()


def _evidence_time(value: str) -> str:
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc).strftime("%m-%d %H:%M:%S")
    except ValueError:
        return value


class AlertActivityChart(QWidget):
    """A small histogram of visible alerts over UTC time."""

    def __init__(self) -> None:
        super().__init__()
        self.alerts: tuple[Alert, ...] = ()
        self.light = False
        self.setMinimumHeight(65)
        self.setAccessibleName("Visible alerts over time")

    def set_data(self, alerts: tuple[Alert, ...], light: bool) -> None:
        self.alerts = alerts
        self.light = light
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        text_color = QColor("#506a80" if self.light else "#a8bdd6")
        line_color = QColor("#cad5df" if self.light else "#31445d")
        bar_color = QColor("#1b9db1" if self.light else "#37c5da")
        painter.setPen(QPen(text_color))
        if not self.alerts:
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No alerts in this view")
            return

        stamps = [alert.timestamp.astimezone(timezone.utc).timestamp() for alert in self.alerts]
        first, last = min(stamps), max(stamps)
        bucket_count = 1 if first == last else min(8, max(2, len(stamps)))
        counts = [0] * bucket_count
        for stamp in stamps:
            slot = min(bucket_count - 1, int((stamp - first) / (last - first) * bucket_count)) if first != last else 0
            counts[slot] += 1

        left, right = 15.0, float(self.width() - 15)
        top, baseline = 13.0, float(self.height() - 25)
        chart_height = max(8.0, baseline - top)
        painter.setPen(QPen(line_color, 1))
        painter.drawLine(int(left), int(baseline), int(right), int(baseline))
        painter.setFont(QFont("Segoe UI", 8))
        slot_width = (right - left) / bucket_count
        for index, count in enumerate(counts):
            if count == 0:
                continue
            height = max(5.0, chart_height * count / max(counts))
            width = min(44.0, slot_width * 0.62)
            x = left + index * slot_width + (slot_width - width) / 2
            y = baseline - height
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(bar_color)
            painter.drawRoundedRect(QRectF(x, y, width, height), 3, 3)
            painter.setPen(QPen(text_color))
            painter.drawText(QRectF(x - 8, max(0.0, y - 17), width + 16, 16), Qt.AlignmentFlag.AlignCenter, str(count))

        first_text = datetime.fromtimestamp(first, timezone.utc).strftime("%m-%d %H:%M UTC")
        last_text = datetime.fromtimestamp(last, timezone.utc).strftime("%m-%d %H:%M UTC")
        painter.setPen(QPen(text_color))
        painter.drawText(QRectF(left, baseline + 4, right - left, 17), Qt.AlignmentFlag.AlignLeft, first_text)
        if first != last:
            painter.drawText(QRectF(left, baseline + 4, right - left, 17), Qt.AlignmentFlag.AlignRight, last_text)


class AttackMixChart(QWidget):
    """Horizontal counts for attack rules in the visible alert set."""

    def __init__(self) -> None:
        super().__init__()
        self.alerts: tuple[Alert, ...] = ()
        self.light = False
        self.setMinimumHeight(65)
        self.setAccessibleName("Visible alerts by attack type")

    def set_data(self, alerts: tuple[Alert, ...], light: bool) -> None:
        self.alerts = alerts
        self.light = light
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        text_color = QColor("#506a80" if self.light else "#a8bdd6")
        track_color = QColor("#e1eaf0" if self.light else "#26384f")
        bar_color = QColor("#1b9db1" if self.light else "#37c5da")
        painter.setPen(QPen(text_color))
        if not self.alerts:
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No attack types in this view")
            return

        counts = Counter(_attack_name(alert.rule) for alert in self.alerts)
        group_limit = max(1, int((self.height() - 12) / 18))
        groups = counts.most_common(group_limit)
        if len(counts) > group_limit:
            groups = groups[:group_limit - 1]
            groups.append(("Other", sum(counts.values()) - sum(count for _, count in groups)))
        painter.setFont(QFont("Segoe UI", 8))
        row_height = min(25.0, max(18.0, (self.height() - 12) / len(groups)))
        label_width = min(125.0, max(80.0, self.width() * 0.39))
        right = float(self.width() - 17)
        bar_left = label_width + 10
        bar_width = max(10.0, right - bar_left - 20)
        maximum = max(count for _, count in groups)
        metrics = QFontMetrics(painter.font())
        for index, (name, count) in enumerate(groups):
            y = 7.0 + index * row_height
            painter.setPen(QPen(text_color))
            painter.drawText(
                QRectF(5, y, label_width - 5, row_height),
                Qt.AlignmentFlag.AlignVCenter,
                metrics.elidedText(name, Qt.TextElideMode.ElideRight, int(label_width - 8)),
            )
            bar_y = y + (row_height - 10) / 2
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(track_color)
            painter.drawRoundedRect(QRectF(bar_left, bar_y, bar_width, 10), 4, 4)
            painter.setBrush(bar_color)
            painter.drawRoundedRect(QRectF(bar_left, bar_y, bar_width * count / maximum, 10), 4, 4)
            painter.setPen(QPen(text_color))
            painter.drawText(QRectF(right - 17, y, 20, row_height), Qt.AlignmentFlag.AlignVCenter, str(count))


class AlertEvidenceCard(QFrame):
    def __init__(self, alert: Alert, number: int) -> None:
        super().__init__()
        self.setObjectName("alertCard")
        box = QVBoxLayout(self)
        box.setContentsMargins(13, 11, 13, 11)
        box.setSpacing(6)
        header = QHBoxLayout()
        title = QLabel(f"{number:03d}  {_attack_name(alert.rule)}")
        title.setObjectName("cardTitle")
        severity = QLabel(alert.severity.upper())
        severity.setObjectName("severityHigh" if alert.severity.lower() in {"high", "critical"} else "severityOther")
        time = QLabel(alert.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
        time.setObjectName("cardTime")
        header.addWidget(title)
        header.addWidget(severity)
        header.addStretch()
        header.addWidget(time)
        box.addLayout(header)

        meta = QLabel(
            f"{alert.source_ip} → {alert.target}   ·   {alert.failure_count} failed logins   ·   "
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
        timeline = QLabel("Failures (UTC): " + "  ·  ".join(_evidence_time(value) for value in alert.evidence_times))
        timeline.setObjectName("cardTime")
        timeline.setTextFormat(Qt.TextFormat.PlainText)
        timeline.setWordWrap(True)
        timeline.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        box.addWidget(timeline)
        self.timeline = timeline


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Offline intrusion investigation")
        self.resize(1280, 840)
        self.setMinimumSize(1040, 690)
        self.worker: ReplayWorker | None = None
        self.result: ReplayResult | None = None
        self.alerts: tuple[Alert, ...] = ()
        self.visible_alert_indices: list[int] = []

        root = QWidget()
        root.setObjectName("root")
        root.setStyleSheet(_STYLE)
        self.root = root
        page = QVBoxLayout(root)
        page.setContentsMargins(22, 19, 22, 20)
        page.setSpacing(0)

        columns = QHBoxLayout()
        columns.setSpacing(18)
        columns.addWidget(self._sidebar(), 0)
        columns.addWidget(self._investigation(), 1)
        page.addLayout(columns, 1)
        self.setCentralWidget(root)
        QShortcut(QKeySequence("F5"), self).activated.connect(self.start_replay)
        QShortcut(QKeySequence.StandardKey.Find, self).activated.connect(self.alert_filter.setFocus)
        QShortcut(QKeySequence("Ctrl+E"), self).activated.connect(self.export_json)

    def _sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(340)
        outer = QVBoxLayout(sidebar)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        shell = QWidget()
        shell.setObjectName("sidebarBody")
        box = QVBoxLayout(shell)
        box.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        box.setContentsMargins(19, 18, 19, 10)
        box.setSpacing(13)

        box.addWidget(self._label("01 / EVIDENCE", "eyebrow"))
        box.addWidget(self._label("Replay sources", "sectionTitle"))
        box.addWidget(self._label("Load a PCAP, an OpenSSH log, or both.", "muted"))
        self.pcap = QLineEdit()
        self.pcap.setPlaceholderText("eve-ng-capture.pcap")
        box.addLayout(self._file_input("EVE-NG PCAP", self.pcap, "PCAP files (*.pcap *.pcapng);;All files (*)"))
        self.auth_log = QLineEdit()
        self.auth_log.setPlaceholderText("auth.log")
        box.addLayout(self._file_input("OpenSSH auth.log", self.auth_log, "Log files (*.log *.txt);;All files (*)"))

        box.addSpacing(5)
        box.addWidget(self._label("02 / DETECTION", "eyebrow"))
        self.target = QLineEdit()
        self.target.setPlaceholderText("10.10.20.10")
        box.addLayout(self._field("Protected host IP", self.target))
        self.threshold = self._spin(1, 1000, 5)
        box.addLayout(self._field("Failed logins to alert", self.threshold))

        settings = QGridLayout()
        settings.setHorizontalSpacing(9)
        self.year = self._spin(2000, 2100, datetime.now().year)
        self.timezone = QLineEdit("UTC")
        settings.addLayout(self._field("Log year", self.year), 0, 0)
        settings.addLayout(self._field("Log timezone", self.timezone), 0, 1)
        box.addLayout(settings)

        self.advanced_toggle = QToolButton()
        self.advanced_toggle.setText(">  Advanced detection settings")
        self.advanced_toggle.setCheckable(True)
        self.advanced_toggle.toggled.connect(self._toggle_advanced)
        box.addWidget(self.advanced_toggle)
        self.advanced_panel = QWidget()
        advanced = QVBoxLayout(self.advanced_panel)
        advanced.setContentsMargins(0, 0, 0, 0)
        advanced.setSpacing(9)
        self.window_seconds = self._spin(1, 86_400, 60)
        self.quiet_seconds = self._spin(1, 86_400, 60)
        self.state_ttl_seconds = self._spin(1, 86_400, 300)
        self.max_states = self._spin(1, 1_000_000, 10_000)
        self.ssh_port = self._spin(1, 65_535, 22)
        for label, widget in (
            ("Failure window (seconds)", self.window_seconds),
            ("Rearm after quiet (seconds)", self.quiet_seconds),
            ("State lifetime (seconds)", self.state_ttl_seconds),
            ("Maximum tracked sources", self.max_states),
            ("SSH destination port", self.ssh_port),
        ):
            advanced.addLayout(self._field(label, widget))
        self.advanced_panel.setVisible(False)
        box.addWidget(self.advanced_panel)
        box.addStretch()
        scroll.setWidget(shell)
        outer.addWidget(scroll, 1)

        footer = QWidget()
        footer_box = QVBoxLayout(footer)
        footer_box.setContentsMargins(19, 8, 19, 17)
        footer_box.setSpacing(8)
        self.run_button = QPushButton("Run replay  →")
        self.run_button.setObjectName("primary")
        self.run_button.clicked.connect(self.start_replay)
        footer_box.addWidget(self.run_button)
        note = self._label("Analysis is local. Offline replay does not block traffic.", "muted")
        note.setWordWrap(True)
        footer_box.addWidget(note)
        outer.addWidget(footer)
        return sidebar

    def _investigation(self) -> QWidget:
        content = QWidget()
        box = QVBoxLayout(content)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(15)

        top = QHBoxLayout()
        heading = QVBoxLayout()
        heading.setSpacing(2)
        heading.addWidget(self._label("INVESTIGATION OVERVIEW", "eyebrow"))
        heading.addWidget(self._label("Replay findings", "sectionTitle"))
        top.addLayout(heading)
        top.addStretch()
        self.theme_button = QPushButton("Light mode")
        self.theme_button.setCheckable(True)
        self.theme_button.setToolTip("Switch between dark and light themes")
        self.theme_button.toggled.connect(self._toggle_theme)
        top.addWidget(self.theme_button)
        self.status_pill = QLabel("READY FOR REPLAY")
        self.status_pill.setObjectName("statusPill")
        top.addWidget(self.status_pill)
        self.export_button = QPushButton("Export JSON")
        self.export_button.setEnabled(False)
        self.export_button.clicked.connect(self.export_json)
        top.addWidget(self.export_button)
        box.addLayout(top)

        cards = QHBoxLayout()
        cards.setSpacing(11)
        self.cards = {
            "alerts": MetricCard("Alerts", "Detected bursts"),
            "failures": MetricCard("Failed logins", "Authentication log"),
            "syn": MetricCard("SSH SYN", "PCAP observations"),
            "evictions": MetricCard("Evictions", "State capacity"),
        }
        for card in self.cards.values():
            cards.addWidget(card, 1)
        box.addLayout(cards)

        self.status = QLabel("Ready. Choose evidence files and run a replay.")
        self.status.setObjectName("status")
        box.addWidget(self.status)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(4)
        self.progress.setVisible(False)
        box.addWidget(self.progress)

        self.chart_panel = self._charts_panel()
        box.addWidget(self.chart_panel)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._alert_panel())
        splitter.addWidget(self._evidence_list_panel())
        splitter.setSizes([210, 300])
        box.addWidget(splitter, 1)
        return content

    def _charts_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("surface")
        panel.setFixedHeight(160)
        row = QHBoxLayout(panel)
        row.setContentsMargins(15, 11, 15, 10)
        row.setSpacing(18)
        left = QVBoxLayout()
        left.setSpacing(3)
        left.addWidget(self._label("Alert activity · UTC", "fieldLabel"))
        self.activity_chart = AlertActivityChart()
        left.addWidget(self.activity_chart, 1)
        row.addLayout(left, 3)
        right = QVBoxLayout()
        right.setSpacing(3)
        right.addWidget(self._label("Attack types", "fieldLabel"))
        self.attack_chart = AttackMixChart()
        right.addWidget(self.attack_chart, 2)
        row.addLayout(right, 2)
        return panel

    def _alert_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("surface")
        panel.setMinimumHeight(164)
        box = QVBoxLayout(panel)
        box.setContentsMargins(15, 11, 15, 9)
        box.setSpacing(7)
        heading = QHBoxLayout()
        heading.addWidget(self._label("Alerts", "sectionTitle"))
        self.alert_filter = QLineEdit()
        self.alert_filter.setPlaceholderText("Search alerts…")
        self.alert_filter.setClearButtonEnabled(True)
        self.alert_filter.setMinimumWidth(125)
        self.alert_filter.setAccessibleName("Search alerts")
        self.alert_filter.textChanged.connect(self._apply_filters)
        heading.addWidget(self.alert_filter, 1)
        self.search_scope = QComboBox()
        self.search_scope.setAccessibleName("Search field")
        for label, field in (
            ("All fields", "all"),
            ("Source", "source"),
            ("Target", "target"),
            ("Rule", "rule"),
            ("Explanation", "explanation"),
        ):
            self.search_scope.addItem(label, field)
        self.search_scope.setFixedWidth(112)
        self.search_scope.currentIndexChanged.connect(self._apply_filters)
        heading.addWidget(self.search_scope)
        self.attack_filter = QComboBox()
        self.attack_filter.setAccessibleName("Attack type")
        self.attack_filter.addItem("All attacks", None)
        self.attack_filter.setFixedWidth(165)
        self.attack_filter.currentIndexChanged.connect(self._apply_filters)
        heading.addWidget(self.attack_filter)
        box.addLayout(heading)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["TIME (UTC)", "SEVERITY", "RULE", "SOURCE", "TARGET", "FAILURES", "SSH SYN"]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for column, width in enumerate((155, 88, 175, 120, 120, 80, 82)):
            self.table.setColumnWidth(column, width)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
        box.addWidget(self.table, 1)
        self.table_hint = self._label("No replay yet. Alerts will appear here after analysis.", "muted")
        box.addWidget(self.table_hint)
        return panel

    def _evidence_list_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("surface")
        box = QVBoxLayout(panel)
        box.setContentsMargins(15, 11, 15, 10)
        box.setSpacing(7)
        header = QHBoxLayout()
        header.addWidget(self._label("All alert evidence", "sectionTitle"))
        header.addStretch()
        self.evidence_count = self._label("0 alerts", "muted")
        header.addWidget(self.evidence_count)
        box.addLayout(header)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        container = QWidget()
        container.setObjectName("evidenceBody")
        self.evidence_layout = QVBoxLayout(container)
        self.evidence_layout.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        self.evidence_layout.setContentsMargins(0, 0, 4, 0)
        self.evidence_layout.setSpacing(8)
        self.evidence_empty = self._label("No replay yet. Alert evidence will appear here.", "muted")
        self.evidence_layout.addWidget(self.evidence_empty)
        self.evidence_layout.addStretch()
        self.alert_cards: dict[int, AlertEvidenceCard] = {}
        scroll.setWidget(container)
        box.addWidget(scroll, 1)
        self.health = self._label("Run health appears after replay. Capture loss is unknown for offline PCAPs.", "muted")
        self.health.setWordWrap(True)
        box.addWidget(self.health)
        return panel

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

    def _toggle_theme(self, light: bool) -> None:
        self.root.setStyleSheet(_LIGHT_STYLE if light else _STYLE)
        self.theme_button.setText("Dark mode" if light else "Light mode")
        visible = tuple(self.alerts[index] for index in self.visible_alert_indices)
        self.activity_chart.set_data(visible, light)
        self.attack_chart.set_data(visible, light)
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 1)
            if item is not None:
                index = item.data(Qt.ItemDataRole.UserRole)
                if isinstance(index, int) and 0 <= index < len(self.alerts):
                    item.setForeground(QColor(self._severity_color(self.alerts[index].severity)))

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if hasattr(self, "table"):
            compact = self.width() < 1140
            self.table.setColumnHidden(2, compact)
            self.table.setColumnHidden(4, compact)
            if hasattr(self, "chart_panel"):
                self.chart_panel.setFixedHeight(112 if self.height() < 760 else 160)

    def _severity_color(self, severity: str) -> str:
        if severity.lower() in {"critical", "high"}:
            return "#a53d2d" if self.theme_button.isChecked() else "#ffb77b"
        return "#087386" if self.theme_button.isChecked() else "#79dbe7"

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
        row.setSpacing(6)
        row.addWidget(field, 1)
        button = QPushButton("Browse")
        button.clicked.connect(lambda: self._browse(field, filter_text))
        row.addWidget(button)
        group.addLayout(row)
        return group

    def _toggle_advanced(self, shown: bool) -> None:
        self.advanced_panel.setVisible(shown)
        self.advanced_toggle.setText(("v" if shown else ">") + "  Advanced detection settings")

    def _browse(self, field: QLineEdit, filter_text: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose evidence file", "", filter_text)
        if path:
            field.setText(path)

    def start_replay(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        if not self.target.text().strip() or not (self.pcap.text().strip() or self.auth_log.text().strip()):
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
        self._update_attack_filter()
        self._clear_alert_cards()
        for card in self.cards.values():
            card.value.setText("—")
        self._apply_filters()
        self.table_hint.setText("Analyzing evidence…")
        self.evidence_empty.setText("Analyzing evidence…")
        self.health.setText("Run health appears after replay. Capture loss is unknown for offline PCAPs.")
        self.run_button.setEnabled(False)
        self.export_button.setEnabled(False)
        self.progress.setVisible(True)
        self.status.setText("Replaying evidence…")
        self.status_pill.setText("ANALYZING")
        self.worker = ReplayWorker(settings)
        self.worker.completed.connect(self.finish_replay)
        self.worker.failed.connect(self.fail_replay)
        self.worker.start()

    def finish_replay(self, result: ReplayResult) -> None:
        self.run_button.setEnabled(True)
        self.export_button.setEnabled(True)
        self.progress.setVisible(False)
        self.result = result
        self.alerts = result.alerts
        metrics = result.metrics
        self.cards["alerts"].value.setText(str(metrics.alerts_emitted))
        self.cards["failures"].value.setText(str(metrics.auth_failures))
        self.cards["syn"].value.setText(str(metrics.ssh_syn_seen))
        self.cards["evictions"].value.setText(str(metrics.state_evictions))
        self.status_pill.setText("REPLAY COMPLETE")
        suffix = " Showing the latest 500 alerts." if result.alerts_truncated else ""
        self.status.setText(f"Replay complete in {metrics.replay_seconds:.2f}s · {metrics.alerts_emitted} alert(s).{suffix}")
        memory = f"{metrics.peak_rss_mb:.1f} MB" if metrics.peak_rss_mb is not None else "unavailable"
        self.health.setText(
            f"Run health  ·  {metrics.packets_seen} packets  ·  {metrics.auth_successes} successful logins  ·  "
            f"{metrics.state_expirations} expired states  ·  peak memory {memory}  ·  capture loss unknown"
        )
        self._update_attack_filter()
        self._build_alert_cards()
        self._apply_filters()

    def fail_replay(self, message: str) -> None:
        self.run_button.setEnabled(True)
        self.export_button.setEnabled(self.result is not None)
        self.progress.setVisible(False)
        self.status.setText("Replay failed. Check the input files and settings.")
        self.status_pill.setText("REPLAY FAILED")
        QMessageBox.critical(self, "Replay error", message)

    def _update_attack_filter(self) -> None:
        current_rule = self.attack_filter.currentData()
        rules = sorted({alert.rule for alert in self.alerts}, key=_attack_name)
        self.attack_filter.blockSignals(True)
        self.attack_filter.clear()
        self.attack_filter.addItem("All attacks", None)
        for rule in rules:
            self.attack_filter.addItem(_attack_name(rule), rule)
        if current_rule in rules:
            self.attack_filter.setCurrentIndex(rules.index(current_rule) + 1)
        self.attack_filter.blockSignals(False)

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

    def _matches_filters(self, alert: Alert) -> bool:
        attack_rule = self.attack_filter.currentData()
        if attack_rule is not None and alert.rule != attack_rule:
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
        visible = tuple(self.alerts[index] for index in self.visible_alert_indices)
        visible_set = set(self.visible_alert_indices)
        for index, card in self.alert_cards.items():
            card.setVisible(index in visible_set)
        self.evidence_count.setText(f"{len(visible)} of {len(self.alerts)} alerts")
        self.evidence_empty.setVisible(not visible)
        if not visible:
            self.evidence_empty.setText(
                "No alerts match these filters." if self.alerts else
                "No alerts found in this replay." if self.result is not None else
                "No replay yet. Alert evidence will appear here."
            )
        light = self.theme_button.isChecked()
        self.activity_chart.set_data(visible, light)
        self.attack_chart.set_data(visible, light)
        self._populate_table()

    def _populate_table(self) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        for index in self.visible_alert_indices:
            alert = self.alerts[index]
            row = self.table.rowCount()
            self.table.insertRow(row)
            values = (
                alert.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                alert.severity.upper(),
                alert.rule,
                alert.source_ip,
                alert.target,
                str(alert.failure_count),
                "Seen" if alert.network_syn_seen else "Not seen",
            )
            sort_keys = (
                alert.timestamp.timestamp(),
                {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(alert.severity.lower(), 4),
                alert.rule.casefold(),
                _ip_sort_key(alert.source_ip),
                _ip_sort_key(alert.target),
                alert.failure_count,
                int(alert.network_syn_seen),
            )
            for column, (value, sort_key) in enumerate(zip(values, sort_keys)):
                item = SortableItem(value, sort_key)
                item.setData(Qt.ItemDataRole.UserRole, index)
                if column == 1:
                    item.setForeground(QColor(self._severity_color(alert.severity)))
                self.table.setItem(row, column, item)
        self.table.setSortingEnabled(True)
        shown = len(self.visible_alert_indices)
        self.table_hint.setText(
            f"Showing {shown} of {len(self.alerts)} retained alerts."
            if self.alerts else "No alerts found in this replay."
            if self.result is not None else "No replay yet. Alerts will appear here after analysis."
        )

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
