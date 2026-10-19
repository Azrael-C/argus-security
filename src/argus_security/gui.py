"""Local investigation dashboard for offline EVE-NG evidence replay."""

from __future__ import annotations

import json
import ipaddress
from datetime import datetime, timezone

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFileDialog,
    QFormLayout,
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
QLabel#brand { color: #e8f0fa; font-size: 21px; font-weight: 800; letter-spacing: 2px; }
QLabel#subtitle { color: #8fa3bf; font-size: 12px; }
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
QLabel#metricValue { color: #f4f9ff; font-size: 27px; font-weight: 800; }
QLabel#metricLabel { color: #a8bdd6; font-size: 11px; font-weight: 700; }
QLabel#metricDetail { color: #7f95b1; font-size: 10px; }
QLabel#detailValue { color: #e8f0fa; font-size: 11px; }
QLineEdit, QSpinBox {
    background: #0c1728; color: #e8f0fa; border: 1px solid #31445d;
    border-radius: 7px; padding: 8px; selection-background-color: #146e81;
}
QLineEdit:focus, QSpinBox:focus { border-color: #51cfe2; }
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
QLabel#brand { color: #172638; font-size: 21px; font-weight: 800; letter-spacing: 2px; }
QLabel#subtitle { color: #61758b; font-size: 12px; }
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
QLabel#metricValue { color: #172638; font-size: 27px; font-weight: 800; }
QLabel#metricLabel { color: #49637a; font-size: 11px; font-weight: 700; }
QLabel#metricDetail { color: #667f94; font-size: 10px; }
QLabel#detailValue { color: #1d2834; font-size: 11px; }
QLineEdit, QSpinBox { background: #ffffff; color: #172638; border: 1px solid #aebfcc;
                      border-radius: 7px; padding: 8px; selection-background-color: #bce9ef; }
QLineEdit:focus, QSpinBox:focus { border-color: #168da0; }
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


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("ARGUS | EVE-NG Investigation")
        self.resize(1280, 840)
        self.setMinimumSize(1040, 690)
        self.worker: ReplayWorker | None = None
        self.result: ReplayResult | None = None
        self.alerts: tuple[Alert, ...] = ()

        root = QWidget()
        root.setObjectName("root")
        root.setStyleSheet(_STYLE)
        self.root = root
        page = QVBoxLayout(root)
        page.setContentsMargins(22, 19, 22, 20)
        page.setSpacing(18)
        page.addLayout(self._header())

        columns = QHBoxLayout()
        columns.setSpacing(18)
        columns.addWidget(self._sidebar(), 0)
        columns.addWidget(self._investigation(), 1)
        page.addLayout(columns, 1)
        self.setCentralWidget(root)
        QShortcut(QKeySequence("F5"), self).activated.connect(self.start_replay)
        QShortcut(QKeySequence.StandardKey.Find, self).activated.connect(self.alert_filter.setFocus)
        QShortcut(QKeySequence("Ctrl+E"), self).activated.connect(self.export_json)

    def _header(self) -> QHBoxLayout:
        header = QHBoxLayout()
        monogram = QLabel("A")
        monogram.setFixedSize(42, 42)
        monogram.setAlignment(Qt.AlignmentFlag.AlignCenter)
        monogram.setStyleSheet(
            "background:#34c5d9;color:#06202c;border-radius:10px;font-size:22px;font-weight:900;"
        )
        titles = QVBoxLayout()
        titles.setSpacing(0)
        brand = QLabel("ARGUS")
        brand.setObjectName("brand")
        subtitle = QLabel("Offline intrusion investigation  /  EVE-NG replay")
        subtitle.setObjectName("subtitle")
        titles.addWidget(brand)
        titles.addWidget(subtitle)
        header.addWidget(monogram)
        header.addSpacing(7)
        header.addLayout(titles)
        header.addStretch()
        self.theme_button = QPushButton("Light mode")
        self.theme_button.setCheckable(True)
        self.theme_button.setToolTip("Switch between dark and light themes")
        self.theme_button.toggled.connect(self._toggle_theme)
        header.addWidget(self.theme_button)
        self.status_pill = QLabel("READY FOR REPLAY")
        self.status_pill.setObjectName("statusPill")
        header.addWidget(self.status_pill)
        return header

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

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._alert_panel())
        splitter.addWidget(self._evidence_panel())
        splitter.setSizes([280, 360])
        box.addWidget(splitter, 1)
        return content

    def _alert_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("surface")
        box = QVBoxLayout(panel)
        box.setContentsMargins(15, 15, 15, 13)
        box.setSpacing(10)
        heading = QHBoxLayout()
        heading.addWidget(self._label("Alerts", "sectionTitle"))
        heading.addStretch()
        self.alert_filter = QLineEdit()
        self.alert_filter.setPlaceholderText("Filter source, target, rule…")
        self.alert_filter.setClearButtonEnabled(True)
        self.alert_filter.setFixedWidth(240)
        self.alert_filter.textChanged.connect(self._populate_table)
        heading.addWidget(self.alert_filter)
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
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self.show_selected_alert)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
        box.addWidget(self.table, 1)
        self.table_hint = self._label("No replay yet. Alerts will appear here after analysis.", "muted")
        box.addWidget(self.table_hint)
        return panel

    def _evidence_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("surface")
        box = QVBoxLayout(panel)
        box.setContentsMargins(15, 13, 15, 13)
        box.setSpacing(7)
        header = QHBoxLayout()
        header.addWidget(self._label("Selected alert evidence", "sectionTitle"))
        header.addStretch()
        self.evidence_badge = self._label("NO SELECTION", "eyebrow")
        header.addWidget(self.evidence_badge)
        box.addLayout(header)
        detail_row = QHBoxLayout()
        detail_row.setSpacing(18)
        form = QFormLayout()
        form.setHorizontalSpacing(13)
        form.setVerticalSpacing(8)
        self.detail_fields: dict[str, QLabel] = {}
        for key, caption in (
            ("rule", "Rule"),
            ("flow", "Flow"),
            ("summary", "Summary"),
            ("state", "Detection path"),
            ("latency", "First to alert"),
            ("syn", "SSH SYN in window"),
        ):
            label = self._label("—", "detailValue")
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setWordWrap(True)
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            form.addRow(self._label(caption, "fieldLabel"), label)
            self.detail_fields[key] = label
        detail_row.addLayout(form, 3)
        timeline = QVBoxLayout()
        timeline.setSpacing(6)
        timeline.addWidget(self._label("Authentication failures", "fieldLabel"))
        self.failure_table = QTableWidget(0, 2)
        self.failure_table.setHorizontalHeaderLabels(["#", "TIMESTAMP (UTC)"])
        self.failure_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.failure_table.setColumnWidth(0, 40)
        self.failure_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.failure_table.verticalHeader().setVisible(False)
        self.failure_table.setAlternatingRowColors(True)
        self.failure_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.failure_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        timeline.addWidget(self.failure_table, 1)
        detail_row.addLayout(timeline, 2)
        box.addLayout(detail_row, 1)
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
            self.alert_filter.setFixedWidth(190 if compact else 240)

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
        for card in self.cards.values():
            card.value.setText("—")
        self._populate_table()
        self.table_hint.setText("Analyzing evidence…")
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
        self._populate_table()

    def fail_replay(self, message: str) -> None:
        self.run_button.setEnabled(True)
        self.export_button.setEnabled(self.result is not None)
        self.progress.setVisible(False)
        self.status.setText("Replay failed. Check the input files and settings.")
        self.status_pill.setText("REPLAY FAILED")
        QMessageBox.critical(self, "Replay error", message)

    def _populate_table(self) -> None:
        query = self.alert_filter.text().strip().casefold()
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        shown = 0
        for index, alert in enumerate(self.alerts):
            if query and query not in f"{alert.source_ip} {alert.target} {alert.rule} {alert.severity}".casefold():
                continue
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
            shown += 1
        self.table.setSortingEnabled(True)
        self.table_hint.setText(
            f"Showing {shown} of {len(self.alerts)} retained alerts."
            if self.alerts else "No alerts found in this replay."
            if self.result is not None else "No replay yet. Alerts will appear here after analysis."
        )
        if shown:
            self.table.selectRow(0)
        else:
            self._clear_alert_details()

    def _clear_alert_details(self) -> None:
        self.evidence_badge.setText("NO SELECTION")
        for label in self.detail_fields.values():
            label.setText("—")
        self.failure_table.setRowCount(0)

    def show_selected_alert(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 0)
        if item is None:
            return
        index = item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(index, int) or not 0 <= index < len(self.alerts):
            return
        alert = self.alerts[index]
        self.evidence_badge.setText(alert.severity.upper() + " SEVERITY")
        self.detail_fields["rule"].setText(alert.rule)
        self.detail_fields["flow"].setText(f"{alert.source_ip} → {alert.target}")
        self.detail_fields["summary"].setText(
            f"{alert.failure_count} failed SSH authentications within {alert.window_seconds} seconds"
        )
        state_path, separator, _ = alert.explanation.partition(": ")
        self.detail_fields["state"].setText(state_path if separator else alert.explanation)
        self.detail_fields["state"].setToolTip(alert.explanation)
        self.detail_fields["latency"].setText(f"{alert.detection_latency_seconds:.1f} seconds")
        self.detail_fields["syn"].setText("Seen" if alert.network_syn_seen else "Not observed")
        self.failure_table.setRowCount(len(alert.evidence_times))
        for number, stamp in enumerate(alert.evidence_times, 1):
            self.failure_table.setItem(number - 1, 0, QTableWidgetItem(str(number)))
            self.failure_table.setItem(number - 1, 1, QTableWidgetItem(stamp))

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
