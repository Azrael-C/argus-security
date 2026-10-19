"""Small local-first GUI for replaying evidence and inspecting alerts."""

from __future__ import annotations

import json
from datetime import datetime

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QApplication,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QHeaderView,
    QAbstractItemView,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QFileDialog,
)

from .detector import DetectorConfig
from .ingest import parse_timezone
from .replay import run_replay


class ReplayWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, settings: dict) -> None:
        super().__init__()
        self.settings = settings

    def run(self) -> None:
        try:
            result = run_replay(**self.settings)
            self.completed.emit(result)
        except Exception as error:
            self.failed.emit(str(error))


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("ARGUS — EVE-NG SSH Replay")
        self.resize(1050, 720)
        self.worker: ReplayWorker | None = None
        self.alerts = ()

        body = QWidget()
        layout = QVBoxLayout(body)
        form = QFormLayout()
        self.pcap = QLineEdit()
        self.auth_log = QLineEdit()
        self.target = QLineEdit()
        self.target.setPlaceholderText("10.10.20.10")
        self.timezone = QLineEdit("UTC")
        self.year = QSpinBox()
        self.year.setRange(2000, 2100)
        self.year.setValue(datetime.now().year)
        self.threshold = QSpinBox()
        self.threshold.setRange(1, 1000)
        self.threshold.setValue(5)
        form.addRow("EVE-NG PCAP", self._file_row(self.pcap, "PCAP files (*.pcap *.pcapng);;All files (*)"))
        form.addRow("OpenSSH auth.log", self._file_row(self.auth_log, "Log files (*.log *.txt);;All files (*)"))
        form.addRow("Protected host IP", self.target)
        form.addRow("Log year", self.year)
        form.addRow("Log timezone", self.timezone)
        form.addRow("Failures in 60 seconds", self.threshold)
        layout.addLayout(form)

        self.run_button = QPushButton("Replay evidence")
        self.run_button.clicked.connect(self.start_replay)
        layout.addWidget(self.run_button)
        self.status = QLabel("Ready. Select a PCAP, an SSH log, or both.")
        layout.addWidget(self.status)
        self.metrics = QTextEdit()
        self.metrics.setReadOnly(True)
        self.metrics.setMaximumHeight(140)
        layout.addWidget(QLabel("Replay metrics"))
        layout.addWidget(self.metrics)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Time (UTC)", "Source", "Target", "Rule", "SYN seen"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self.show_selected_alert)
        layout.addWidget(self.table)
        self.details = QTextEdit()
        self.details.setReadOnly(True)
        self.details.setMaximumHeight(180)
        layout.addWidget(QLabel("Selected alert evidence"))
        layout.addWidget(self.details)
        self.setCentralWidget(body)

    def _file_row(self, field: QLineEdit, filter_text: str) -> QWidget:
        row = QWidget()
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.addWidget(field)
        button = QPushButton("Browse…")
        button.clicked.connect(lambda: self._browse(field, filter_text))
        row_layout.addWidget(button)
        return row

    def _browse(self, field: QLineEdit, filter_text: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose evidence file", "", filter_text)
        if path:
            field.setText(path)

    def start_replay(self) -> None:
        if not self.target.text().strip() or not (self.pcap.text().strip() or self.auth_log.text().strip()):
            QMessageBox.warning(self, "Missing input", "Enter a protected host IP and select at least one evidence file.")
            return
        try:
            local_tz = parse_timezone(self.timezone.text().strip())
        except ValueError as error:
            QMessageBox.warning(self, "Invalid timezone", str(error))
            return
        settings = {
            "pcap_path": self.pcap.text().strip() or None,
            "auth_log_path": self.auth_log.text().strip() or None,
            "target_ip": self.target.text().strip(),
            "year": self.year.value(),
            "local_tz": local_tz,
            "config": DetectorConfig(failure_threshold=self.threshold.value()),
        }
        self.run_button.setEnabled(False)
        self.status.setText("Replaying evidence…")
        self.worker = ReplayWorker(settings)
        self.worker.completed.connect(self.finish_replay)
        self.worker.failed.connect(self.fail_replay)
        self.worker.start()

    def finish_replay(self, result: object) -> None:
        self.run_button.setEnabled(True)
        self.alerts = result.alerts
        self.status.setText(f"Replay complete: {result.metrics.alerts_emitted} alert(s).")
        self.metrics.setPlainText(json.dumps(result.metrics.to_dict(), indent=2))
        self.table.setRowCount(len(self.alerts))
        for row, alert in enumerate(self.alerts):
            values = [alert.timestamp.isoformat(), alert.source_ip, alert.target, alert.rule, "yes" if alert.network_syn_seen else "no"]
            for column, value in enumerate(values):
                self.table.setItem(row, column, QTableWidgetItem(value))
        if result.alerts_truncated:
            self.status.setText(self.status.text() + " Showing the latest 500 alerts.")

    def fail_replay(self, message: str) -> None:
        self.run_button.setEnabled(True)
        self.status.setText("Replay failed.")
        QMessageBox.critical(self, "Replay error", message)

    def show_selected_alert(self) -> None:
        row = self.table.currentRow()
        if 0 <= row < len(self.alerts):
            self.details.setPlainText(json.dumps(self.alerts[row].to_dict(), indent=2))


def launch() -> int:
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    window.show()
    return app.exec()
