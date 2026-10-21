"""Linux live capture worker with bounded handoff and hybrid SSH log evidence."""

from __future__ import annotations

import ipaddress
import queue
import re
import shutil
import subprocess
import threading
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path

from .efsm import EFSMEngine, EFSMEvent
from .forensics import TransitionJournal
from .ingest import parse_auth_line
from .models import EvidenceEvent
from .ml_runtime import AutoencoderModel, BatchInferenceWorker
from .network import parse_frame
from .packet_inspection import PacketStore
from .pcap_window import PacketWindowRecorder
from .readers import LiveAfPacketReader, PacketFrame
from .response import FirewallDriver, ResponseHooks
from .security import IntegrityMonitor


class LiveSensor:
    def __init__(self, *, interface: str, target_ip: str, rule: dict, database: Path,
                 capture_dir: Path, auth_log: Path | None = None, auth_timezone: tzinfo = timezone.utc,
                 journal_unit: str | None = None,
                 ssh_port: int = 22, enable_response: bool = False,
                 allow_private_mitigation: bool = False, integrity: IntegrityMonitor | None = None,
                 ml_model: Path | None = None, cuda_library: Path | None = None,
                 dpi_pattern: bytes = b"") -> None:
        if enable_response and integrity is None:
            raise ValueError("active response requires a signed integrity manifest")
        self.interface = interface
        self.target_ip = str(ipaddress.ip_address(target_ip))
        self.auth_log = auth_log
        if auth_log is not None and journal_unit is not None:
            raise ValueError("choose an auth log file or journal unit")
        if journal_unit is not None and not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", journal_unit):
            raise ValueError("invalid journal unit name")
        self.journal_unit = journal_unit
        self.journal_process: subprocess.Popen | None = None
        self.auth_timezone = auth_timezone
        self.ssh_port = ssh_port
        self.engine = EFSMEngine(rule)
        self.journal = TransitionJournal(database, audit_path=database.with_suffix(".audit.zst"))
        self.journal.start_worker()
        self.packets = PacketStore(database.with_suffix(".packets.sqlite"))
        self.packets.start_worker()
        self.recorder = PacketWindowRecorder(capture_dir)
        self.hooks = ResponseHooks([FirewallDriver(enabled=enable_response,
                                                    allow_private=allow_private_mitigation)], threshold=65)
        self.integrity = integrity
        self.inference = (BatchInferenceWorker(AutoencoderModel.load(ml_model), cuda_library=cuda_library,
                                                pattern=dpi_pattern) if ml_model else None)
        self.queue: queue.Queue[PacketFrame | EvidenceEvent] = queue.Queue(maxsize=8192)
        self.stop_event = threading.Event()
        self.threads: list[threading.Thread] = []
        self.reader: LiveAfPacketReader | None = None
        self.metrics = {"frames_captured": 0, "frames_dropped": 0, "events_processed": 0,
                        "journal_rejected": 0, "terminal_transitions": 0, "response_actions": 0,
                        "packet_store_dropped": 0}
        self.recent: OrderedDict[tuple[str, str], deque[datetime]] = OrderedDict()
        self.recent_limit = 100_000

    def start(self) -> None:
        if self.auth_log is not None and not self.auth_log.is_file():
            raise FileNotFoundError(f"authentication log not found: {self.auth_log}")
        if self.journal_unit is not None and shutil.which("journalctl") is None:
            raise RuntimeError("journalctl is required for --auth-journal-unit")
        if self.integrity is not None:
            self.integrity.start()
            if self.integrity.status != "healthy":
                raise RuntimeError("signed manifest verification failed")
        self.reader = LiveAfPacketReader(self.interface)
        capture = threading.Thread(target=self._capture, name="argus-capture", daemon=True)
        capture.start()
        self.threads.append(capture)
        if self.auth_log is not None:
            log = threading.Thread(target=self._tail_auth, name="argus-auth", daemon=True)
            log.start()
            self.threads.append(log)
        elif self.journal_unit is not None:
            log = threading.Thread(target=self._tail_journal, name="argus-journalctl", daemon=True)
            log.start()
            self.threads.append(log)

    def _offer(self, item: PacketFrame | EvidenceEvent) -> None:
        try:
            self.queue.put_nowait(item)
        except queue.Full:
            self.metrics["frames_dropped"] += 1

    def _capture(self) -> None:
        assert self.reader is not None
        try:
            for frame in self.reader:
                if self.stop_event.is_set():
                    break
                self.metrics["frames_captured"] += 1
                self._offer(frame)
        except OSError:
            self.stop_event.set()

    def _tail_auth(self) -> None:
        assert self.auth_log is not None
        with self.auth_log.open("r", encoding="utf-8", errors="replace") as source:
            source.seek(0, 2)
            while not self.stop_event.is_set():
                line = source.readline()
                if not line:
                    self.stop_event.wait(0.2)
                    continue
                event = parse_auth_line(line, target=self.target_ip,
                                        year=datetime.now(timezone.utc).year, local_tz=self.auth_timezone)
                if event is not None:
                    self._offer(event)

    def _tail_journal(self) -> None:
        assert self.journal_unit is not None
        try:
            self.journal_process = subprocess.Popen(
                ["journalctl", "--follow", "--lines=0", "--output=short-iso", "--unit", self.journal_unit],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
            )
            assert self.journal_process.stdout is not None
            for line in self.journal_process.stdout:
                if self.stop_event.is_set():
                    break
                event = parse_auth_line(line, target=self.target_ip,
                                        year=datetime.now(timezone.utc).year, local_tz=self.auth_timezone)
                if event is not None:
                    self._offer(event)
            if not self.stop_event.is_set():
                self.metrics["auth_error"] = "journalctl exited before sensor shutdown"
                self.stop_event.set()
        except OSError as error:
            self.metrics["auth_error"] = str(error)[:300]
            self.stop_event.set()

    def run(self) -> None:
        try:
            self.start()
            while not self.stop_event.is_set():
                try:
                    item = self.queue.get(timeout=0.2)
                except queue.Empty:
                    self.recorder.finalize_expired(datetime.now(timezone.utc))
                    continue
                if self.integrity is not None and self.integrity.status != "healthy":
                    self.stop_event.set()
                    break
                if len(self.journal.queue) >= self.journal.queue_limit:
                    self.metrics["journal_rejected"] += 1
                    continue
                if isinstance(item, PacketFrame):
                    self._process_frame(item)
                else:
                    self._process_auth(item)
        finally:
            self.close()

    def _process_frame(self, frame: PacketFrame) -> None:
        self.recorder.ingest(frame.timestamp, frame.data)
        summary = parse_frame(frame)
        if summary is None or summary.target_ip != self.target_ip or summary.destination_port != self.ssh_port:
            return
        event = EFSMEvent(timestamp=frame.timestamp, flow_id=summary.flow_id,
                          source_ip=summary.source_ip, target_ip=summary.target_ip,
                          event=summary.event_name, destination_port=summary.destination_port,
                          features={"payload_length": summary.payload_length,
                                    "protocol_flags": summary.tcp_flags})
        record = self.engine.consume(event)
        self.journal.append(record)
        if not self.packets.offer(frame, summary, efsm_state=record.to_state, violation=record.violation):
            self.metrics["packet_store_dropped"] += 1
        self._post_transition(record, frame.data[summary.payload_offset:])

    def _process_auth(self, evidence: EvidenceEvent) -> None:
        # Processing time orders merged packet and log channels; source log time is retained.
        now = datetime.now(timezone.utc)
        event = EFSMEvent(timestamp=now, evidence_timestamp=evidence.timestamp,
                          flow_id=f"{evidence.source_ip}>{evidence.target}:{self.ssh_port}",
                          source_ip=evidence.source_ip, target_ip=evidence.target,
                          event=evidence.kind, destination_port=self.ssh_port)
        record = self.engine.consume(event)
        self.journal.append(record)
        self._post_transition(record)

    def _post_transition(self, record, payload: bytes = b"") -> None:
        self.metrics["events_processed"] += 1
        if self.inference is not None:
            self.inference.submit(record.feature_vector, payload)
        key = (record.source_ip, record.target_ip)
        if record.event == "ssh_failed":
            if key not in self.recent and len(self.recent) >= self.recent_limit:
                self.recent.popitem(last=False)
            history = self.recent.setdefault(key, deque(maxlen=256))
            self.recent.move_to_end(key)
            history.append(record.timestamp)
            while history and history[0] < record.timestamp - timedelta(seconds=120):
                history.popleft()
        if record.terminal:
            self.metrics["terminal_transitions"] += 1
            self.recorder.trigger(f"live-{self.metrics['events_processed']}", record.timestamp)
            history = self.recent.get(key)
            duration = max(1.0, (history[-1] - history[0]).total_seconds()) if history else 1.0
            velocity = min(1.0, max(0, len(history) - 1) / duration) if history else 0.0
            severity_base = {"critical": 80.0, "high": 65.0, "medium": 45.0,
                             "low": 25.0, "info": 10.0}.get(record.severity, 10.0)
            risk = min(100.0, severity_base + 20.0 * velocity)
            self.metrics["response_actions"] += len(self.hooks.trigger(record, risk))

    def close(self) -> None:
        self.stop_event.set()
        if self.reader is not None:
            stats = self.reader.kernel_statistics()
            if stats is not None:
                self.metrics["kernel_packets"] = stats[0]
                self.metrics["kernel_drops"] = stats[1]
            self.reader.close()
        if self.journal_process is not None and self.journal_process.poll() is None:
            self.journal_process.terminate()
            try:
                self.journal_process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.journal_process.kill()
        for thread in self.threads:
            thread.join(timeout=2)
        self.recorder.finalize_all()
        self.journal.close()
        self.packets.close()
        self.engine.close()
        if self.inference is not None:
            self.inference.close()
            self.metrics["inference_processed"] = self.inference.processed
            self.metrics["inference_dropped"] = self.inference.dropped
            self.metrics["gpu_errors"] = self.inference.gpu_errors
            self.metrics["inference_backend"] = "cuda" if self.inference.cuda is not None else "cpu"
        if self.integrity is not None:
            self.integrity.close()
