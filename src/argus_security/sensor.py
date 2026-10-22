"""Linux live capture worker with bounded handoff and hybrid SSH log evidence."""

from __future__ import annotations

import ipaddress
import json
import queue
import re
import shutil
import subprocess
import threading
import time
from collections import OrderedDict, deque
from dataclasses import replace
from datetime import datetime, timedelta, timezone, tzinfo
from importlib.resources import files
from pathlib import Path
from typing import Callable

from .efsm import EFSMEngine, EFSMEvent, TransitionRecord, load_rule
from .forensics import TransitionJournal
from .ingest import parse_auth_line
from .models import EvidenceEvent
from .multivector import MultiVectorFeatures
from .ml_runtime import AutoencoderModel, BatchInferenceWorker
from .network import parse_frame
from .packet_inspection import PacketStore
from .pcap_window import PacketWindowRecorder
from .readers import LiveAfPacketReader, PacketFrame
from .response import ActionAudit, FirewallDriver, ResponseHooks
from .security import IntegrityMonitor


class LiveSensor:
    def __init__(self, *, interface: str, target_ip: str, rule: dict, database: Path,
                 capture_dir: Path, auth_log: Path | None = None, auth_timezone: tzinfo = timezone.utc,
                 journal_unit: str | None = None,
                 ssh_port: int = 22, enable_response: bool = False,
                 allow_private_mitigation: bool = False, integrity: IntegrityMonitor | None = None,
                 ml_model: Path | None = None, cuda_library: Path | None = None,
                 dpi_pattern: bytes = b"", management_ips: tuple[str, ...] = (),
                 max_active_blocks: int = 256,
                 on_transition: Callable[[TransitionRecord], None] | None = None) -> None:
        if enable_response and integrity is None:
            raise ValueError("active response requires a signed integrity manifest")
        if enable_response and not management_ips:
            raise ValueError("active response requires a management IP allowlist")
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
        self.scan_engine = EFSMEngine(load_rule(files("argus_security").joinpath("port_scan_t1046.json")))
        self.spray_engine = EFSMEngine(load_rule(files("argus_security").joinpath("password_spray_t1110_003.json")))
        self.multivector = MultiVectorFeatures()
        self.journal = TransitionJournal(database, audit_path=database.with_suffix(".audit.zst"))
        self.telemetry_path = database.with_suffix(".health.json")
        self.journal.start_worker()
        self.packets = PacketStore(database.with_suffix(".packets.sqlite"))
        self.packets.start_worker()
        self.recorder = PacketWindowRecorder(capture_dir)
        self.audit = ActionAudit(database.with_suffix(".prevention.jsonl"))
        self.hooks = ResponseHooks([FirewallDriver(enabled=enable_response,
                                                    allow_private=allow_private_mitigation,
                                                    management_ips=("127.0.0.1", "::1", self.target_ip, *management_ips),
                                                    max_active_blocks=max_active_blocks,
                                                    audit=self.audit)], threshold=65)
        self.integrity = integrity
        model = AutoencoderModel.load(ml_model) if ml_model else None
        self.inference = (BatchInferenceWorker(
            model, cuda_library=cuda_library, pattern=dpi_pattern,
            on_result=lambda key, result: self.journal.add_score(key, result, model.threshold),
        ) if model else None)
        self.queue: queue.Queue[PacketFrame | EvidenceEvent] = queue.Queue(maxsize=8192)
        self.stop_event = threading.Event()
        self.threads: list[threading.Thread] = []
        self.reader: LiveAfPacketReader | None = None
        self.metrics = {"frames_captured": 0, "frames_dropped": 0, "events_processed": 0,
                        "journal_rejected": 0, "terminal_transitions": 0, "response_actions": 0,
                        "packet_store_dropped": 0, "auth_failures": 0,
                        "auth_successes": 0, "ssh_syn_seen": 0}
        self.recent: OrderedDict[tuple[str, str], deque[datetime]] = OrderedDict()
        self.recent_limit = 100_000
        self.on_transition = on_transition
        self.latencies_ms: deque[float] = deque(maxlen=8192)
        self.kernel_packets_total = 0
        self.kernel_drops_total = 0
        self._next_telemetry = 0.0
        self._started_wall = time.monotonic()
        self._started_cpu = time.process_time()

    def stop(self) -> None:
        self.stop_event.set()

    def health_snapshot(self) -> dict:
        if self.reader is not None and not self.stop_event.is_set():
            stats = self.reader.kernel_statistics()
            if stats is not None:
                self.kernel_packets_total += stats[0]
                self.kernel_drops_total += stats[1]
        lost = self.metrics["frames_dropped"] + self.kernel_drops_total
        observed = self.metrics["frames_captured"] + self.kernel_drops_total
        ordered = sorted(self.latencies_ms)
        try:
            import resource
            peak_rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
        except ImportError:
            peak_rss_mb = None
        elapsed = max(time.monotonic() - self._started_wall, 1e-9)
        return {"updated_at": datetime.now(timezone.utc).isoformat(), **self.metrics,
                "kernel_packets": self.kernel_packets_total,
                "kernel_drops": self.kernel_drops_total,
                "state_evictions": self.engine.evictions,
                "multivector_evictions": self.multivector.evictions,
                "active_rules": (self.engine.rule["id"], self.scan_engine.rule["id"], self.spray_engine.rule["id"]),
                "capture_loss_percent": round(100 * lost / max(1, observed), 3),
                "p99_processing_ms": ordered[min(len(ordered) - 1, int(len(ordered) * 0.99))] if ordered else None,
                "cpu_percent_of_one_core": round(100 * (time.process_time() - self._started_cpu) / elapsed, 2),
                "peak_rss_mb": round(peak_rss_mb, 2) if peak_rss_mb is not None else None,
                "ml_status": "disabled" if self.inference is None else
                "cuda" if self.inference.cuda is not None else "cpu",
                "inference_processed": self.inference.processed if self.inference else 0,
                "inference_dropped": self.inference.dropped if self.inference else 0,
                "inference_persist_errors": self.inference.callback_errors if self.inference else 0,
                "armed": bool(self.hooks.drivers[0].armed),
                "running": not self.stop_event.is_set()}

    def _publish_health(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now < self._next_telemetry:
            return
        self._next_telemetry = now + 1.0
        temporary = self.telemetry_path.with_suffix(".health.tmp")
        try:
            temporary.write_text(json.dumps(self.health_snapshot()), encoding="utf-8")
            temporary.replace(self.telemetry_path)
        except OSError as error:
            self.metrics["telemetry_error"] = str(error)[:300]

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
                    self._publish_health()
                    continue
                if self.integrity is not None and self.integrity.status != "healthy":
                    self.stop_event.set()
                    break
                if len(self.journal.queue) >= self.journal.queue_limit:
                    self.metrics["journal_rejected"] += 1
                    continue
                started = time.perf_counter_ns()
                if isinstance(item, PacketFrame):
                    self._process_frame(item)
                else:
                    self._process_auth(item)
                self.latencies_ms.append((time.perf_counter_ns() - started) / 1_000_000)
                self._publish_health()
        finally:
            self.close()

    def _process_frame(self, frame: PacketFrame) -> None:
        self.recorder.ingest(frame.timestamp, frame.data)
        summary = parse_frame(frame)
        if summary is None or summary.target_ip != self.target_ip:
            return
        scan_event = self.multivector.scan(summary)
        if scan_event is not None:
            scan_record = self._post_transition(self.scan_engine.consume(scan_event),
                                                frame.data[summary.payload_offset:])
            self.journal.append(scan_record)
            if self.on_transition is not None:
                self.on_transition(scan_record)
            if summary.destination_port != self.ssh_port:
                if not self.packets.offer(frame, summary, efsm_state=scan_record.to_state,
                                          violation=scan_record.violation):
                    self.metrics["packet_store_dropped"] += 1
        if summary.destination_port != self.ssh_port:
            return
        if summary.event_name == "tcp_syn":
            self.metrics["ssh_syn_seen"] += 1
        event = EFSMEvent(timestamp=frame.timestamp, flow_id=summary.flow_id,
                          source_ip=summary.source_ip, target_ip=summary.target_ip,
                          event=summary.event_name, destination_port=summary.destination_port,
                          features={"payload_length": summary.payload_length,
                                    "protocol_flags": summary.tcp_flags})
        record = self.engine.consume(event)
        record = self._post_transition(record, frame.data[summary.payload_offset:])
        self.journal.append(record)
        if not self.packets.offer(frame, summary, efsm_state=record.to_state, violation=record.violation):
            self.metrics["packet_store_dropped"] += 1
        if self.on_transition is not None:
            self.on_transition(record)

    def _process_auth(self, evidence: EvidenceEvent) -> None:
        # Processing time orders merged packet and log channels; source log time is retained.
        now = datetime.now(timezone.utc)
        self.metrics["auth_failures" if evidence.kind == "ssh_failed" else "auth_successes"] += 1
        event = EFSMEvent(timestamp=now, evidence_timestamp=evidence.timestamp,
                          flow_id=f"{evidence.source_ip}>{evidence.target}:{self.ssh_port}",
                          source_ip=evidence.source_ip, target_ip=evidence.target,
                          event=evidence.kind, destination_port=self.ssh_port)
        record = self.engine.consume(event)
        record = self._post_transition(record)
        self.journal.append(record)
        if self.on_transition is not None:
            self.on_transition(record)
        spray_event = self.multivector.spray(evidence)
        if spray_event is not None:
            spray_record = self._post_transition(self.spray_engine.consume(spray_event))
            self.journal.append(spray_record)
            if self.on_transition is not None:
                self.on_transition(spray_record)

    def _post_transition(self, record: TransitionRecord, payload: bytes = b"") -> TransitionRecord:
        self.metrics["events_processed"] += 1
        if self.inference is not None:
            self.inference.submit(record.feature_vector, payload, context=record.transition_id)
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
            capture_id = f"live-{self.metrics['events_processed']}"
            if self.recorder.trigger(capture_id, record.timestamp):
                record = replace(record, capture_id=capture_id)
            history = self.recent.get(key)
            duration = max(1.0, (history[-1] - history[0]).total_seconds()) if history else 1.0
            velocity = min(1.0, max(0, len(history) - 1) / duration) if history else 0.0
            severity_base = {"critical": 80.0, "high": 65.0, "medium": 45.0,
                             "low": 25.0, "info": 10.0}.get(record.severity, 10.0)
            risk = min(100.0, severity_base + 20.0 * velocity)
            self.metrics["response_actions"] += len(self.hooks.trigger(record, risk))
        return record

    def close(self) -> None:
        self.stop_event.set()
        if self.reader is not None:
            stats = self.reader.kernel_statistics()
            if stats is not None:
                self.kernel_packets_total += stats[0]
                self.kernel_drops_total += stats[1]
                self.metrics["kernel_packets"] = self.kernel_packets_total
                self.metrics["kernel_drops"] = self.kernel_drops_total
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
        if self.inference is not None:
            self.inference.close()
            self.metrics["inference_processed"] = self.inference.processed
            self.metrics["inference_dropped"] = self.inference.dropped
            self.metrics["inference_persist_errors"] = self.inference.callback_errors
            self.metrics["gpu_errors"] = self.inference.gpu_errors
            self.metrics["inference_backend"] = "cuda" if self.inference.cuda is not None else "cpu"
        self.journal.close()
        self.packets.close()
        self.engine.close()
        self.scan_engine.close()
        self.spray_engine.close()
        if self.integrity is not None:
            self.integrity.close()
        self._publish_health(force=True)
