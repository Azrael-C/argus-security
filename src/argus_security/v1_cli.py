"""ARGUS v1 development API, offline replay, and Linux live sensor commands."""

from __future__ import annotations

import argparse
import heapq
import json
import os
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path
from typing import Iterator

from .efsm import EFSMEngine, EFSMEvent, load_rule
from .forensics import TransitionJournal
from .ingest import auth_events, parse_timezone
from .models import ReplayMetrics
from .packet_headers import packet_timestamp
from .pcap_window import PacketWindowRecorder


def _default_rule() -> Path:
    return Path(str(files("argus_security").joinpath("ssh_bruteforce_v1.json")))


def _raw_packets(path: Path) -> Iterator[tuple[datetime, bytes | None, object | None]]:
    from scapy.utils import RawPcapReader
    reader = RawPcapReader(str(path))
    try:
        for data, metadata in reader:
            yield packet_timestamp(metadata, nanosecond_pcap=getattr(reader, "nano", False)), data, None
    finally:
        reader.close()


def _auth(path: Path, *, target: str, year: int, tz: str, metrics: ReplayMetrics) -> Iterator[tuple[datetime, None, object]]:
    for event in auth_events(path, target=target, year=year, local_tz=parse_timezone(tz), metrics=metrics):
        yield event.timestamp.astimezone(timezone.utc), None, event


def replay(args: argparse.Namespace) -> dict:
    if args.auth_log is None:
        raise ValueError("EFSM replay requires an authentication log")
    metrics = ReplayMetrics()
    engine = EFSMEngine(load_rule(args.rule))
    journal = TransitionJournal(args.database, audit_path=args.database.with_suffix(".audit.zst"))
    recorder = PacketWindowRecorder(args.captures, pre_seconds=args.pre_seconds,
                                    post_seconds=args.post_seconds) if args.pcap else None
    streams = [_auth(args.auth_log, target=args.target, year=args.year, tz=args.timezone, metrics=metrics)]
    if args.pcap:
        streams.append(_raw_packets(args.pcap))
    transitions = terminal = violations = 0
    first = last = None
    try:
        for timestamp, packet, auth in heapq.merge(*streams, key=lambda item: item[0]):
            if first is None:
                first = timestamp
            last = timestamp
            if packet is not None and recorder is not None:
                recorder.ingest(timestamp, packet)
                metrics.packets_seen += 1
                continue
            if auth is None:
                continue
            event = EFSMEvent(timestamp=timestamp, flow_id=f"{auth.source_ip}>{auth.target}:22",
                              source_ip=auth.source_ip, target_ip=auth.target, event=auth.kind,
                              destination_port=22, features={})
            record = engine.consume(event)
            if not journal.append(record):
                journal.flush()
                if not journal.append(record):
                    raise RuntimeError("journal queue could not accept transition")
            transitions += 1
            terminal += int(record.terminal)
            violations += int(record.violation)
            if recorder is not None and (record.terminal or record.violation):
                recorder.trigger(f"transition-{transitions}", timestamp)
        saved = recorder.finalize_all() if recorder is not None else []
        journal.flush(limit=journal.queue_limit)
    finally:
        journal.close()
        engine.close()
    return {"schema_version": 1, "rule": engine.rule["id"], "transitions": transitions,
            "terminal_transitions": terminal, "violations": violations, "packets": metrics.packets_seen,
            "captures": [str(path) for path in saved], "first_seen": first.isoformat() if first else None,
            "last_seen": last.isoformat() if last else None, "state_evictions": engine.evictions,
            "journal_dropped": journal.dropped}


def main() -> int:
    parser = argparse.ArgumentParser(description="ARGUS v1 EFSM API, replay, and live sensor")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--rule", type=Path, default=_default_rule())
    serve.add_argument("--database", type=Path, default=Path("argus-v1.sqlite"))
    serve.add_argument("--captures", type=Path, default=Path("captures"))
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--geoip-db", type=Path)
    serve.add_argument("--threat-feed", type=Path)
    serve.add_argument("--enable-capture", action="store_true")
    serve.add_argument("--enable-response", action="store_true")
    serve.add_argument("--management-ip", action="append", default=[],
                       help="management source IP that automatic blocking must never affect")
    serve.add_argument("--max-active-blocks", type=int, default=256)
    serve.add_argument("--public-key", type=Path)
    serve.add_argument("--manifest", type=Path)
    serve.add_argument("--integrity-root", type=Path)
    check = sub.add_parser("validate-rule")
    check.add_argument("rule", type=Path)
    replay_cmd = sub.add_parser("replay")
    replay_cmd.add_argument("--rule", type=Path, default=_default_rule())
    replay_cmd.add_argument("--auth-log", type=Path, required=True)
    replay_cmd.add_argument("--pcap", type=Path)
    replay_cmd.add_argument("--target", required=True)
    replay_cmd.add_argument("--year", type=int, default=datetime.now(timezone.utc).year)
    replay_cmd.add_argument("--timezone", default="UTC")
    replay_cmd.add_argument("--database", type=Path, default=Path("argus-v1.sqlite"))
    replay_cmd.add_argument("--captures", type=Path, default=Path("captures"))
    replay_cmd.add_argument("--pre-seconds", type=int, default=15)
    replay_cmd.add_argument("--post-seconds", type=int, default=15)
    live = sub.add_parser("live", help="Linux AF_PACKET sensor; requires CAP_NET_RAW")
    live.add_argument("--interface", required=True)
    live.add_argument("--target", required=True)
    live.add_argument("--auth-log", type=Path)
    live.add_argument("--auth-journal-unit")
    live.add_argument("--timezone", default="UTC")
    live.add_argument("--rule", type=Path, default=_default_rule())
    live.add_argument("--database", type=Path, default=Path("argus-v1.sqlite"))
    live.add_argument("--captures", type=Path, default=Path("captures"))
    live.add_argument("--enable-response", action="store_true",
                      help="enable nftables INPUT blocking on this protected host")
    live.add_argument("--allow-private-mitigation", action="store_true")
    live.add_argument("--management-ip", action="append", default=[],
                      help="management source IP that automatic blocking must never affect")
    live.add_argument("--max-active-blocks", type=int, default=256)
    live.add_argument("--public-key", type=Path)
    live.add_argument("--manifest", type=Path)
    live.add_argument("--integrity-root", type=Path)
    live.add_argument("--ml-model", type=Path)
    live.add_argument("--cuda-lib", type=Path)
    live.add_argument("--dpi-pattern", default="")
    args = parser.parse_args()
    if args.command == "validate-rule":
        rule = load_rule(args.rule)
        print(json.dumps({"valid": True, "rule": rule["id"], "states": len(rule["states"])}))
        return 0
    if args.command == "replay":
        print(json.dumps(replay(args), indent=2))
        return 0
    if args.command == "live":
        if args.enable_response and (not args.public_key or not args.manifest):
            parser.error("active response requires --public-key and --manifest")
        if args.enable_response and not args.management_ip:
            parser.error("active response requires at least one --management-ip")
        if args.manifest and not args.public_key:
            parser.error("--manifest requires --public-key")
        if args.allow_private_mitigation and not args.enable_response:
            parser.error("--allow-private-mitigation requires --enable-response")
        if args.cuda_lib and not args.ml_model:
            parser.error("--cuda-lib requires --ml-model")
        if args.auth_log and args.auth_journal_unit:
            parser.error("choose --auth-log or --auth-journal-unit")
        from .security import IntegrityMonitor
        from .sensor import LiveSensor
        monitor = (IntegrityMonitor(args.integrity_root or Path.cwd(), args.manifest,
                                    args.public_key.read_bytes()) if args.manifest else None)
        sensor = LiveSensor(interface=args.interface, target_ip=args.target, rule=load_rule(args.rule),
                            database=args.database, capture_dir=args.captures,
                            auth_log=args.auth_log, auth_timezone=parse_timezone(args.timezone),
                            journal_unit=args.auth_journal_unit,
                            enable_response=args.enable_response,
                            allow_private_mitigation=args.allow_private_mitigation, integrity=monitor,
                            management_ips=tuple(args.management_ip), max_active_blocks=args.max_active_blocks,
                            ml_model=args.ml_model, cuda_library=args.cuda_lib,
                            dpi_pattern=args.dpi_pattern.encode("utf-8"))
        try:
            sensor.run()
        except KeyboardInterrupt:
            pass
        print(json.dumps(sensor.metrics, indent=2))
        return 0
    token = os.environ.get("ARGUS_API_TOKEN")
    if args.host not in {"127.0.0.1", "::1", "localhost"} and not token:
        parser.error("ARGUS_API_TOKEN is required when binding beyond localhost")
    if args.enable_response and (not token or not args.public_key or not args.manifest):
        parser.error("active response requires ARGUS_API_TOKEN, --public-key, and --manifest")
    if args.enable_response and not args.management_ip:
        parser.error("active response requires at least one --management-ip")
    if args.manifest and not args.public_key:
        parser.error("--manifest requires --public-key")
    from .api import AppConfig, create_app
    import uvicorn
    app = create_app(AppConfig(rule_path=args.rule, database_path=args.database,
                               capture_dir=args.captures, token=token, geoip_db=args.geoip_db,
                               threat_feed=args.threat_feed, capture_enabled=args.enable_capture,
                               response_enabled=args.enable_response, public_key_path=args.public_key,
                               manifest_path=args.manifest, integrity_root=args.integrity_root,
                               management_ips=tuple(args.management_ip),
                               max_active_blocks=args.max_active_blocks))
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
