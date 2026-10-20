"""ARGUS command line for replay, evaluation, and the desktop interface."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from datetime import datetime, tzinfo
from pathlib import Path

from .capture_metadata import load_capture_metadata
from .detector import DetectorConfig
from .evaluation import evaluate
from .ingest import parse_timezone
from .inspection import inspect_evidence
from .models import Alert
from .replay import run_replay


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="argus", description="ARGUS EVE-NG SSH detection prototype")
    commands = parser.add_subparsers(dest="command", required=True)

    replay = commands.add_parser("replay", help="replay EVE-NG PCAP and OpenSSH log evidence")
    replay.add_argument("--pcap", type=Path)
    replay.add_argument("--auth-log", type=Path)
    replay.add_argument("--target", help="protected host IP address; omitted when --metadata is supplied")
    replay.add_argument("--metadata", type=Path, help="capture-metadata.txt from the target collector")
    replay.add_argument("--year", type=int, help="year for syslog lines without a year")
    replay.add_argument("--timezone", help="timezone for log timestamps without an offset")
    replay.add_argument("--threshold", type=int, default=5)
    replay.add_argument("--window", type=int, default=60)
    replay.add_argument("--quiet", type=int, default=60)
    replay.add_argument("--ttl", type=int, default=300)
    replay.add_argument("--max-states", type=int, default=10_000)
    replay.add_argument("--ssh-port", type=int)
    replay.add_argument("--database", type=Path)
    replay.add_argument("--output", type=Path, help="save the replay JSON to this path")

    inspect = commands.add_parser("inspect", help="check imported EVE-NG evidence before replay")
    inspect.add_argument("--pcap", type=Path)
    inspect.add_argument("--auth-log", type=Path)
    inspect.add_argument("--target", help="protected host IP address; omitted when --metadata is supplied")
    inspect.add_argument("--metadata", type=Path, help="capture-metadata.txt from the target collector")
    inspect.add_argument("--year", type=int, help="year for syslog lines without a year")
    inspect.add_argument("--timezone", help="timezone for log timestamps without an offset")
    inspect.add_argument("--ssh-port", type=int)
    inspect.add_argument("--output", type=Path, help="save the preflight JSON to this path")

    check = commands.add_parser("evaluate", help="score a replay against a labeled trial manifest")
    check.add_argument("--result", type=Path, required=True)
    check.add_argument("--manifest", type=Path, required=True)
    check.add_argument("--output", type=Path)

    commands.add_parser("gui", help="open the desktop replay interface")
    return parser


def _write_json(data: dict, path: Path | None) -> None:
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if path is None:
        print(text, end="")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"Saved {path}")


def _alert_from_dict(value: dict) -> Alert:
    return Alert(
        timestamp=datetime.fromisoformat(value["timestamp"]),
        source_ip=value["source_ip"],
        target=value["target"],
        rule=value["rule"],
        severity=value["severity"],
        failure_count=value["failure_count"],
        window_seconds=value["window_seconds"],
        evidence_times=tuple(value["evidence_times"]),
        detection_latency_seconds=value["detection_latency_seconds"],
        explanation=value["explanation"],
        network_syn_seen=value["network_syn_seen"],
    )


def _evidence_options(args: argparse.Namespace, parser: argparse.ArgumentParser) -> tuple[str, int, tzinfo, int]:
    metadata = load_capture_metadata(args.metadata) if args.metadata is not None else None
    if args.target is None and metadata is None:
        parser.error("--target or --metadata is required")
    target = str(ipaddress.ip_address(args.target)) if args.target is not None else metadata.target_ip
    if metadata is not None and args.target is not None and target != metadata.target_ip:
        raise ValueError("--target differs from capture metadata target_ip")
    if metadata is not None and args.ssh_port is not None and args.ssh_port != metadata.ssh_port:
        raise ValueError("--ssh-port differs from capture metadata ssh_port")
    port = args.ssh_port if args.ssh_port is not None else (metadata.ssh_port if metadata else 22)
    year = args.year if args.year is not None else (metadata.year if metadata else None)
    zone = args.timezone if args.timezone is not None else (metadata.log_timezone if metadata else None)
    if args.auth_log is not None and year is None:
        parser.error("--year is required with --auth-log unless --metadata supplies it")
    if args.auth_log is not None and zone is None:
        parser.error("--timezone is required with --auth-log unless --metadata supplies it")
    return target, year if year is not None else datetime.now().year, parse_timezone(zone or "UTC"), port


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "gui":
            from .gui import launch

            return launch()
        if args.command == "inspect":
            target, year, local_tz, ssh_port = _evidence_options(args, parser)
            report = inspect_evidence(
                pcap_path=args.pcap,
                auth_log_path=args.auth_log,
                target_ip=target,
                year=year,
                local_tz=local_tz,
                ssh_port=ssh_port,
            )
            _write_json(report, args.output)
            return 0
        if args.command == "replay":
            target, year, local_tz, ssh_port = _evidence_options(args, parser)
            config = DetectorConfig(
                failure_threshold=args.threshold,
                window_seconds=args.window,
                quiet_seconds=args.quiet,
                state_ttl_seconds=args.ttl,
                max_states=args.max_states,
                ssh_port=ssh_port,
            )
            result = run_replay(
                pcap_path=args.pcap,
                auth_log_path=args.auth_log,
                target_ip=target,
                year=year,
                local_tz=local_tz,
                config=config,
                database_path=args.database,
            )
            _write_json(result.to_dict(), args.output)
            return 0
        result = json.loads(args.result.read_text(encoding="utf-8"))
        if result.get("alerts_truncated"):
            raise ValueError("result has truncated alerts; evaluate a smaller replay or query the SQLite store")
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        alerts = tuple(_alert_from_dict(item) for item in result["alerts"])
        _write_json(evaluate(alerts, manifest), args.output)
        return 0
    except (OSError, ValueError, ImportError, KeyError, json.JSONDecodeError) as error:
        print(f"argus: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
