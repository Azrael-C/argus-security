"""Parse the plain-text capture settings written by the EVE-NG target collector."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .ingest import parse_timezone


@dataclass(frozen=True, slots=True)
class CaptureMetadata:
    target_ip: str
    ssh_port: int
    year: int
    log_timezone: str


def load_capture_metadata(path: str | Path) -> CaptureMetadata:
    source = Path(path)
    values: dict[str, str] = {}
    for number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            raise ValueError(f"invalid capture metadata line {number}: expected key=value")
        key, value = stripped.split("=", 1)
        key, value = key.strip(), value.strip()
        if not key or not value or key in values:
            raise ValueError(f"invalid or duplicate capture metadata key on line {number}")
        values[key] = value

    required = ("target_ip", "ssh_port", "capture_start", "log_timezone")
    missing = [key for key in required if key not in values]
    if missing:
        raise ValueError(f"capture metadata missing: {', '.join(missing)}")
    target_ip = str(ipaddress.ip_address(values["target_ip"]))
    try:
        ssh_port = int(values["ssh_port"])
        started = datetime.fromisoformat(values["capture_start"])
    except ValueError as error:
        raise ValueError(f"invalid capture metadata: {error}") from error
    if not 1 <= ssh_port <= 65_535:
        raise ValueError("capture metadata SSH port must be between 1 and 65535")

    zone = values["log_timezone"]
    if re.fullmatch(r"[+-]\d{4}", zone):
        zone = f"{zone[:3]}:{zone[3:]}"
    parse_timezone(zone)
    return CaptureMetadata(target_ip, ssh_port, started.year, zone)
