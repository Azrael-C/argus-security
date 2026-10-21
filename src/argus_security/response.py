"""Opt-in response hooks. Drivers are dry-run unless explicitly enabled."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .efsm import TransitionRecord


class ResponseDriver(Protocol):
    name: str
    def execute(self, source_ip: str, incident_id: str) -> dict: ...


@dataclass(slots=True)
class FirewallDriver:
    backend: str = "nftables"
    enabled: bool = False
    allow_private: bool = False
    unblock_after_seconds: int = 300
    name: str = "firewall"

    def execute(self, source_ip: str, incident_id: str) -> dict:
        address = ipaddress.ip_address(source_ip)
        if self.enabled and not self.allow_private and not address.is_global:
            return {"driver": self.name, "status": "skipped_private_address"}
        if self.backend == "nftables":
            family_set = "blocked4" if address.version == 4 else "blocked6"
            if not 1 <= self.unblock_after_seconds <= 86400:
                raise ValueError("unblock_after_seconds must be 1 to 86400")
            command = ["nft", "add", "element", "inet", "argus", family_set, "{", str(address),
                       "timeout", f"{self.unblock_after_seconds}s", "}"]
        elif self.backend == "iptables":
            executable = "iptables" if address.version == 4 else "ip6tables"
            command = [executable, "-I", "INPUT", "-s", str(address), "-j", "DROP"]
        else:
            raise ValueError("backend must be nftables or iptables")
        if not self.enabled:
            return {"driver": self.name, "status": "dry_run", "command": command}
        if self.backend == "iptables":
            raise ValueError("active iptables mode cannot guarantee automatic unblock; use nftables timeout sets")
        result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
        return {"driver": self.name, "status": "applied" if result.returncode == 0 else "failed",
                "returncode": result.returncode, "stderr": result.stderr[:500]}


@dataclass(slots=True)
class WebhookDriver:
    name: str
    url: str
    allowed_host: str
    token: str | None = None
    enabled: bool = False

    def __post_init__(self) -> None:
        parsed = urlparse(self.url)
        if parsed.scheme != "https" or parsed.hostname != self.allowed_host or parsed.username or parsed.password:
            raise ValueError("webhook must use HTTPS at its configured allowlisted host")
        if self.name not in {"sdn", "nac"}:
            raise ValueError("webhook name must be sdn or nac")

    def execute(self, source_ip: str, incident_id: str) -> dict:
        address = str(ipaddress.ip_address(source_ip))
        if not self.enabled:
            return {"driver": self.name, "status": "dry_run", "destination": self.allowed_host}
        body = json.dumps({"source_ip": address, "incident_id": incident_id,
                           "action": "quarantine" if self.name == "nac" else "block"}).encode()
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = Request(self.url, data=body, headers=headers, method="POST")
        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, request, fp, code, msg, headers, newurl):
                return None
        with build_opener(NoRedirect).open(request, timeout=5) as response:
            return {"driver": self.name, "status": "applied", "http_status": response.status}


class ResponseHooks:
    def __init__(self, drivers: list[ResponseDriver], *, cooldown_seconds: int = 300,
                 threshold: float = 80.0, max_cooldown_keys: int = 100_000) -> None:
        if cooldown_seconds < 0 or max_cooldown_keys < 1:
            raise ValueError("invalid response cooldown bounds")
        self.drivers = drivers
        self.cooldown = timedelta(seconds=cooldown_seconds)
        self.threshold = threshold
        self.max_cooldown_keys = max_cooldown_keys
        self.last_run: OrderedDict[tuple[str, str], datetime] = OrderedDict()

    def trigger(self, record: TransitionRecord, risk: float) -> list[dict]:
        if not record.terminal or risk < self.threshold:
            return []
        now = datetime.now(timezone.utc)
        key = (record.rule_id, record.source_ip)
        if key in self.last_run and now - self.last_run[key] < self.cooldown:
            return [{"status": "cooldown"}]
        self.last_run[key] = now
        self.last_run.move_to_end(key)
        if len(self.last_run) > self.max_cooldown_keys:
            self.last_run.popitem(last=False)
        incident_id = f"{record.rule_id}:{record.flow_id}:{int(now.timestamp())}"
        results = []
        for driver in self.drivers:
            try:
                results.append(driver.execute(record.source_ip, incident_id))
            except (OSError, ValueError, TimeoutError) as error:
                results.append({"driver": driver.name, "status": "failed", "error": str(error)[:300]})
        return results
