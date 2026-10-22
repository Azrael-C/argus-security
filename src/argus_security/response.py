"""Opt-in response hooks. Drivers are dry-run unless explicitly enabled."""

from __future__ import annotations

import ipaddress
import json
import hashlib
import os
import subprocess
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .efsm import TransitionRecord


class ResponseDriver(Protocol):
    name: str
    def execute(self, source_ip: str, incident_id: str) -> dict: ...


class ActionAudit:
    """Append-only, hash-chained application record of prevention decisions.

    This is tamper-evident to an analyst with a trusted copy of the head digest;
    it does not prevent an administrator from replacing the file.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.head = "0" * 64
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                entry = json.loads(line)
                digest = entry.pop("sha256")
                if entry.get("previous_sha256") != self.head or self._digest(entry) != digest:
                    raise ValueError("prevention audit chain is invalid")
                self.head = digest

    @staticmethod
    def _digest(entry: dict) -> str:
        return hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def append(self, action: str, source_ip: str, status: str, *, detail: str = "") -> str:
        with self.lock:
            entry = {"at": datetime.now(timezone.utc).isoformat(), "action": action,
                     "source_ip": source_ip, "status": status, "detail": detail[:300],
                     "previous_sha256": self.head}
            digest = self._digest(entry)
            line = json.dumps({**entry, "sha256": digest}, sort_keys=True) + "\n"
            with self.path.open("a", encoding="utf-8") as output:
                output.write(line)
                output.flush()
                os.fsync(output.fileno())
            self.head = digest
            return digest


@dataclass(slots=True)
class FirewallDriver:
    backend: str = "nftables"
    enabled: bool = False
    armed: bool | None = None
    allow_private: bool = False
    unblock_after_seconds: int = 300
    name: str = "firewall"
    management_ips: tuple[str, ...] = ("127.0.0.1", "::1")
    max_active_blocks: int = 256
    audit: ActionAudit | None = None
    active_blocks: OrderedDict[str, datetime] = field(default_factory=OrderedDict)

    def __post_init__(self) -> None:
        if self.armed is None:
            self.armed = self.enabled
        self.management_ips = tuple(str(ipaddress.ip_address(item)) for item in self.management_ips)
        if not 1 <= self.max_active_blocks <= 65536:
            raise ValueError("max_active_blocks must be 1 to 65536")

    def _command(self, verb: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[str]:
        family_set = "blocked4" if address.version == 4 else "blocked6"
        command = ["nft", verb, "element", "inet", "argus", family_set, "{", str(address)]
        if verb == "add":
            command.extend(("timeout", f"{self.unblock_after_seconds}s"))
        return [*command, "}"]

    def _record(self, action: str, source_ip: str, result: dict, incident_id: str) -> dict:
        if self.audit is not None:
            result["audit_sha256"] = self.audit.append(action, source_ip, result["status"], detail=incident_id)
        return result

    def execute(self, source_ip: str, incident_id: str) -> dict:
        address = ipaddress.ip_address(source_ip)
        source = str(address)
        if source in self.management_ips:
            return self._record("block", source, {"driver": self.name, "status": "skipped_management_ip"}, incident_id)
        if self.enabled and self.armed and not self.allow_private and not address.is_global:
            return self._record("block", source, {"driver": self.name, "status": "skipped_private_address"}, incident_id)
        if self.backend == "nftables":
            if not 1 <= self.unblock_after_seconds <= 86400:
                raise ValueError("unblock_after_seconds must be 1 to 86400")
            command = self._command("add", address)
        elif self.backend == "iptables":
            executable = "iptables" if address.version == 4 else "ip6tables"
            command = [executable, "-I", "INPUT", "-s", str(address), "-j", "DROP"]
        else:
            raise ValueError("backend must be nftables or iptables")
        if not self.enabled or not self.armed:
            return self._record("block", source, {"driver": self.name, "status": "dry_run", "command": command}, incident_id)
        if self.backend == "iptables":
            raise ValueError("active iptables mode cannot guarantee automatic unblock; use nftables timeout sets")
        now = datetime.now(timezone.utc)
        for blocked, expires in list(self.active_blocks.items()):
            if expires <= now:
                del self.active_blocks[blocked]
        if source not in self.active_blocks and len(self.active_blocks) >= self.max_active_blocks:
            return self._record("block", source, {"driver": self.name, "status": "block_limit"}, incident_id)
        # Refuse live changes if the intent cannot be durably recorded first.
        if self.audit is not None:
            self.audit.append("block_intent", source, "pending", detail=incident_id)
        result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
        if result.returncode == 0:
            self.active_blocks[source] = now + timedelta(seconds=self.unblock_after_seconds)
        return self._record("block", source,
                            {"driver": self.name, "status": "applied" if result.returncode == 0 else "failed",
                             "returncode": result.returncode, "stderr": result.stderr[:500]}, incident_id)

    def unblock(self, source_ip: str, *, operator: str = "local") -> dict:
        address = ipaddress.ip_address(source_ip)
        source = str(address)
        if self.backend != "nftables" or not self.enabled:
            return self._record("unblock", source, {"driver": self.name, "status": "dry_run"}, operator)
        if self.audit is not None:
            self.audit.append("unblock_intent", source, "pending", detail=operator)
        result = subprocess.run(self._command("delete", address), capture_output=True,
                                text=True, timeout=5, check=False)
        if result.returncode == 0:
            self.active_blocks.pop(source, None)
        return self._record("unblock", source,
                            {"driver": self.name, "status": "removed" if result.returncode == 0 else "failed",
                             "returncode": result.returncode, "stderr": result.stderr[:500]}, operator)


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
