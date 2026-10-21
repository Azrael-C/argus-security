"""Ed25519 rule authorization and periodic signed file-manifest verification."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import threading
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def verify_signature(value: Any, signature_b64: str, public_key: bytes) -> None:
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, canonical_json(value))
    except (ValueError, binascii.Error, InvalidSignature) as error:
        raise ValueError("invalid Ed25519 signature") from error


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_manifest(root: Path, path: Path, public_key: bytes) -> list[str]:
    """Verify signature first, then each named on-disk executable/config file."""
    manifest = json.loads(path.read_text(encoding="utf-8"))
    signature = manifest.pop("signature", None)
    if not isinstance(signature, str):
        raise ValueError("manifest signature missing")
    verify_signature(manifest, signature, public_key)
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("manifest files must be a non-empty list")
    root = root.resolve()
    mismatches = []
    seen = set()
    for entry in files:
        relative = entry["path"]
        expected = entry["sha256"]
        if not isinstance(relative, str) or not isinstance(expected, str) or len(expected) != 64 or relative in seen:
            raise ValueError("invalid or duplicate manifest entry")
        seen.add(relative)
        candidate = root / relative
        if candidate.is_symlink() or not candidate.resolve().is_relative_to(root) or not candidate.is_file():
            mismatches.append(relative)
            continue
        if file_sha256(candidate) != expected.lower():
            mismatches.append(relative)
    return mismatches


class IntegrityMonitor:
    def __init__(self, root: Path, manifest: Path, public_key: bytes, *, interval_seconds: int = 60) -> None:
        if interval_seconds < 1:
            raise ValueError("interval_seconds must be positive")
        self.root = root
        self.manifest = manifest
        self.public_key = public_key
        self.interval_seconds = interval_seconds
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.status = "unverified"
        self.detail: list[str] = []

    def check(self) -> bool:
        try:
            failures = verify_manifest(self.root, self.manifest, self.public_key)
            self.detail = failures
            self.status = "healthy" if not failures else "compromised"
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.detail = [str(error)[:300]]
            self.status = "compromised"
        return self.status == "healthy"

    def start(self) -> None:
        self.check()
        if self.thread is not None:
            return
        self.thread = threading.Thread(target=self._run, name="argus-integrity", daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self.stop_event.wait(self.interval_seconds):
            self.check()

    def close(self) -> None:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=2)
