"""Operator tooling for signed ARGUS rules and release manifests."""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .efsm import load_rule
from .security import canonical_json, file_sha256


def _private(path: Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


def _exclusive(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as target:
        target.write(data)


def main() -> int:
    parser = argparse.ArgumentParser(description="ARGUS Ed25519 release and rule signing")
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("--private", type=Path, required=True)
    keygen.add_argument("--public", type=Path, required=True)
    rule = sub.add_parser("sign-rule")
    rule.add_argument("--private", type=Path, required=True)
    rule.add_argument("--rule", type=Path, required=True)
    rule.add_argument("--output", type=Path, required=True)
    manifest = sub.add_parser("manifest")
    manifest.add_argument("--private", type=Path, required=True)
    manifest.add_argument("--root", type=Path, required=True)
    manifest.add_argument("--file", action="append", required=True)
    manifest.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "keygen":
        if args.private.exists() or args.public.exists():
            parser.error("key paths must not already exist")
        key = Ed25519PrivateKey.generate()
        _exclusive(args.private, key.private_bytes(serialization.Encoding.Raw,
                                                    serialization.PrivateFormat.Raw,
                                                    serialization.NoEncryption()))
        _exclusive(args.public, key.public_key().public_bytes(serialization.Encoding.Raw,
                                                               serialization.PublicFormat.Raw))
        print(json.dumps({"public_key": str(args.public), "private_key": str(args.private)}))
        return 0
    key = _private(args.private)
    if args.command == "sign-rule":
        document = load_rule(args.rule)
        output = {"rule": document, "signature_b64": base64.b64encode(
            key.sign(canonical_json(document))).decode()}
    else:
        root = args.root.resolve()
        entries = []
        for name in args.file:
            candidate = (root / name).resolve()
            if not candidate.is_relative_to(root) or not candidate.is_file() or (root / name).is_symlink():
                parser.error(f"manifest file must be inside root: {name}")
            entries.append({"path": name, "sha256": file_sha256(candidate)})
        document = {"files": sorted(entries, key=lambda item: item["path"])}
        output = {**document, "signature": base64.b64encode(
            key.sign(canonical_json(document))).decode()}
    _exclusive(args.output, json.dumps(output, indent=2).encode())
    print(json.dumps({"output": str(args.output)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
