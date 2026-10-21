"""Build a checked x86-64 PyInstaller preview archive on the current OS."""

from __future__ import annotations

import argparse
import ast
import hashlib
import platform
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


def project_version() -> str:
    module = ast.parse((ROOT / "src" / "argus_security" / "__init__.py").read_text(encoding="utf-8"))
    for node in module.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets
        ):
            version = ast.literal_eval(node.value)
            metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
            if version != metadata["project"]["version"]:
                raise ValueError("package and source versions differ")
            return version
    raise ValueError("ARGUS version not found")


def platform_label() -> str:
    if platform.machine().lower() not in {"amd64", "x86_64"}:
        raise SystemExit("portable preview builds currently support x86-64 only")
    if sys.platform == "win32":
        return "windows-x64"
    if sys.platform.startswith("linux"):
        return "linux-x86_64"
    raise SystemExit(f"unsupported build host: {sys.platform}")


def _launcher(stage: Path, label: str) -> None:
    if label.startswith("windows"):
        launchers = {
            "run-argus-gui.cmd": '@echo off\r\n"%~dp0argus\\argus.exe" gui %*\r\n',
            "run-argus-v1.cmd": '@echo off\r\n"%~dp0argus\\argus.exe" v1 %*\r\n',
        }
    else:
        launchers = {
            "run-argus-gui.sh": '#!/usr/bin/env sh\nexec "$(dirname "$0")/argus/argus" gui "$@"\n',
            "run-argus-v1.sh": '#!/usr/bin/env sh\nexec "$(dirname "$0")/argus/argus" v1 "$@"\n',
        }
    for name, contents in launchers.items():
        destination = stage / name
        destination.write_text(contents, encoding="utf-8", newline="")
        if not label.startswith("windows"):
            destination.chmod(0o755)


def build() -> Path:
    label = platform_label()
    version = project_version()
    DIST.mkdir(exist_ok=True)
    subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir",
         "--name", "argus", "--paths", str(ROOT / "src"),
         "--collect-data", "argus_security", "--hidden-import", "argus_security.gui",
         "--distpath", str(DIST), "--workpath", str(ROOT / "build" / "pyinstaller"),
         "--specpath", str(ROOT / "build"), str(ROOT / "scripts" / "frozen_entry.py")],
        check=True, cwd=ROOT,
    )
    bundle = DIST / "argus"
    executable = bundle / ("argus.exe" if label.startswith("windows") else "argus")
    if not executable.is_file():
        raise FileNotFoundError(executable)
    subprocess.run([str(executable), "--self-test"], check=True, cwd=ROOT, timeout=60)
    subprocess.run([str(executable), "--version"], check=True, cwd=ROOT, timeout=30)

    archive_name = f"argus-{version}-{label}-preview"
    with tempfile.TemporaryDirectory(prefix="argus-package-", dir=DIST) as temporary:
        staging_root = Path(temporary)
        stage = staging_root / archive_name
        stage.mkdir()
        shutil.copytree(bundle, stage / "argus", symlinks=True)
        shutil.copy2(ROOT / "LICENSE", stage / "LICENSE")
        shutil.copy2(ROOT / "docs" / "versions" / "v1.0" / "PACKAGING.md",
                     stage / "README-PORTABLE.md")
        rules = stage / "rules"
        rules.mkdir()
        shutil.copy2(ROOT / "rules" / "ssh_bruteforce_v1.json", rules)
        if label.startswith("linux"):
            shutil.copy2(ROOT / "scripts" / "nft-argus-lab.nft", stage)
        _launcher(stage, label)
        archive = Path(shutil.make_archive(
            str(DIST / archive_name), "zip" if label.startswith("windows") else "gztar",
            root_dir=staging_root, base_dir=archive_name,
        ))

    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    (DIST / f"{archive.name}.sha256").write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    print(archive)
    print(f"SHA-256 {digest}")
    return archive


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    build()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
