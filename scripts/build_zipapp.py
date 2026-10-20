"""Build a dependency-light ARGUS zipapp with only the project source files."""

from __future__ import annotations

import ast
import shutil
import sys
import tempfile
import zipapp
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    source = root / "src" / "argus_security"
    module = ast.parse((source / "__init__.py").read_text(encoding="utf-8"))
    version = next(
        ast.literal_eval(node.value)
        for node in module.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets)
    )
    output = root / "dist" / f"argus-{version}.pyz"
    output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="argus-zipapp-", dir=output.parent) as temporary:
        stage = Path(temporary)
        package = stage / "argus_security"
        package.mkdir()
        for path in source.glob("*.py"):
            shutil.copy2(path, package / path.name)
        (stage / "__main__.py").write_text(
            "from argus_security.cli import main\nraise SystemExit(main())\n",
            encoding="utf-8",
        )
        zipapp.create_archive(stage, output, interpreter="/usr/bin/env python3", compressed=True)
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
