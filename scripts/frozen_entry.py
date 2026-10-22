"""Single entry point for the Windows and Linux portable preview bundles."""

from __future__ import annotations

import json
import sys
from importlib.resources import files
from pathlib import Path

from argus_security import __version__


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--version":
        print(__version__)
        return 0
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        from argus_security import gui
        from argus_security.efsm import load_rule

        assert gui.launch is not None
        rule = load_rule(Path(str(files("argus_security").joinpath("ssh_bruteforce_v1.json"))))
        print(json.dumps({"version": __version__, "rule": rule["id"], "gui_import": "ok"}))
        return 0
    if len(sys.argv) > 1 and sys.argv[1] in {"v1", "train-model", "sign"}:
        command = sys.argv.pop(1)
        if command == "v1":
            from argus_security.v1_cli import main as command_main
        elif command == "train-model":
            from argus_security.train_model import main as command_main
        else:
            from argus_security.security_cli import main as command_main
        return command_main()
    from argus_security.cli import main as command_main

    return command_main()


if __name__ == "__main__":
    raise SystemExit(main())
