"""Single desktop executable with an embedded CLI for diagnostic commands."""

from __future__ import annotations

import json
import os
import sys
from importlib.resources import files
from pathlib import Path

from argus_security import __version__


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--version":
        print(__version__)
        return 0
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from argus_security import gui
        from argus_security.efsm import load_rule
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance() or QApplication([])
        window = gui.MainWindow()
        window.show()
        app.processEvents()
        window.close()
        rules = [load_rule(Path(str(files("argus_security").joinpath(name))))["id"]
                 for name in ("ssh_bruteforce_v1.json", "port_scan_t1046.json",
                              "password_spray_t1110_003.json")]
        print(json.dumps({"version": __version__, "rules": rules, "gui_launch": "ok"}))
        return 0
    if len(sys.argv) == 1:
        from argus_security.gui import launch
        return launch()
    if len(sys.argv) > 1 and sys.argv[1] in {"v1", "train-model", "sign", "benchmark"}:
        command = sys.argv.pop(1)
        if command == "v1":
            from argus_security.v1_cli import main as command_main
        elif command == "train-model":
            from argus_security.train_model import main as command_main
        elif command == "sign":
            from argus_security.security_cli import main as command_main
        else:
            from argus_security.benchmark import main as command_main
        return command_main()
    from argus_security.cli import main as command_main

    return command_main()


if __name__ == "__main__":
    raise SystemExit(main())
