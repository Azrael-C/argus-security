# ARGUS Security

ARGUS is an explainable network intrusion investigation project. The existing offline replay remains available. The **1.0.0.dev1 development build** adds a one-file desktop UI, Linux live sensor controls, three EFSM attack rules, an investigation API, and a frozen evaluation harness. It has not passed EVE-NG validation. See the [1.0 development status](docs/versions/v1.0/README.md), [preview packages](docs/versions/v1.0/PACKAGING.md), and [observed results](docs/versions/v1.0/RESULTS.md).

The `argus` CLI and desktop GUI remain an **offline NIDS prototype**. They read packet metadata and SSH authentication outcomes, keep bounded per-source state, show alert evidence, and can save alerts to SQLite. The separate `argus-v1` CLI includes the Linux live sensor and an opt-in response path.

## Quick start

Use Python 3.11 or newer. From the repository root, create a virtual environment and install ARGUS into it:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[gui,test]"
.venv\Scripts\python.exe -m pytest -q
```

On Linux, replace `.venv\Scripts\python.exe` with `.venv/bin/python`.
Activate the environment before using `argus` below, or invoke `.venv\Scripts\argus.exe` on Windows and `.venv/bin/argus` on Linux.

You can also build a runnable Python zipapp without a package build tool: `python scripts/build_zipapp.py`. Install [runtime dependencies](requirements-runtime.txt), then run `python dist/argus-1.0.0.dev1.pyz --help`. The zipapp contains ARGUS code; Scapy and PySide6 remain external dependencies.

Replay evidence exported from an EVE-NG lab:

```text
argus inspect --pcap eve-ng.pcap --auth-log auth.log --metadata capture-metadata.txt --output preflight.json
argus replay --pcap eve-ng.pcap --auth-log auth.log --metadata capture-metadata.txt --database argus.sqlite --output replay.json
argus evaluate --result replay.json --manifest trial-manifest.json --output evaluation.json
argus gui
```

The desktop console has Dashboard, Reports, Correlation, Alerts, Settings, and AI/ML pages. It shows replay totals, UTC trends, source activity, attack types, detection history, and per-minute activity aggregates. Alerts provides scoped search, an attack dropdown, a sortable table, and a scrollable evidence card for every retained alert. The AI/ML page shows a local anomaly score after five eligible baseline minutes; scores are investigative hints, not validated attack classifications. Settings holds evidence inputs and detector controls. The GUI export retains the latest 500 alerts and marks the result if that limit was exceeded.

The target collector can detect a DHCP address and writes `capture-metadata.txt`. Supplying that file avoids retyping the protected IP, SSH port, year, and timezone on each replay. Manual `--target`, `--year`, `--timezone`, and `--ssh-port` arguments remain available when no metadata file exists. The target IP must match the protected SSH server as seen in the PCAP. Packet timestamps are converted to UTC; ISO log timestamps with an offset use their own offset.

SSH authentication results are encrypted on the wire. ARGUS obtains failed and accepted login outcomes from the protected server's OpenSSH log. The PCAP supplies network context, including whether an SSH SYN from the source was seen near the alert. A log-only replay still detects failure bursts; a PCAP-only replay reports network metadata but cannot detect authentication failures.

For the first lab run, follow the [EVE-NG quickstart](docs/versions/v1/EVE_NG_QUICKSTART.md). It includes target-side capture and bounded failed-login scripts, evidence transfer, preflight checks, replay, GUI review, and manifest evaluation. The `lab/` directory is ignored by Git so imported captures and results remain local.

For dynamic addressing, follow the [DHCP and DNS setup](docs/versions/v1/DHCP_SETUP.md). The collector uses `auto` to record the target's current lease, and the test client can use a lab DNS name.

## Version documentation

- [V1 scope and status](docs/versions/v1/README.md)
- [V1 capabilities and limits](docs/versions/v1/CAPABILITIES.md)
- [Architecture](docs/versions/v1/ARCHITECTURE.md)
- [EVE-NG test plan](docs/versions/v1/EVE_NG_TEST_PLAN.md)
- [First EVE-NG trial quickstart](docs/versions/v1/EVE_NG_QUICKSTART.md)
- [DHCP and DNS lab setup](docs/versions/v1/DHCP_SETUP.md)
- [Test results](docs/versions/v1/RESULTS.md)
- [Investigation UI](docs/versions/v1/UI.md)
- [AI/ML monitor behavior](docs/versions/v1/ML_MONITOR.md)
- [CPU performance check](docs/versions/v1/PERFORMANCE.md)
- [Interface design rules](DESIGN.md)
- [Version documentation policy](docs/VERSIONING.md)
- [Three-agent workflow](docs/AGENT_WORKFLOW.md)
- [Reference analysis plan](docs/REFERENCE_ANALYSIS.md)

Each future release gets its own folder under `docs/versions/` using the [version template](docs/versions/TEMPLATE.md).
