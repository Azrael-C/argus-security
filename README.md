# ARGUS Security

ARGUS is an explainable SSH intrusion detection prototype designed for first validation in EVE-NG. Version 1 replays a saved PCAP and an OpenSSH authentication log, then raises a deterministic alert when a source reaches a configured failure threshold within a time window.

The current release is an **offline NIDS prototype**. It reads packet metadata and SSH authentication outcomes, keeps bounded per-source state, shows alert evidence in a desktop GUI, and can save alerts to SQLite. It does not block traffic.

## Quick start

Use Python 3.11 or newer. From the repository root, create a virtual environment and install ARGUS into it:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[gui,test]"
.venv\Scripts\python.exe -m pytest -q
```

On Linux, replace `.venv\Scripts\python.exe` with `.venv/bin/python`.
Activate the environment before using `argus` below, or invoke `.venv\Scripts\argus.exe` on Windows and `.venv/bin/argus` on Linux.

Replay evidence exported from an EVE-NG lab:

```text
argus replay --pcap eve-ng.pcap --auth-log auth.log --target 10.10.20.10 --year 2026 --timezone +08:00 --database argus.sqlite --output replay.json
argus evaluate --result replay.json --manifest trial-manifest.json --output evaluation.json
argus gui
```

The desktop dashboard shows alert totals, authentication failures, SSH SYN observations, and state evictions. Alert activity and attack-type graphs summarize the current view. The alert table and a scrollable evidence list show every retained alert without row selection. Search all fields or choose a search field, filter by attack type, sort the table, expand advanced settings, switch themes, or export the replay result as JSON. The GUI export retains the latest 500 alerts and marks the result if that limit was exceeded.

The `--target` value must be the protected SSH server's IP as seen in the PCAP. Use the authentication log's local timezone. EVE-NG PCAP timestamps are converted to UTC; syslog timestamps usually omit the year and timezone, so ARGUS requires `--year` and an explicit `--timezone` choice when importing a log. If the log has its own ISO timestamp with an offset, that offset takes precedence.

SSH authentication results are encrypted on the wire. ARGUS obtains failed and accepted login outcomes from the protected server's OpenSSH log. The PCAP supplies network context, including whether an SSH SYN from the source was seen near the alert. A log-only replay still detects failure bursts; a PCAP-only replay reports network metadata but cannot detect authentication failures.

## Version documentation

- [V1 scope and status](docs/versions/v1/README.md)
- [Architecture](docs/versions/v1/ARCHITECTURE.md)
- [EVE-NG test plan](docs/versions/v1/EVE_NG_TEST_PLAN.md)
- [Test results](docs/versions/v1/RESULTS.md)
- [Investigation UI](docs/versions/v1/UI.md)
- [Interface design rules](DESIGN.md)
- [Version documentation policy](docs/VERSIONING.md)
- [Three-agent workflow](docs/AGENT_WORKFLOW.md)
- [Reference analysis plan](docs/REFERENCE_ANALYSIS.md)

Each future release gets its own folder under `docs/versions/` using the [version template](docs/versions/TEMPLATE.md).
