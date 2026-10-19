# Version 1 investigation UI

ARGUS v1 uses a local PySide6 desktop dashboard for offline EVE-NG evidence replay. The layout puts replay inputs and detector settings on the left, then findings, alert search, and selected evidence on the right. The [GitHub `llm-ui` topic](https://github.com/topics/llm-ui) informed the visual hierarchy and dark interface; ARGUS uses its own widgets and no code or runtime from those projects.

## Analyst workflow

1. Choose a PCAP, an OpenSSH authentication log, or both; set the protected host, log year, and timezone.
2. Set the failure threshold. Expand advanced settings to tune the time window, quiet period, state lifetime, capacity, or SSH port.
3. Run the replay. The cards show alerts, failed logins, SSH SYN observations, and state evictions.
4. Filter alerts by source, target, rule, or severity. Select a row for the detection explanation, timestamps, latency, and network context.
5. Export replay JSON for review or manifest evaluation. The export follows the CLI result schema, including `alerts_truncated` when only the latest 500 alerts remain in memory.

The run-health line reports packet count, accepted logins, expired states, and peak memory when available. Offline PCAP capture loss is explicitly unknown. The dashboard does not claim traffic blocking or live capture.

## Preview and validation

![ARGUS v1 desktop dashboard after synthetic replay](gui-preview.png)

The preview uses a synthetic PCAP and SSH log. An offscreen GUI smoke check verified replay, evidence display, alert filtering, and JSON export. Actual EVE-NG testing is still pending in [RESULTS.md](RESULTS.md).
