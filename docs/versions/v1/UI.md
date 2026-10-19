# Version 1 investigation UI

ARGUS v1 uses a local PySide6 desktop dashboard for offline EVE-NG evidence replay. The layout puts replay inputs and detector settings on the left, then findings, alert search, and selected evidence on the right. The [GitHub `llm-ui` topic](https://github.com/topics/llm-ui) informed the initial visual hierarchy. A user-supplied Claude window shell prompted the structured evidence layout, sorting, keyboard shortcuts, and optional light theme. The repository's [design rules](../../../DESIGN.md) record the resulting visual and interaction choices.

## Analyst workflow

1. Choose a PCAP, an OpenSSH authentication log, or both; set the protected host, log year, and timezone.
2. Set the failure threshold. Expand advanced settings to tune the time window, quiet period, state lifetime, capacity, or SSH port.
3. Run the replay. The cards show alerts, failed logins, SSH SYN observations, and state evictions.
4. Filter alerts by source, target, rule, or severity. Sort by a column, then select a row for labeled detection evidence and its authentication timestamp table.
5. Export replay JSON for review or manifest evaluation. The export follows the CLI result schema, including `alerts_truncated` when only the latest 500 alerts remain in memory.

The theme button switches between dark and light palettes. `F5` starts replay, `Ctrl+F` focuses alert search, and `Ctrl+E` exports the current result.
At compact window widths, the rule and target columns move out of the table; selecting a row still shows both in the evidence panel.

The run-health line reports packet count, accepted logins, expired states, and peak memory when available. Offline PCAP capture loss is explicitly unknown. The dashboard does not claim traffic blocking or live capture.

## Preview and validation

![ARGUS v1 desktop dashboard after synthetic replay](gui-preview.png)

![ARGUS v1 light theme after synthetic replay](gui-preview-light.png)

![ARGUS v1 compact investigation view](gui-preview-compact.png)

The previews use a synthetic PCAP and SSH log. An offscreen GUI smoke check verified replay, evidence display, alert filtering, sorting, theme switching, compact layout, and JSON export. Actual EVE-NG testing is still pending in [RESULTS.md](RESULTS.md).
