# Version 1 investigation UI

ARGUS v1 uses a local PySide6 desktop dashboard for offline EVE-NG evidence replay. The layout puts replay inputs and detector settings on the left, then metrics, graphs, an alert table, and a scrollable list of all alert evidence on the right. The [GitHub `llm-ui` topic](https://github.com/topics/llm-ui) informed the initial visual hierarchy. A user-supplied Claude window shell prompted structured evidence, sorting, keyboard shortcuts, and an optional light theme. ManageEngine EventLog Analyzer's [dashboard](https://www.manageengine.com/products/eventlog/help/user-interface/user-interface-tabs-eventlog-analyzer.html) and [log search](https://www.manageengine.com/products/eventlog/help/search-log/eventlog-analyzer-how-to-search-logs.html) documentation informed the event graphs, alert search, and attack filter. ARGUS uses its own implementation and visual style. The repository's [design rules](../../../DESIGN.md) record the resulting choices.

## Analyst workflow

1. Choose a PCAP, an OpenSSH authentication log, or both; set the protected host, log year, and timezone.
2. Set the failure threshold. Expand advanced settings to tune the time window, quiet period, state lifetime, capacity, or SSH port.
3. Run the replay. The cards show alerts, failed logins, SSH SYN observations, and state evictions.
4. Read the UTC activity and attack-type graphs alongside the sortable alert table. Search across all alert fields, or narrow the search to source, target, rule, or explanation. Use the attack dropdown to show one rule. The graphs, table, and evidence list update together.
5. Scroll through all retained alerts for the explanation, flow, severity, failure count, SSH SYN observation, detection latency, and every authentication timestamp.
6. Export replay JSON for review or manifest evaluation. The export follows the CLI result schema, including `alerts_truncated` when only the latest 500 alerts remain in memory.

The theme button switches between dark and light palettes. `F5` starts replay, `Ctrl+F` focuses alert search, and `Ctrl+E` exports the current result.
At compact window widths, the rule and target columns move out of the table; every evidence card still shows its attack type and source-to-target flow. The visible window contains no ARGUS logo or title.

The run-health line reports packet count, accepted logins, expired states, and peak memory when available. Offline PCAP capture loss is explicitly unknown. The dashboard does not claim traffic blocking or live capture.

## Preview and validation

![ARGUS v1 desktop dashboard after synthetic replay](gui-preview.png)

![ARGUS v1 light theme after synthetic replay](gui-preview-light.png)

![ARGUS v1 compact investigation view](gui-preview-compact.png)

The previews use a synthetic PCAP and SSH log. An offscreen GUI smoke check verified replay, all-alert evidence, chart updates, scoped search, the attack dropdown, sorting, theme switching, compact layout, and JSON export. Actual EVE-NG testing is still pending in [RESULTS.md](RESULTS.md).
