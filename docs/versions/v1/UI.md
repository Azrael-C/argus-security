# Version 1 investigation UI

ARGUS v1 uses a local PySide6 console for offline EVE-NG evidence replay. The five user-provided EventLog Analyzer screenshots informed the light workspace, dark navigation bar, compact metric strip, contextual sidebars, charts, and full-width event tables. Its [dashboard](https://www.manageengine.com/products/eventlog/help/user-interface/user-interface-tabs-eventlog-analyzer.html) and [log search](https://www.manageengine.com/products/eventlog/help/search-log/eventlog-analyzer-how-to-search-logs.html) documentation provided additional reference for event summaries and filters. The controls below use ARGUS's own SSH replay data and detection rule.

## Pages

| Page | V1 content |
| --- | --- |
| Dashboard | Replay totals, UTC alert trend, top source IPs, recent alerts, attack types, and run health. |
| Reports | All-event trend, source activity, or attack-type breakdown above a sortable event summary. The source dropdown narrows both chart and table. |
| Correlation | Failed-authentication evidence trend and a detection history for the SSH brute-force rule. |
| Alerts | Severity totals, scoped text search, attack dropdown, sortable alert table, and a scrollable evidence card for every retained alert. |
| Settings | Capture metadata, evidence paths, protected host and log time settings, plus the threshold, time window, quiet period, state lifetime, capacity, and SSH port. |
| AI/ML | Model readiness, baseline and anomaly counts, replay CPU, a failure/SYN minute trend, sortable activity windows, and an anomalies-only filter. Scores are local replay hints. |

The top bar has no ARGUS logo or title. It keeps **Run replay** available from every page. A result can be exported from the secondary bar. The default light theme follows the supplied screenshots; an optional dark mode remains available.

## Analyst workflow

1. Open **Settings → Evidence sources** and choose the capture metadata, PCAP, and OpenSSH log. The metadata fills the protected host IP, year, timezone, and SSH port. Without metadata, enter those values manually.
2. Open **Settings → Detection rule** to tune the SSH failure-burst rule if needed, then run the replay.
3. Review the Dashboard, Reports, and Correlation pages for counts, trends, source activity, and detection history. Use AI/ML to inspect minute aggregates and, after five eligible baseline minutes, relative anomaly scores.
4. Open Alerts to search all fields or narrow to source, target, rule, or explanation. Choose an attack type to filter the table and evidence list together. Every retained alert has its own explanation and failure timestamps; no row selection is needed.
5. Export replay JSON for review or manifest evaluation. The export follows the CLI schema, including `alerts_truncated` when only the latest 500 alerts remain in memory and `monitoring.windows_truncated` when more than 720 activity minutes were observed.

`F5` starts replay, `Ctrl+F` opens Alerts and focuses search, and `Ctrl+E` exports the current result. Offline PCAP capture loss remains explicitly unknown. The console shows replay findings; it does not claim live capture or traffic blocking.

## Previews and validation

![Dashboard after synthetic replay](gui-preview.png)

![Reports after synthetic replay](gui-preview-reports.png)

![Correlation after synthetic replay](gui-preview-correlation.png)

![Alerts after synthetic replay](gui-preview-alerts.png)

![Evidence settings after synthetic replay](gui-preview-settings.png)

![AI/ML activity monitor after synthetic replay](gui-preview-ml.png)

The [dark dashboard](gui-preview-dark.png), [detector settings](gui-preview-detection.png), and [compact Alerts view](gui-preview-compact.png) were also rendered. The previews use a synthetic PCAP and SSH log. The single-minute AI/ML preview correctly shows **Warming**, because there are not five eligible baseline minutes. An offscreen GUI smoke check exercised all six pages, replay, chart data, source and attack filters, scoped search, the evidence list, themes, compact layout, and JSON export. Actual EVE-NG testing is still pending in [RESULTS.md](RESULTS.md).
