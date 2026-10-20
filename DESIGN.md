# ARGUS interface design

ARGUS is an offline investigation console. Its first screen should answer what evidence was replayed, what was detected, and where to inspect each alert. The desktop layout follows the hierarchy in the user-provided EventLog Analyzer screenshots while presenting the data supported by the v1 SSH detector.

## Layout

- Target window: 1280 × 840 px; minimum supported: 1040 × 690 px.
- A 48 px dark top bar holds Dashboard, Reports, Correlation, Alerts, and Settings. A narrow secondary bar shows the current location, replay state, and JSON export.
- Dashboard presents four compact totals followed by a three-panel row: trend, top sources, and recent alerts. A second row contains attack types and replay health.
- Reports, Correlation, and Settings use a 198 px contextual left rail. Their main panels combine focused charts, tables, or forms.
- Alerts uses the full width for severity totals, search controls, a sortable table, and a scrollable evidence list. All retained evidence cards remain available without table selection.
- The visible window has no ARGUS logo or title. The functional context label in the top bar reads “Offline / EVE-NG.”

## Visual tokens

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| Canvas | `#f5f7f8` | `#111b22` | Main workspace |
| Navigation | `#3c4c54` | `#283a43` | Top bar |
| Surface | `#ffffff` | `#1b2b34` | Panels and cards |
| Table header | `#596a72` | `#415762` | Column labels |
| Primary action | `#77bc49` | `#77bc49` | Run replay and active navigation cue |
| Chart line | `#2499c6` | `#65c8e8` | UTC trends |
| High severity | `#d35149` | `#e67b70` | Severity text, alongside its label |

Use Segoe UI with Noto Sans fallback. Page titles are 21 px, panel titles 14 px, and dense data labels 10–11 px. Keep table rows and cards readable before adding decorative elements.

## Interaction rules

- Navigation changes pages while retaining the current replay result and filter state. Run replay is available from every page.
- Ready, analyzing, complete, and failed states are stated in words. Show an indeterminate progress line only during replay.
- Dashboard graphs summarize the replay. Reports can narrow to a source. Alerts search can narrow by field and attack rule; its table and evidence list update together.
- The alert and report tables sort by actual UTC time, severity, numeric IP address, and counts. Severity has a text label as well as color.
- The evidence list includes the attack, source-to-target flow, explanation, SSH SYN observation, latency, and all failure timestamps for each retained alert.
- `F5` starts replay, `Ctrl+F` opens Alerts and focuses search, and `Ctrl+E` exports the result.
- Preserve the replay result schema on export. Show capture loss as unknown for offline PCAPs.

## Review loop

Render the light theme at target size across all five pages, the dark Dashboard, and the compact Alerts page. Inspect the screenshots for clipping, unreadable controls, misleading empty states, and correct chart labels. Exercise replay, navigation, scoped search, source and attack filters, sorting, theme switching, and export with synthetic evidence. Record the outcome in [v1 validation](docs/versions/v1/RESULTS.md). EVE-NG validation remains a separate gate.
