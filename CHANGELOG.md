# Changelog

## 0.1.0 — Version 1 prototype (in progress)

- Added EVE-NG PCAP and OpenSSH authentication-log replay.
- Added a bounded DFA for repeated SSH authentication failures, evidence-rich alerts, SQLite storage, a desktop replay GUI, and a labeled-trial evaluator.
- Added local automated tests and a versioned EVE-NG validation plan.
- Refreshed the desktop UI as an investigation dashboard with metric cards, alert filtering, readable evidence, advanced detector settings, and JSON export.
- Incorporated the user-supplied Claude UI concepts: sortable alert columns, structured evidence fields and timestamps, light theme, keyboard shortcuts, and compact-window behavior. Added an explicit design guide.
- Added UTC alert-activity and attack-type graphs, scoped search, and an attack dropdown. Replaced row-selected details with a scrollable list of every retained alert, and removed the visible logo and ARGUS title. ManageEngine EventLog Analyzer informed the dashboard structure.
- Reworked the desktop shell around the user's EventLog Analyzer screenshots: light dashboard, top navigation, focused Reports and Correlation views, full-width Alerts, contextual Settings, and a compact dark theme. Each page uses existing v1 replay data.
- Added an EVE-NG evidence preflight command, protected-target PCAP filtering, PCAPNG and journal timestamp checks, and target/client lab scripts with a first-trial runbook.
- Added DHCP-aware target capture, metadata-driven CLI and GUI replay, and an isolated lab DHCP/DNS setup guide.
- Actual EVE-NG trial results remain pending.
