# ARGUS interface design

ARGUS is an offline investigation tool. Its first screen should answer three questions quickly: what evidence was replayed, what was detected, and why an alert fired. Preserve space for a real alert table and a complete evidence timeline. Treat data labels, empty states, and unknown measurements as part of the design.

## Layout

- Window target: 1280 × 840 px; minimum supported: 1040 × 690 px.
- Evidence and detection controls occupy a 340 px sidebar. The findings area uses the remaining width, with an 18 px column gap and 22 px outer margin.
- Four compact metrics precede the alert table. The vertical splitter lets the analyst allocate space between alerts and evidence.
- Alert detail uses labeled fields beside a timestamp table. The rule and source remain visible while inspecting the failure sequence.

## Visual tokens

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| Canvas | `#080f1d` | `#f2f4f7` | Window background |
| Surface | `#111c2d` | `#ffffff` | Sidebar and investigation panels |
| Main text | `#e8f0fa` | `#1d2834` | Reading text |
| Muted text | `#8fa3bf` | `#60778d` | Captions and supporting information |
| Accent | `#37c5da` | `#1b9db1` | Primary action and replay progress |
| High severity | `#ffb77b` | `#a53d2d` | Severity text, alongside its label |

Use Segoe UI with Noto Sans fallback. Brand text is 21 px, section titles 17 px, body and status text 11–12 px, and small labels 10–11 px. Panel corners are 13 px; control corners are 7 px. Keep 11–18 px between related blocks and avoid decorative motion that competes with alert data.

## Interaction rules

- Ready, analyzing, complete, and failed states must be distinguishable in words. Show an indeterminate progress line only while replay runs.
- Severity always has a text label; never rely on color alone. Focused fields have a visible accent border.
- The alert table sorts by actual values: UTC time, severity rank, numeric IP addresses, failure count, and SSH SYN presence. Filters cover source, target, rule, and severity.
- At widths below 1140 px, hide the rule and target table columns to keep the alert row visible. Both fields remain in selected alert detail.
- `F5` starts replay, `Ctrl+F` focuses alert search, and `Ctrl+E` exports the current result.
- Preserve the replay result schema when exporting. Show capture loss as unknown for offline PCAPs.
- Keep the protected host, log year, timezone, and threshold visible. Put lower-frequency detector tuning behind the advanced disclosure.
- Keep the Run replay action fixed at the bottom of the sidebar while advanced settings scroll above it.

## Review loop

Render both themes at target size and the dark theme at minimum size. Inspect the actual screenshot for clipped fields, unreadable controls, and misleading state. Exercise replay, selection, filtering, sorting, theme switching, and export with the synthetic fixture. Record the result in [v1 validation](docs/versions/v1/RESULTS.md). EVE-NG validation remains a separate gate.
