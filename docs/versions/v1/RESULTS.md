# Version 1 validation results

## Current status

Local automated replay tests: **18 passed on 2026-10-20**. The tests cover the detector, replay, target-specific PCAP filtering, PCAPNG, VLAN and IPv6 packet handling, journal timestamp parsing, evidence preflight, DHCP capture metadata, minute aggregation, anomaly baseline behavior, and GUI behavior. A synthetic one-packet PCAP and five OpenSSH failure lines produced one alert with a four-second evidence span. A headless GUI replay exercised the six-page console and rendered dashboard, report, correlation, alert, settings, AI/ML, dark-theme, and compact screenshots. It checked chart data, scoped search, source and attack filtering, the evidence list, progress state, and JSON export. These are local synthetic checks, not EVE-NG observations. Actual EVE-NG trials: **not yet run**. No lab precision, recall, false alarm rate, detection latency, throughput, capture loss, or memory ceiling is claimed yet.

| Local check | Observation |
| --- | --- |
| `python -m pytest -q` | 18 passed |
| Synthetic CLI replay | 1 packet, 5 failed logins, 1 alert, matching SSH SYN seen |
| Evidence preflight | SHA-256 hashes, relevant event counts, source overlap, and UTC ranges checked on the synthetic fixture |
| DHCP metadata import | Zipapp inspect and replay used metadata without target, year, timezone, or port flags; 1 SYN, 5 failures, 0 warnings, 1 alert |
| Synthetic manifest evaluation | 1 TP, 0 FP, 0 FN; sample only, not a performance estimate |
| Offscreen GUI smoke | Six pages rendered; activity aggregation and model status, trends, source and attack breakdowns, evidence, scoped search, dropdowns, both themes, compact layout, progress state, and JSON export checked |
| Synthetic CPU profile | Same 50,000-packet fixture: 11.30 s process CPU with full Scapy decode, 0.42 s after header path plus AI/ML aggregation; event and alert counts unchanged. See [PERFORMANCE.md](PERFORMANCE.md). |
| EVE-NG scripts | Bash syntax passed using Git Bash; not executed against EVE-NG nodes |
| Zipapp | Built and ran inspect, replay, and evaluate on the synthetic fixture from outside the checkout |
| Runtime | Windows, Python 3.14.6, Scapy 2.8.0, PySide6 6.12.0 |

## EVE-NG run record

| Item | Value |
| --- | --- |
| Date and operator | Pending |
| ARGUS commit | Pending |
| EVE-NG topology and images | Pending |
| Protected target IP and SSH port | Pending |
| Log timezone and clock offset | Pending |
| PCAP/log hashes | Pending |
| Manifest revision | Pending |
| Detection-latency ceiling | Pending, to be set before run |
| Memory ceiling | Pending, to be set before run |

## Results by case

| Case | Expected | Observed | Verdict |
| --- | --- | --- | --- |
| Benign SSH | No alert | Pending | Pending |
| Below threshold | No alert | Pending | Pending |
| Repeated failure | One alert | Pending | Pending |
| Quiet-period rearm | Two alerts | Pending | Pending |
| Concurrent sources | Correct source only | Pending | Pending |
| State pressure | Cap respected, eviction visible | Pending | Pending |

## Aggregate metrics and verdict

Pending EVE-NG evidence. Record exact replay/evaluation commands, JSON output paths, GUI observations, CPU/memory readings, capture-drop evidence, defects, and retest outcomes here.
