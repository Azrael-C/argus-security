# Version 1 capabilities

ARGUS `0.1.0` is an offline SSH intrusion investigation prototype for evidence collected in EVE-NG. These are implemented capabilities; the first real EVE-NG trial is still pending. See [RESULTS.md](RESULTS.md) for verified checks and lab status.

## Evidence intake and preparation

| Capability | What it does |
| --- | --- |
| PCAP / PCAPNG import | Streams packet records and extracts SSH TCP SYN metadata for the specified protected IP and port. Common Ethernet IPv4/IPv6 headers are read directly to reduce CPU use; IPv6 extension chains and other supported link types use Scapy decoding. It does not inspect encrypted SSH payloads. |
| OpenSSH log import | Streams common `Failed` and `Accepted` login lines from syslog or `journalctl --output=short-iso`, including `sshd-session` lines. |
| Time normalization | Converts packet and authentication timestamps to UTC; accepts an explicit year and timezone for syslog lines that omit them. |
| Evidence preflight | The `inspect` command reports SHA-256 hashes, file sizes, relevant event counts, UTC ranges, source IPs, and warnings about missing or mismatched evidence. |
| DHCP-aware target setup | The collector records the target's current leased IPv4 address; CLI and GUI can load its metadata instead of requiring the operator to re-enter IP, port, year, and timezone. |
| EVE-NG collection kit | Scripts capture traffic and the target's SSH journal and generate a bounded failed-password trial. The runbook explains import and review. |

## Detection and investigation

| Capability | What it does |
| --- | --- |
| SSH failure-burst rule | Alerts when one source reaches a configurable number of failed authentications within a time window. Default: five failures in 60 seconds. |
| Burst rearming | Emits one alert per burst, then rearms after the quiet period or a successful login. |
| Bounded state | Tracks source/target pairs with configurable lifetime and capacity, reporting expirations, evictions, and peak state count. |
| Evidence-rich alert | Records source, target, rule, severity, failure timestamps, detection latency, a plain-language explanation, and whether a matching SSH SYN was seen. |
| Replay metrics | Reports packet and authentication counts, alert count, elapsed and CPU time, and peak memory when `psutil` is installed. Capture loss remains unknown unless separately recorded by the collector. |
| Activity aggregation | Counts failures, accepted logins, SSH SYNs, and alerts for each active UTC minute. Retains the latest 720 minute summaries in the replay JSON and GUI, with a truncation flag. |
| Anomaly assist | Uses an online, unsupervised baseline of eligible activity minutes to score unusual failure counts, SYN counts, and failure ratios. It starts scoring after five eligible minutes and never changes DFA alerts or blocks traffic. |

## Analyst interface and outputs

| Capability | What it does |
| --- | --- |
| Dashboard | Shows totals, UTC alert trend, top sources, recent alerts, attack types, and run health. |
| Reports | Shows event trend, source activity, and attack breakdown with sortable summaries and a source filter. |
| Correlation | Shows failed-authentication activity alongside the SSH rule's alert history. |
| Alerts | Shows severity totals, searchable and sortable alerts, an attack filter, and a scrollable evidence card for each retained alert. |
| Settings | Selects input files and protected host, sets log time interpretation and detector controls, and runs replay. Light and dark themes are available. |
| AI/ML | Shows model readiness, baseline and anomaly counts, replay CPU time, a failure/SYN trend, per-minute scores, and an anomalies-only filter. |
| Export and persistence | Saves replay JSON, optional SQLite runs and alerts, and a preflight JSON report. CLI and GUI JSON retain the latest 500 alerts and flag truncation; SQLite retains all emitted alerts. |
| Ground-truth evaluation | Compares replay alerts with a labeled trial manifest and reports true/false positives, false negatives, precision, recall, benign-trial false-alarm rate, and time to detect from trial start. |
| Local packaging | Runs from an editable Python installation or the bundled Python zipapp with separately installed runtime dependencies. |

## Scope boundary

This version processes saved evidence after the trial. It does not capture traffic live, block connections, identify arbitrary attack classes, or integrate Suricata/Zeek logs. Its anomaly score is an unvalidated investigation aid, not a trained attack classifier or calibrated probability. Its only alerting rule is `SSH_FAILURE_BURST_V1`. The desktop console is for local investigation, and no EVE-NG performance or detection result is claimed until the [validation plan](EVE_NG_TEST_PLAN.md) is run.
