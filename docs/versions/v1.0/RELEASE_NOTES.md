# ARGUS 1.0.0.dev1 desktop preview

This development prerelease adds a single-file desktop executable on Windows
and Linux. Opening the executable starts the Qt investigation UI. On Linux,
the Live tab can start the AF_PACKET sensor in a worker thread and feed alerts
and capture health into the desktop dashboard. Windows remains replay and
investigation only.

The live sensor now evaluates SSH failure bursts, network-only port scans
(MITRE ATT&CK T1046), and cross-account password sprays (T1110.003). The
analyst API provides filtered alerts, evidence drill-down, capture links, and
prevention status. Live ML inference scores are persisted against EFSM
transition IDs. Prevention adds management-IP exemptions, an active-block cap,
manual unblock, arm/disarm API controls, and a hash-chained action log.

The new `argus-benchmark` command freezes labeled PCAP/log inputs and
thresholds before evaluation. It compares EFSM-only, ML-only, and hybrid
predictions, and can run Suricata and Zeek on the same PCAP when those tools
are installed. Zeek `conn.log` is reported as connection visibility, not an
intrusion alert stream.

Local Windows development tests passed: 34 tests on Python 3.12 and 3.14.
The Windows one-file executable passed an offscreen Qt window test from the
extracted archive. Linux package and CI status are available on the release
workflow. EVE-NG live capture, active block expiry,
Arch/Kali guests, and real accuracy/latency targets remain unverified. This is
not a production NIPS release; see `PRODUCTION_GATES.md` and `RESULTS.md`.
