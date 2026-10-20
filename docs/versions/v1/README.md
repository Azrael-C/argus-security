# ARGUS Version 1 — EVE-NG SSH replay prototype

**Package version:** `0.1.0`, the first prototype iteration. **Status:** implementation complete for local replay; EVE-NG lab validation pending. This iteration includes an early, unvalidated anomaly assist for offline activity but not the broader roadmap's prevention scope.

## Goal

Detect repeated failed SSH authentications from a protected host's log, connect the alert to available PCAP metadata, and show a clear explanation to an analyst.

The complete implemented feature list is in [CAPABILITIES.md](CAPABILITIES.md).

## Delivered scope

- Streaming PCAP/PCAPNG reader for SSH TCP SYN metadata, with a header-only path for common Ethernet packets to reduce CPU overhead.
- Streaming OpenSSH authentication-log reader for failed and accepted logins.
- Configurable failure threshold, time window, quiet period, state TTL, and state capacity.
- One alert per failure burst, with timestamps, source, target, transition explanation, and time to detect.
- Visible expiration and capacity-eviction counters; capture loss is reported as unknown for offline PCAPs.
- CLI JSON output, optional SQLite evidence storage, local desktop investigation dashboard, and manifest-based evaluation.
- A streaming `inspect` preflight command that hashes imported files and reports parsed counts, UTC ranges, source IPs, and input warnings before replay.
- Target-only PCAP SSH SYN correlation plus a bounded EVE-NG capture and trial kit. See the [first-trial quickstart](EVE_NG_QUICKSTART.md).
- DHCP-aware capture and metadata import: the collector discovers one target IPv4 lease and the CLI/GUI reuse its IP, SSH port, year, and timezone. See the [DHCP setup](DHCP_SETUP.md).
- Per-minute activity aggregation and an online anomaly baseline, bounded to 720 retained windows. It annotates investigation data without changing DFA alerts. See the [AI/ML monitor guide](ML_MONITOR.md).
- A six-page desktop console with Dashboard, Reports, Correlation, Alerts, Settings, and AI/ML; searchable alert evidence, trend charts, detector controls, and replay JSON export. See the [UI guide](UI.md).
- A synthetic [CPU comparison](PERFORMANCE.md) for the packet-reader change; EVE-NG performance validation remains pending.

## Current limits

- PCAP replay is offline. Live capture, automatic interface identification, Suricata/Zeek log integration, calibrated ML classification, and blocking are later work. The current anomaly score needs a benign baseline and is not a probability.
- The parser supports common OpenSSH `Failed` and `Accepted` log lines. Other SSH server formats need adapters.
- Input files should be chronological. Syslog lines without a year need `--year` and the correct timezone.
- The CLI and GUI retain the latest 500 alerts in JSON output; SQLite can retain every alert. Evaluation rejects truncated JSON output.
- An offline PCAP does not expose how many packets were dropped during capture; EVE-NG capture statistics must be recorded separately.

## Release gate

The [VMware EVE-NG setup record](VMWARE_EVE_NG_SETUP.md) documents the host, selected Freemium ISO, prepared VM, and prerequisite for nested virtualization.
The [guest image plan](EVE_NG_GUEST_IMAGES.md) covers the Ubuntu Server image and the small SSH target/client/DHCP topology.

Run the [EVE-NG test plan](EVE_NG_TEST_PLAN.md) and record results in [RESULTS.md](RESULTS.md). The version can be called EVE-NG validated only after those results meet the stated criteria.

The [GUI preview](gui-preview.png) shows the local synthetic replay used for smoke testing. It is not an EVE-NG result. Follow the [quickstart](EVE_NG_QUICKSTART.md) to collect the first real lab evidence.
