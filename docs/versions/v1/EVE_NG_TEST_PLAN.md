# Version 1 EVE-NG validation plan

## Lab topology

Use an isolated EVE-NG network with (1) an Ubuntu SSH target, (2) one benign SSH client, (3) one controlled test client, and (4) a capture point on the target link. Record the node images, IPs, timezones, OpenSSH version, capture command, ARGUS commit, and capture start/end times before running trials. The [first-trial quickstart](EVE_NG_QUICKSTART.md) gives executable collection and replay steps.

Capture the target link to PCAP and export the target's OpenSSH authentication log for the same interval. Keep the original files and record SHA-256 hashes. Normalize clocks or document their offset. The test operator must identify expected attack windows independently of ARGUS output.

## Trial sequence

| Case | Traffic | Expected ARGUS result |
| --- | --- | --- |
| Benign SSH | Successful logins and normal non-SSH traffic | No SSH failure-burst alert |
| Below threshold | Fewer failed logins than the configured threshold | No alert |
| Repeated failure | Threshold failed logins from one source within the window | One evidence-rich alert |
| Quiet-period rearm | Two separated failure bursts | Two alerts |
| Concurrent sources | Benign and failing sources at the same time | Alert only for the failing source |
| State pressure | More distinct sources than the configured state cap | Bounded state and nonzero eviction counter |

Use separate PCAP/log files for each trial, then combine them for one end-to-end replay. Produce a `trial-manifest.json` from the operator's ground-truth notes. Its format is illustrated in [manifest.example.json](manifest.example.json).

## Commands

```text
argus inspect --pcap eve-ng.pcap --auth-log auth.log --metadata capture-metadata.txt --output preflight.json
argus replay --pcap eve-ng.pcap --auth-log auth.log --metadata capture-metadata.txt --database argus.sqlite --output replay.json
argus evaluate --result replay.json --manifest trial-manifest.json --output evaluation.json
```

Check preflight warnings and UTC ranges before replay. Inspect the GUI with `argus gui` using the same evidence and metadata. Verify that its alert count and evidence agree with the JSON output. The [DHCP setup](DHCP_SETUP.md) avoids manual IP configuration on the target and client.

On the **AI/ML** page, compare per-minute failures, accepted logins, SSH SYNs, and alerts against `replay.json.monitoring.windows` and the operator's timeline. Record whether the model remains Warming or reaches Ready. At least five eligible non-alert activity minutes are needed before scoring; a short attack-only trial is expected to remain Warming. Record any anomalous minute and its top signal as an investigation observation, not a ground-truth verdict. Note `windows_truncated` if more than 720 active minutes were replayed.

## Predeclared acceptance criteria

- All repeated-failure trials alert; benign and below-threshold trials do not.
- Every alert identifies source, target, threshold evidence, and time to detect.
- State never exceeds the configured cap; evictions are visible during pressure trials.
- Record precision, recall, benign-trial false alarm rate, elapsed replay time, CPU time, peak RSS, and capture-drop evidence. An unavailable value remains `unknown` rather than zero.
- Confirm the new header reader preserves SSH SYN counts on the lab PCAP and record CPU seconds per packet or per replay for the EVE-NG evidence. Set a lab CPU ceiling before the run; the [synthetic comparison](PERFORMANCE.md) is not that ceiling.
- Document any failed case and rerun after a fix. A result from a synthetic unit test does not count as an EVE-NG result.

These are prototype pass criteria. Decide the final numeric detection-latency and memory ceilings before the EVE-NG run, then record them in `RESULTS.md`.
