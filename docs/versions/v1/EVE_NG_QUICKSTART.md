# First EVE-NG trial: SSH failure burst

This runbook starts the first **offline** ARGUS v1 test. ARGUS runs on the analyst computer after importing evidence from an isolated EVE-NG lab. The first case checks one protected Ubuntu SSH target, one test client, and one capture on the target link. Keep each trial's PCAP, log, capture statistics, preflight report, replay JSON, manifest, and evaluation together.

## 1. Prepare the lab

Use [DHCP and lab DNS](DHCP_SETUP.md) so the target and client receive addresses automatically and the client can connect by name. Note the target interface name and SSH port. The target needs OpenSSH Server and `tcpdump`; the test client needs `sshpass`. Use a disposable account and allow password authentication for this isolated test. Record the target's timezone and confirm the target and client clocks before capture.

Copy [`collect_target.sh`](../../../scripts/eve-ng/collect_target.sh) to the target and [`ssh_failures.sh`](../../../scripts/eve-ng/ssh_failures.sh) to the test client. On the target, start a 120-second capture:

```bash
sudo bash collect_target.sh eth0 auto 120 /tmp/argus-trial-01 22
```

While that command is capturing, run five failed logins from the client:

```bash
bash ssh_failures.sh argus-target.argus.test labuser 5 22
```

The collector saves `eve-ng.pcap`, `auth.log`, `tcpdump-stats.txt`, `capture-metadata.txt`, and `SHA256SUMS`. It detects the protected host's current IPv4 address on the selected interface and records it with the trial year, timezone, and SSH port. It uses `journalctl`'s ISO timestamp format and records `tcpdump`'s capture statistics. The [Ubuntu `journalctl` manual](https://manpages.ubuntu.com/manpages/jammy/man1/journalctl.1.html) documents `short-iso`, `--since`, and `--until`; the [Ubuntu `tcpdump` manual](https://manpages.ubuntu.com/manpages/jammy/man8/tcpdump.8.html) documents `-w` and capture statistics.

The [EVE-NG capture workflow](https://eve-ng.net/images/EVE-COOK-BOOK-1.12.pdf) is another way to save a PCAP: capture the target-facing interface, stop the capture, and save it from Wireshark. Export the target's OpenSSH journal for the same time interval with `journalctl -t sshd -t sshd-session --since 'START' --until 'END' --output=short-iso --no-pager > auth.log`. ARGUS accepts PCAP and PCAPNG exports.

## 2. Import and inspect evidence

Transfer the trial files to `lab/trial-01/` in the ARGUS checkout. `lab/` is ignored by Git so captures and logs stay local. In PowerShell, from the repository root:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[gui,test]"
.venv\Scripts\argus.exe inspect --pcap lab/trial-01/eve-ng.pcap --auth-log lab/trial-01/auth.log --metadata lab/trial-01/capture-metadata.txt --output lab/trial-01/preflight.json
```

If a Python package build is unavailable, install [`requirements-runtime.txt`](../../../requirements-runtime.txt), run `python scripts/build_zipapp.py`, and substitute `.venv\Scripts\python.exe dist/argus-0.1.0.pyz` for `.venv\Scripts\argus.exe` in the commands below. The zipapp bundles the ARGUS source, while Scapy and PySide6 remain separate runtime packages.

The metadata supplies the target's address, year, timezone, and SSH port. `short-iso` lines carry their own UTC offset; the supplied timezone applies to older syslog lines that omit it. In `preflight.json`, check that `target_ssh_syn_seen` and `auth_failures` are nonzero, the source IPs are expected, and the UTC ranges are close. Read every warning before replay. The report also records input hashes. If the PCAP was captured on another link or the clocks differ, fix those inputs before judging detection.

## 3. Replay and inspect in the GUI

```powershell
.venv\Scripts\argus.exe replay --pcap lab/trial-01/eve-ng.pcap --auth-log lab/trial-01/auth.log --metadata lab/trial-01/capture-metadata.txt --database lab/trial-01/argus.sqlite --output lab/trial-01/replay.json
.venv\Scripts\argus.exe gui
```

In **Settings → Evidence sources**, choose the metadata, PCAP, and log, then select **Run replay**. The metadata fills the protected host and time settings. The first case should show one high-severity SSH failure-burst alert with five failure timestamps. Compare its source, target, timestamp, and SSH SYN status with `replay.json`. Open **AI/ML** to compare the UTC minute counts and replay CPU time with `replay.json.monitoring` and `replay.json.metrics`. A single short trial will usually show **Warming** because the anomaly baseline needs five eligible minutes. SQLite retains every emitted alert; the JSON and GUI retain the latest 500 and mark truncation.

## 4. Record ground truth and evaluate

Create `lab/trial-01/trial-manifest.json` from [manifest.example.json](manifest.example.json). Set the expected source, target, and time window from operator notes made during the trial, independently of ARGUS output. Use timestamps with UTC offsets. Then run:

```powershell
.venv\Scripts\argus.exe evaluate --result lab/trial-01/replay.json --manifest lab/trial-01/trial-manifest.json --output lab/trial-01/evaluation.json
```

Copy the observed counts and exact commands to [RESULTS.md](RESULTS.md). Record the kernel-drop count from `tcpdump-stats.txt` separately: a saved PCAP has no capture-drop counter, so ARGUS reports capture loss as unknown.

For the remaining cases in the [validation plan](EVE_NG_TEST_PLAN.md), save a separate evidence set for each case. Use four attempts for a below-threshold case with the default threshold of five. For quiet-period rearm, run two five-attempt bursts more than 60 seconds apart, with capture spanning both. Do not infer a pass from the synthetic test fixture; the EVE-NG observations determine the lab verdict.
