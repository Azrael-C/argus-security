# ARGUS 1.0 development results

**Date:** 2026-10-21. **Verdict:** development build; EVE-NG release gates pending.

## Dev1 local checks — 2026-10-22

- Windows host, Python 3.14.6 and 3.12.14, `PySide6-Essentials` 6.12.0.
- Full `pytest -q tests` run on each Python version: **34 passed**, with Qt offscreen. The new tests
  cover desktop page construction, scan/spray rules, frozen benchmark
  acceptance, API alert drill-down, prevention allowlist/cap/manual unblock,
  action-chain tamper detection, and persisted live ML scores.
- The frozen benchmark test uses generated PCAP and OpenSSH log data. It is a
  software regression test, not an EVE-NG accuracy or performance result.
- The Python 3.12 Windows one-file build passed its packaged Qt window and
  bundled-rule self-test after excluding unrelated host DLL paths. The
  extracted archive passed the same test from its own directory. Archive
  SHA-256: `91ca5762318ee3315ef3896219e5bdb02d0a16ed75693edb9e1012a56ca03701`.
- GitHub Linux package checks and target guest tests remain to be recorded.
  No live capture or active nftables trial was conducted on this Windows host.

The dev0 observations below remain as historical baseline evidence.

## Local checks

- Windows host, Python 3.14.6, NVIDIA RTX 3050 laptop GPU, driver 616.92.
- Virtual environment installed with `python -m pip install -e ".[v1,test]"`.
- `python -m pytest -q --basetemp .pytest_tmp tests`:
  **28 passed, 1 skipped**. Includes legacy replay, EFSM threshold/window,
  40-byte feature serialization, WAL journal, PCAP window, packet panes,
  signed update/manifest rejection, CPU inference, writer drain, active-response
  manifest enforcement, bounded response cooldown and failure history, and
  local API integration.
- `python -m argus_security.v1_cli validate-rule rules/ssh_bruteforce_v1.json`:
  accepted `SSH_BRUTE_FORCE_V1`, three states.
- `python -m pip wheel . --no-deps`: built
  `argus_security-1.0.0.dev0-py3-none-any.whl`; archive inspection confirmed
  the JSON schema, default rule, and legacy replay module are included.

The local API tests required an unsandboxed loopback event loop on Windows;
the sandbox could not initialize Python's socket pair. No external network
service was contacted by those tests.

## Not yet observed

- EVE-NG ISO installation and Linux guest live capture.
- AF_PACKET throughput, capture drops, CPU/RSS, and p99 transition latency.
- Native C++ compilation and SPSC stress test; this host has no C++ compiler.
- CUDA compilation, model calibration, GPU versus CPU parity, or speedup; this
  host has a GPU driver but no CUDA compiler/toolkit in PATH.
- nftables active block/unblock and file-tamper stop in a running Linux sensor.
- Full Wireshark protocol/stream parity, which is outside this implementation.

A `v1.0.0-dev.0` prerelease exists; it is not a stable v1.0 validation claim.
Fill this file with exact EVE commands, input hashes, metrics, failures,
retests, and final verdict after the lab run.
