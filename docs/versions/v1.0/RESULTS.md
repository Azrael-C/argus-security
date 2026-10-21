# ARGUS 1.0 development results

**Date:** 2026-10-21. **Verdict:** development build; EVE-NG release gates pending.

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

No v1.0 release tag or production validation claim should be made from these
local checks. Fill this file with exact EVE commands, input hashes, metrics,
failures, retests, and final verdict after the lab run.
