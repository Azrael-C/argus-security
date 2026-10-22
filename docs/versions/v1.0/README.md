# ARGUS 1.0 development release

**Status:** `1.0.0.dev1`, not validated for production NIPS use. The Git baseline is
`0.1.0` and has no `v0.5` tag. This migration preserves that offline SSH replay
behavior under `argus_security.legacy.replay_v0_5` for the requested logical v0.5
boundary; it does not claim a historical v0.5 release existed.

Windows/Linux preview package instructions and limits are in [PACKAGING.md](PACKAGING.md).
The [evaluation harness](EVALUATION.md) and [production gates](PRODUCTION_GATES.md)
track the expanded capstone scope.

## Delivered in this branch

- Legacy offline replay stays available through `argus replay`; existing callers of
  `argus_security.replay.run_replay` keep working.
- JSON/YAML validated EFSM rules, guarded transitions, bounded flow state, and a
  fixed 40-byte feature record with path and guard encodings.
- Linux AF_PACKET live capture with SSH server log tail correlation; bounded
  handoff queue and explicit drop metrics.
- Optional C++20 fixed-capacity feature extractor and SPSC ring source; Python
  uses it when `ARGUS_FASTPATH_LIB` points to a compiled library.
- Optional CUDA mapped-host batch source and runtime bridge for 8-4-8 autoencoder
  inference, payload entropy, and one DPI byte pattern. The CPU worker runs when
  the CUDA library is absent or fails.
- WAL SQLite transition journal and bounded packet store, compressed audit frames,
  forensic timeline, targeted PCAP windows, and packet list/tree/hex/TCP stream APIs.
- Signed dynamic rule updates, signed on-disk manifest checking, and default
  dry-run mitigation. Active nftables blocking requires explicit enablement and
  timeout-enabled sets; iptables is dry-run only because crash-safe unblock is
  not available in this implementation.

## Run the development build

```bash
python -m venv .venv
.venv/bin/python -m pip install -e '.[v1,test]'
.venv/bin/python -m pytest -q tests
.venv/bin/argus-v1 validate-rule rules/ssh_bruteforce_v1.json
.venv/bin/argus-v1 serve --database argus-v1.sqlite
```

On Windows, use `.venv\Scripts\python.exe` and `.venv\Scripts\argus-v1.exe`.
The API binds to `127.0.0.1:8765` by default; see `/api/docs`.

On a Linux sensor guest with `CAP_NET_RAW`, run:

```bash
sudo .venv/bin/argus-v1 live --interface eth0 --target 10.10.20.10 \
  --auth-journal-unit sshd --database lab/argus-v1.sqlite --captures lab/captures
```

On systems that write `/var/log/auth.log`, use `--auth-log` instead. Without a
readable OpenSSH authentication source, encrypted SSH traffic does not
expose failed logins. Network packets still receive metadata and feature
extraction. Live source logs and packet capture should share a synchronized clock.

For a disposable mitigation trial, review and load
`scripts/nft-argus-lab.nft`, create a signing key with `argus-sign keygen`, sign a
manifest covering the deployed program and rule, and then add
`--enable-response --public-key <key> --manifest <manifest>` to `live`.
Use `--allow-private-mitigation` only for the isolated RFC1918 lab source.

## Release blockers

The dev1 desktop adds an in-process Linux Live tab, the T1046 port-scan and
T1110.003 password-spray rules, persisted live ML scores, a filtered alert API,
prevention guardrails, and a frozen-input benchmark. The desktop remains IDS-only.
The hash-chained prevention audit is tamper-evident at application level; a host
administrator can still replace it. The active-block cap is process-local and
needs kernel-state reconciliation before production use.

- No EVE-NG live trial or measured packet loss, CPU, p99 latency, or attack accuracy.
- No local C++/CUDA compiler was available on the Windows development host; the
  native and CUDA sources have not been compiled or benchmarked.
- The Python live queue is bounded but lock-based. Native SPSC and fixed flow shard
  source exists, yet end-to-end packet processing still uses Python EFSM objects.
- The GPU worker needs a trained model and a locally built CUDA library. EVE-NG VM
  GPU access has not been demonstrated; CPU inference is the expected EVE path.
- Protocol inspection is a limited Ethernet/IP/TCP/UDP and Scapy view. It is not
  equivalent to Wireshark's protocol coverage or full TCP normalization.

See [architecture](ARCHITECTURE.md), [EVE-NG test plan](EVE_NG_TEST_PLAN.md),
and [results](RESULTS.md).
