# ARGUS 1.0 EVE-NG validation plan

## Topology

Use an isolated EVE-NG network with Kali or Arch attacker and a Linux OpenSSH
target running ARGUS on the same host for the active NIPS test. The current
nftables driver inserts source addresses into an `INPUT` drop chain; a passive
sensor on a mirrored segment can detect but cannot block traffic to a separate
target. Keep a separate management connection. Record guest OS, kernel, Python, compiler,
CUDA toolkit, EVE-NG, VMware, and nftables versions. First run observe-only.
The EVE guest uses CPU inference unless GPU mapping is confirmed. Run any GPU
comparison on a separate native host and label it as such.

## Ground truth and scenarios

1. Benign SSH successes and ordinary traffic; save attack start/end times.
2. Five failed SSH logins from one source inside 60 seconds; expect one terminal
   transition, a timeline, and a targeted PCAP window.
3. Five failures spread beyond 60 seconds; expect no terminal transition.
4. Concurrent benign and attacking sources; check source isolation and precision.
5. Mixed TCP/UDP traffic and malformed packets; check parser safety and queue
   drop metrics.
6. Sustained load and burst overload; record capture loss, journal rejection,
   throughput, p50/p99 transition latency, CPU, RSS, and disk use.
7. With a trained benign baseline, compare CPU versus CUDA scores on the same
   vectors if CUDA is available. Verify fallback after simulated GPU failure.
8. In a disposable lab only, enable signed-manifest NIPS and a timeout-enabled
   nftables set. Confirm block, automatic unblock, and safe behavior on failure.
9. Tamper with a manifest-covered test file and submit an unsigned rule update;
   verify ingestion stops and update is rejected.
10. Inspect packet summary/tree/hex panes and a known TCP stream against the
    original PCAP. Record unsupported protocols and reconstruction gaps.
11. Run at least 20 unique TCP destination-port probes from one source inside
    60 seconds. Repeat the same port to verify that retries do not increase
    the distinct-port count; verify T1046 source isolation.
12. Fail authentication for five distinct usernames across sources in one
    controlled /24 or /64 within 120 seconds. Repeat one username to verify
    the distinct-account condition; inspect T1110.003 attribution and false
    positives from shared networks.

Before traffic generation, freeze an expected-alert manifest with source,
target, times, attack type, and expected terminal count. Hash all input PCAPs,
logs, rules, model artifacts, and manifests. Run legacy replay on the same
export to measure regressions.
Use [EVALUATION.md](EVALUATION.md) to freeze the dataset, thresholds, model,
and rule hashes before final measurement. Run Suricata EVE and Zeek `conn.log`
on the exact same PCAP and record their versions and configured signatures.
Pair live sensor health snapshots with each capture to measure drop rate;
offline PCAP replay alone cannot determine loss at acquisition.

## Acceptance gates

- No crash or unbounded memory growth in a one-hour lab run.
- No lost journal records in the normal-load case; overload counters must match
  deliberately rejected work.
- Attack recall and benign false alarm rate reported from ground truth, with
  no accuracy claim inferred only from synthetic unit tests.
- Capture-loss and p99 latency measured at the agreed target packet rate.
- NIPS block expires at configured timeout and does not affect the management
  path; response defaults to dry-run after restart.
- Native C++ test compiles and passes on the target Linux toolchain. CUDA test
  compiles and matches CPU scores when a GPU is available.
- Signed rule and manifest failure scenarios pass.

Record measured thresholds and acceptance decision before declaring `1.0.0`.
