# Stable v1.0 production gates

Status as of the `1.0.0.dev1` development branch. A passing unit test or
package self-test does not count as an EVE-NG validation result.

| Requirement | Current implementation | Stable-release gate |
| --- | --- | --- |
| One-file desktop UI | PyInstaller one-file Windows/Linux build; UI opens by default | Package CI and actual Windows, Arch and Kali smoke tests |
| Live capture | Linux AF_PACKET worker in the Live tab; Windows is replay-only | EVE-NG interface, permissions, clock, restart, and burst tests |
| Attack coverage | SSH brute force, T1046 port scan, T1110.003 password spray | Frozen benign/attack corpus with precision, recall and false-alert thresholds |
| ML hybrid | Fixed feature record; asynchronous CPU/CUDA inference scores linked by transition ID | Reviewed benign training data, held-out model comparison, and GPU fallback/parity trial |
| Prevention | Signed opt-in nftables path, management allowlist, process-local cap, timeout, manual unblock and hash-chained audit | Protected-host block/expiry test, kernel-state cap reconciliation, and independent management-path check |
| Investigation | Alert filter, timeline, packet summary/tree/hex, PCAP link and live health telemetry | Analyst workflow test against retained EVE-NG evidence |
| Baselines | Frozen harness can invoke Suricata and Zeek on the same PCAP | Capture tool versions/configuration, compare coverage and timing on real labeled cases |
| Fast path | Optional native C++ feature shard; Python EFSM and journal still allocate and use locks | Profile sustained target rate; move hot path to native engine if thresholds fail |
| Audit integrity | Application append-only SHA-256 chain | Protect and export the chain head; host administrators can otherwise replace the file |
| Packaging | Single executable plus editable rule examples and documentation in each archive | Verify checksums, dependency compatibility and clean unprivileged launch |

Stable `1.0.0` requires recorded measurements and explicit acceptance against
the frozen thresholds. The EVE-NG ISO and lab are not yet ready, so these
gates are open. No production NIPS claim should be made from the dev1 build.
