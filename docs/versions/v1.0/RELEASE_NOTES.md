# ARGUS 1.0.0.dev0 preview

This prerelease is for ARGUS capstone development and EVE-NG evaluation. It is
not validated for production intrusion prevention.

## Included

- Offline replay and desktop investigation UI on Windows and Linux.
- Linux AF_PACKET live sensor, validated EFSM rules, fixed ML feature records,
  optional CPU/CUDA inference bridge, transition timeline, packet inspection,
  and targeted PCAP export.
- Local REST API, signed rule updates, signed on-disk integrity manifest, and
  opt-in nftables timeout mitigation for a protected Linux host.
- Portable Windows x64 and Linux x86-64 archives, Python wheel and source
  distribution, and checksums.

## Validation status

The Windows development run passed 28 tests with one skip. Linux development CI
passed Python 3.11/3.14 tests and the native C++ build after the main branch
merge. The portable package workflow checks each generated executable.

EVE-NG live traffic, active block/unblock, capture-loss and latency benchmarks,
CUDA compilation/parity, and Arch/Kali guest compatibility remain unverified.
See `docs/versions/v1.0/RESULTS.md` and `EVE_NG_TEST_PLAN.md` in the repository.
