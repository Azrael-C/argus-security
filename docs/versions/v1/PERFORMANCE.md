# Version 1 CPU overhead check

## Change

Profiling showed most replay CPU time was spent in Scapy decoding every packet, including traffic ARGUS discarded. The PCAP/PCAPNG reader now uses Scapy's raw record reader and inspects Ethernet, VLAN, IPv4/IPv6, and TCP headers directly for ordinary packets. IPv6 extension chains and other supported link types still use Scapy's decoder. The detector and alert rule are unchanged.

## Synthetic comparison

On 2026-10-20, one Windows/Python 3.14.6 run used a generated classic PCAP of 50,000 Ethernet IPv4 packets: 100 SSH SYNs and 49,900 unrelated TCP/443 packets, plus five OpenSSH failure lines. Both variants produced 50,000 packets seen, 100 SSH SYNs, five failures, and one alert. `cProfile` was enabled for both runs.

| Replay path | Process CPU time | Elapsed replay time |
| --- | ---: | ---: |
| Full Scapy packet decoding | 11.30 s | 11.37 s |
| Raw records, header path, and AI/ML aggregation | 0.42 s | 0.43 s |

The observed process CPU reduction was about **26.8×** on this one synthetic workload. This is a comparison of local runs, not a universal speedup or EVE-NG measurement. The fixture contains mostly irrelevant packets, which favors header filtering. PCAPNG, VLAN, IPv6, and IPv6 extension handling are checked by automated tests, but their throughput was not benchmarked here. EVE-NG CPU, memory, throughput, and capture-loss results remain pending in [RESULTS.md](RESULTS.md).
