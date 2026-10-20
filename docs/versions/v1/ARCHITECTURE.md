# Version 1 architecture

```mermaid
flowchart LR
    P[EVE-NG PCAP] --> N[Streaming normalizer]
    L[OpenSSH auth.log] --> N
    N --> D[Bounded SSH DFA]
    N --> M[Minute aggregator + online anomaly baseline]
    D --> A[Evidence-rich alert]
    A --> M
    M --> J
    A --> J[JSON / GUI]
    A --> S[(SQLite, optional)]
    J --> E[Labeled-trial evaluator]
```

The PCAP reader stores no payload and yields only SSH TCP SYN metadata addressed to the protected host. Its common Ethernet IPv4/IPv6 path inspects packet headers directly and avoids full Scapy object creation; IPv6 extension chains and other supported link types fall back to Scapy. The authentication-log reader yields failed and accepted login outcomes. Both become timezone-aware event records and are merged chronologically for deterministic replay. A streaming preflight hashes each input and reports parsed counts, source IPs, and UTC ranges before detection. The target collector resolves its current interface IPv4 address before capture; its plain-text metadata supplies the CLI and GUI with target IP, SSH port, year, and timezone. Explicit target and port arguments are checked against the metadata to prevent replaying with conflicting settings.

The DFA key is `(source IP, protected target IP)`. Each key retains at most the configured threshold count of failure timestamps and one recent SSH SYN timestamp. The state table is capped by `max_states`, uses LRU eviction, and expires inactive keys after a TTL. Eviction and expiration counts appear in replay metrics. A successful SSH authentication clears that source's failure sequence. A quiet period or elapsed window rearms alerts.

An alert includes the threshold evidence timestamps, detection latency from the first retained failure, and whether a matching SSH SYN appeared in the same window. The SYN flag is supporting network context; it is not a claim that the packet revealed the login outcome.

The monitoring path aggregates these same replay events into active UTC minutes. An online baseline learns from non-alert, non-anomalous minutes and scores failure counts, SSH SYNs, and a failure ratio. The score is computed before that minute can update the baseline. Monitoring never modifies the DFA decision. The GUI and replay JSON retain the latest 720 minute summaries; total and anomaly counts remain available if older summaries are discarded. See [ML_MONITOR.md](ML_MONITOR.md) for the method and limits.

## Schemas and boundaries

- Replay JSON and manifest schema version: `1`.
- Local database tables: `runs` and `alerts`, with full alert JSON stored per row.
- In-memory alert presentation cap: latest 500. The database is optional for retaining all alerts.
- In-memory activity presentation cap: latest 720 active minutes; JSON records `windows_truncated` and the total number of windows. Minute summaries are not written to SQLite.
- Offline capture loss: `null` (unknown), with an explicit note. CPU time, elapsed replay time, sampled peak RSS, and state counters are measured locally.
- No automatic network scanning or packet blocking.

The current streaming merge assumes each input file is chronological. Reordering a small out-of-order window and live-capture backpressure are future work.
