# ARGUS Software Roadmap

ARGUS (Automated Risk-aware Guardian for Unified Security Monitoring) is a user-first, hybrid NIDS/IPS. This roadmap deliberately prioritizes a usable interface, a deterministic and memory-bounded DFA detection core, and evidence users can understand.

```mermaid
%%{init: {'theme':'base','themeVariables':{'primaryColor':'#ffffff','primaryTextColor':'#000000','primaryBorderColor':'#000000','lineColor':'#000000','secondaryColor':'#ffffff','tertiaryColor':'#ffffff'}}}%%
flowchart TB
    V1["Version 0.1 - Observable MVP"] --> V2["Version 0.5 - Analyst workflow and integrations"] --> V3["Version 1.0 - Risk-aware prevention and ML assist"]
    P["Non-negotiables: GUI value; deterministic DFA; bounded state; repeatable replays; human control before blocking"] -. applies throughout .-> V1
    P -. applies throughout .-> V2
    P -. applies throughout .-> V3
```

## Version 0.1 — Observable MVP

**Purpose:** give users a usable GUI while proving a small, measurable detection core.

Current implementation adds a bounded offline minute aggregator and a simple online anomaly baseline earlier than originally planned. Its scores are exploratory; the version 1.0 model comparison and validation work below remains open.

- GUI: capture start/stop, live status, alert list, filters, event details, and a clear statement of which interface or PCAP is being monitored.
- Input: PCAP import first; live capture second. Retain packet metadata rather than raw payload by default.
- DFA modules: TCP vertical port scan, SSH authentication-failure burst, and SYN-flood detection with versioned thresholds.
- Memory controls: per-key time-to-live (TTL), least-recently-used (LRU) capacity cap, periodic cleanup, state-eviction counter, and current-memory telemetry.
- Exit criteria: replay fixtures detect expected events; each alert displays supporting evidence; memory remains below a stated ceiling; evictions and capture loss are visible.

## Version 0.5 — Analyst workflow and integrations

**Purpose:** make the results useful for investigation without attempting to replace Wireshark.

- GUI: packet-and-event timeline, five-tuple pivots, protocol fields, and PCAP export or handoff.
- Integrations: normalize Suricata EVE JSON and Zeek logs, then correlate them with ARGUS DFA evidence.
- DFA resilience: time buckets, compact counters, bounded queues, backpressure, and capture-loss/eviction metrics.
- Differentiator: an explainable attack story: **observed evidence → DFA transition → risk score → suggested response**.
- Exit criteria: baseline precision, recall, false-positive rate, time-to-detect, CPU, memory, and throughput under repeatable loads.

## Version 1.0 — Risk-aware prevention and ML assist

**Purpose:** add safe prevention and machine-learning-assisted prioritization.

- IPS: alert-first operation; block suggestions, audited approval, allow-lists, and rollback before enabling automatic enforcement.
- ML: offline-trained anomaly scoring on flow and time-window features. Start with an unsupervised baseline such as Isolation Forest; use supervised models only when trustworthy labelled traffic exists.
- Hybrid decision: combine the deterministic DFA result and the ML anomaly score. ML must not block traffic by itself.
- Explainability: show the model confidence and contributing features alongside the DFA evidence.
- Exit criteria: compare hybrid and DFA-only performance; publish a model card; complete privacy and safety review.

## Product differentiation

ARGUS should not compete by trying to duplicate every Wireshark dissector or every IDS rule engine. Its differentiator is a local-first, low-memory monitoring workflow for labs and small organizations:

1. It turns raw traffic and external IDS evidence into a clear, traceable attack story.
2. Its DFA state and risk calculation are deterministic and inspectable.
3. Its GUI minimizes network setup through passive interface and subnet discovery.
4. Its ML component prioritizes unusual activity while the DFA remains the auditable ground truth.

## Memory design rule

Never keep unbounded per-flow or per-source objects. Store only the minimum state required for the current detection window; expire it by TTL; cap the cache; summarize older activity into counters; and measure all evictions, queue drops, and capture loss. A state reset due to eviction must be explicit in the event telemetry rather than silent.
