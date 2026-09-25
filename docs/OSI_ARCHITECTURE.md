# ARGUS OSI-Layer Architecture

## Purpose

This document turns the OSI layer lens used in Chapter 3 into an implementable
boundary for ARGUS. It does **not** replace the study's IV-DV framework:

- **IV:** DFA-based detection design and bounded-state resource controls.
- **DV:** detection effectiveness, false-positive behavior, processing
  performance, and resource use.
- **OSI:** an architectural and evidence-classification lens that identifies
  where ARGUS obtains data, what it analyses, and what is out of scope.

ARGUS is a focused SSH/brute-force network intrusion detection artifact. It is
not intended to be a full packet analyser, general-purpose IDS, or decrypting
application proxy.

## Layer-to-Component Mapping

| OSI layer | ARGUS evidence or responsibility | Explicit boundary |
| --- | --- | --- |
| L7 Application | Consume local SSH authentication outcomes; create user-facing alerts in the GUI. | Do not parse every application protocol or inspect encrypted application payloads. |
| L6 Presentation | Record whether encryption prevents deeper inspection. | No TLS/SSH decryption or payload transformation. |
| L5 Session | Keep limited authentication and connection context where it supports the SSH rule. | No general session reconstruction engine. |
| L4 Transport | Extract TCP source/destination ports, flags, connection completion, and SYN/ACK ratio. | Limit tracking to the configured protocol and bounded flow state. |
| L3 Network | Extract source/destination IP addresses, target addresses, and source-cardinality indicators. | Do not perform routing, NAT, or packet forwarding. |
| L2 Data Link | Identify capture interface and preserve available MAC/interface context. | Do not implement switching, ARP spoofing, or active L2 probing. |
| L1 Physical | Report virtual NIC/link and capture-health telemetry in EVE-NG or the host OS. | No physical-layer signal analysis. |

## Evidence Pipeline

```text
Virtual NIC / capture health (L1)
          +
Interface and link context (L2)
          +
IP, TCP, and SSH-event metadata (L3/L4/L7)
          |
          v
  Evidence normalizer and bounded flow/authentication tracker
          |
          v
  Deterministic finite automaton / extended finite-state machine
          |
          v
  Alert, evidence explanation, metrics, and GUI presentation
```

The normalizer should produce a small, versioned event record rather than keep
raw packets indefinitely. Suggested fields include timestamp, capture
interface, inferred local subnet, source/destination IP, TCP ports and flags,
SSH authentication outcome, and event confidence. This provides enough context
for an alert explanation while supporting bounded memory use.

## Bounded DFA State Design

The detector must avoid unlimited state growth when a scanner emits many new
source addresses or incomplete connections.

1. Key state by a compact identity such as source IP, protected target, and
   time window; create entries only for relevant SSH/TCP evidence.
2. Store counters and timestamps rather than payloads or complete packet
   histories.
3. Apply a TTL to inactive entries and an LRU or capacity limit to the tracker.
4. Record expiry and eviction counters as capture-health metrics; do not treat
   them silently as successful observations.
5. Reset or decay the DFA counter after a configured quiet period so a stale
   sequence cannot cause a later false alert.

The state transition shown to a user should identify the evidence that caused
the change, for example: `TCP attempt -> failed SSH authentication -> threshold
crossed -> alert`. This makes the DFA testable and supports the Chapter 3
effectiveness and false-positive measures.

## Automatic Network Identification

ARGUS should make initial configuration low-friction without actively scanning
the network by default.

1. Enumerate local capture interfaces, assigned addresses, prefix lengths, and
   default routes.
2. Select an initial candidate from the active interface and its directly
   connected subnet; show the candidate and confidence in the GUI.
3. Passively observe ARP, DHCP, DNS, and IP/TCP traffic to refine the local
   subnet and probable protected target.
4. Allow the user to confirm or override the interface, subnet, protected host,
   SSH port, and alert threshold before enforcement.

An active discovery scan may be added later only as an explicitly selected
feature. Passive inference is safer for the first EVE-NG validation version and
does not alter lab topology unexpectedly.

## Version Scope

### Version 0.1 — Observable prototype

- GUI for capture-interface selection, inferred subnet display, start/stop,
  event counts, and simple alerts.
- L3/L4 packet metadata ingestion plus local L7 SSH log ingestion.
- Bounded DFA states for repeated failed SSH authentication.
- EVE-NG validation using normal SSH, controlled failed logins, and an
  authorized brute-force simulation.

### Version 0.2 — Explainable detection

- Alert detail panel with source, target, transition history, and evidence
  reason.
- Configurable thresholds, quiet-period decay, TTL, capacity, and eviction
  telemetry.
- Passive network-identification confidence and user override.
- Evaluation export for true positives, false positives, latency, CPU, memory,
  and dropped/evicted state observations.

### Version 0.3 — Adaptive, bounded classification

- Lightweight non-generative ML scoring built from aggregated, privacy-aware
  features such as failure rate, inter-attempt time, target cardinality,
  connection completion ratio, and DFA state.
- ML ranks or adjusts alert confidence; the DFA remains the explainable rule
  path and fallback.
- Model version, feature availability, and confidence must be shown in the GUI
  and evaluated against the DFA-only baseline.

## EVE-NG Acceptance Checks

| Check | Expected observation |
| --- | --- |
| Interface detection | The selected virtual NIC and inferred subnet are visible before capture begins. |
| Normal SSH | A valid login does not produce a brute-force alert. |
| Repeated failed SSH | The DFA reaches the configured alert state with an evidence explanation. |
| Distributed attempts | Source-cardinality logic is measured separately from one-source repeated attempts. |
| State pressure | TTL/capacity eviction occurs predictably and its count is reported. |
| Capture loss | Packet or event loss is surfaced as telemetry rather than hidden from evaluation. |

## References

International Telecommunication Union Telecommunication Standardization Sector.
(1994). *Information technology - Open Systems Interconnection - Basic
Reference Model: The basic model* (ITU-T Recommendation X.200).
https://www.itu.int/rec/T-REC-X.200/en/
