# ARGUS 1.0 development architecture

## Paths

```text
v0.5 logical boundary: PCAP + OpenSSH log -> legacy replay -> existing alerts
v1 live: AF_PACKET + OpenSSH log tail -> bounded Python handoff -> EFSM
                                                    |-> feature vector -> CPU/CUDA batch worker
                                                    |-> SQLite WAL journal -> zstd audit
                                                    |-> packet store + targeted PCAP window
                                                    |-> terminal hook -> nftables timeout set
REST API -> signed rule activation, timeline, incidents, query, packet panes
```

`OfflinePcapReader` and `LiveAfPacketReader` implement the common `PacketReader`
contract. The legacy replay lives in `argus_security.legacy.replay_v0_5`; the
original import remains a compatibility wrapper. Input data is never executed as
Python. Rule guards and actions have a bounded declarative vocabulary and are
checked against the Draft 2020-12 schema plus cross-reference validation.

## Feature layout

The native and Python boundary is 40 little-endian bytes: eight float32 values,
one uint32 path code, and one uint32 guard bitmask. Values are state dwell ms,
inter-arrival ms, payload length, rolling mean length, rolling length variance,
authentication failure count, repeated transition count, and TCP flags. The
path code is a rolling FNV-style transition hash, not a learned embedding.
The C++ shard is preallocated and probes at most 32 slots per update; overload
rejects an update. One owner thread per shard avoids shared-table locks. The
native SPSC queue uses atomic indices with release/acquire ordering. Python
fallback still allocates `EFSMEvent` and journal records per transition.

The optional CUDA library uses `cudaHostAllocMapped` buffers for feature and
packet batches. Kernels read mapped host memory for autoencoder inference,
payload entropy, and a 32-byte maximum DPI pattern. It needs a CUDA-capable
device with host mapping and a trained 8-4-8 model. The CPU worker preserves
monitoring when CUDA fails. GPU results are advisory and never directly block
traffic.

## Bounds and failure behavior

| Resource | Bound / behavior |
| --- | --- |
| Python EFSM flows | 100,000 LRU entries, 300-second idle TTL |
| Failure velocity and response cooldown | 100,000 source/target histories with 256 timestamps each; 100,000 response keys |
| Native flow shard | 65,536 fixed slots, 32 probes maximum |
| Live input handoff | 8,192 records; overflow increments drop counter |
| Transition journal | 10,000 queued records; rejects when full |
| Packet inspection | latest 100,000 packet rows, SQLite WAL |
| PCAP ring | 50,000 packets and 64 MB, 32 pending windows |
| GPU batch | 256 records, 4,096 queued feature records |
| Incident analysis | at most 5,000 records per DBSCAN call |

The live path stores raw packet bytes locally for packet inspection and PCAP
windows. Protect the database and capture directory as sensitive evidence.
SQLite is the short-term source of truth. The compressed audit file contains
concatenated zstd frames; a failed audit write is surfaced in API health.
The journal's Python queue is lock-based. End-to-end lock-free capture remains
a release gate.

## Mitigation and integrity

Response is dry-run unless an operator supplies `--enable-response` with a
trusted Ed25519 public key and signed manifest. In live mode, an initial
manifest failure stops startup; subsequent failure stops ingestion. Active
nftables mode adds source IPs to timeout-enabled `inet argus blocked4/blocked6`
sets. Those sets and drop chains must be created by the operator in the
isolated lab. The provided chain hooks `INPUT`, so active prevention requires
ARGUS to run on the protected host. A passive mirror deployment is IDS-only.
The firewall driver does not create or alter base policy.
Private lab addresses require `--allow-private-mitigation`. The iptables driver
produces a dry-run command only; active use is rejected.

The manifest checks named on-disk files by SHA-256 after Ed25519 verification.
This detects file changes; it does not attest process memory, kernel state, or
hardware. Signed API rule updates require the configured public key. If a rule
file is covered by the manifest, the operator must update the signed manifest
as part of the change procedure.

## API and inspection limits

`/api/v1/*` validates requests with Pydantic. Query translation yields only
allowlisted filters and parameterized SQLite queries; the optional localhost
Ollama translator cannot produce executable SQL. Packet inspection returns a
summary list, Scapy field tree, 16-byte hex/ASCII rows, and bounded TCP payload
reassembly. Display filters support allowlisted equality/inequality predicates
joined by `and`. TCP reassembly does not handle every wrap, gap, or retransmit
case and cannot decrypt SSH.
