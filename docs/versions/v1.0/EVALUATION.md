# Frozen EVE-NG evaluation

Use a dedicated, isolated EVE-NG lab. Record guest OS, kernel, capture
interface, EVE-NG and VMware versions, exact workload rate, clock source, and
network topology with each run. The manifest example in this directory is a
template; it contains no measured result.

## Ground truth and freeze

1. Capture labeled benign traffic, an SSH failure burst, a 20-port scan, and a
   five-account password spray. Preserve the raw PCAP and protected-host
   OpenSSH log. Synchronize the clocks.
2. Fill `evaluation-manifest.example.json` with actual file paths, case
   durations, source IPs, attack start times, and **numeric acceptance
   thresholds**. Keep benign-only cases in the manifest to measure false
   alerts per hour. A label's `max_delay_seconds` is the allowed matching
   window after the attack begins.
3. Freeze before final evaluation:

   ```sh
   argus-benchmark freeze evaluation-manifest.json evaluation.lock.json
   ```

   The lock hashes the manifest, PCAPs, auth logs, optional model and live
   sensor telemetry, three EFSM rules, schema, and evaluation code. If any
   input changes, evaluation refuses to run. Create a new versioned lock
   rather than overwriting an old one.

4. Evaluate the frozen dataset:

   ```sh
   argus-benchmark evaluate evaluation.lock.json results/
   argus-benchmark evaluate evaluation.lock.json results-with-baselines/ \
     --suricata /usr/bin/suricata --zeek /opt/zeek/bin/zeek
   ```

   ARGUS reads the PCAP and auth log in timestamp order using the same EFSM
   rules and feature windows as the live sensor. The optional baseline step
   passes each exact PCAP to Suricata and Zeek. It requires both tools and
   their rules/configuration to be installed on the evaluation host.

## Interpretation

The JSON report contains precision, recall, false alerts per hour, and
detection delay for EFSM-only, ML-only, and hybrid mode. ML-only matches an
attack label by source and time because the autoencoder does not identify a
named attack vector. Hybrid is the union of EFSM detections and novel ML
anomalies, suppressing an ML duplicate within 60 seconds of an EFSM alert
from the same source. The report also records CPU use as a percentage of one
core, process peak RSS, and p99 event-processing time. Offline PCAP replay
cannot measure live capture loss: `packet_drop_rate` remains null unless a
paired, frozen `sensor_health` file is provided. A configured drop-rate gate
fails when this measurement is missing.

Suricata EVE `alert` records are compared by source and time. This is a
coarse overlap measure because Suricata signature IDs are not mapped to
ARGUS vectors. Zeek `conn.log` is connection evidence, so the report gives
source visibility rather than claiming Zeek precision or alert recall.
The baselines cannot see encrypted SSH authentication failures without a
separate host log integration; call out that evidence difference in the final
capstone analysis.

The harness caps a case at one million input events and stops on overflow.
This protects evaluation memory and prevents a silent partial score. For
live performance gates, pair the exact capture with the final sensor health
snapshot. Repeat the workload at the frozen packet rate and compare the
reported packet drop and p99 latency against the thresholds in the lock.

Suricata's [PCAP replay and log-directory options](https://docs.suricata.io/en/suricata-8.0.0/command-line-options.html)
and [EVE JSON alert fields](https://docs.suricata.io/en/suricata-8.0.7/output/eve/eve-json-format.html)
are documented by the project. Zeek documents its
[JSON `conn.log` invocation](https://docs.zeek.org/en/current/tutorial/logs.html)
and [connection fields](https://docs.zeek.org/en/master/reference/logs/conn.html).
