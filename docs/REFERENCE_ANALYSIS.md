# NIDS/IPS reference analysis plan

ARGUS will compare its behavior with documented, authorized Suricata and Zeek builds. Their outputs are independent comparison evidence; the EVE-NG operator's labeled trial manifest remains the ground truth for ARGUS evaluation.

Use REA only on binaries or applications the team is authorized to inspect. For each REA investigation, record the target name and version, binary hash, exact question, tool/provider, observations, supporting locations, and limitations. Start with documented input/output behavior and open source code; use native binary analysis only where it answers an unresolved question. Do not copy decompiled implementation into ARGUS.

Initial comparison questions:

- What does each tool report for the same EVE-NG SSH connection attempts and controlled login failures?
- Which fields are derived from packets, and which require host authentication logs?
- How are flow state, time windows, drops, and resource pressure surfaced?
- How do the tools represent alert evidence and timestamps for repeatable comparison?

REA has not been run against a Suricata or Zeek binary in this version. Attach the evidence record here when the authorized lab builds are available.
