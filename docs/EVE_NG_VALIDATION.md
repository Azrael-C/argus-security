# EVE-NG Validation and Automatic Network Onboarding

The executable offline v1 lab gate and its commands are in the [v1 test plan](versions/v1/EVE_NG_TEST_PLAN.md) and [first-trial quickstart](versions/v1/EVE_NG_QUICKSTART.md). The live onboarding and broader detection scenarios below describe later roadmap work.

This plan is the Version 0.1 validation gate. Its goal is to demonstrate that ARGUS detects the intended traffic, stays within its memory budget, and lets a user begin monitoring without hand-editing network configuration files.

```mermaid
%%{init: {'theme':'base','themeVariables':{'primaryColor':'#ffffff','primaryTextColor':'#000000','primaryBorderColor':'#000000','lineColor':'#000000','secondaryColor':'#ffffff','tertiaryColor':'#ffffff'}}}%%
flowchart TB
    A["1. One-time traffic visibility"] --> B["2. Passive auto onboarding"] --> C["3. Benign baseline"] --> D["4. Controlled test cases"] --> E["5. Version 0.1 acceptance gate"]
    S["Passive discovery by default; active discovery only if lab-only, opt-in, time-bounded, and logged"] -. governs .-> B
```

## 1. One-time traffic visibility

For the first test, capture an EVE-NG Ethernet interface or link and import the resulting PCAP into ARGUS. This proves detection without requiring a live sensor topology.

For later live monitoring, connect the ARGUS sensor to a mirrored or bridged lab link. This is the one setup step that cannot be eliminated: a sensor cannot discover or analyze traffic that its interface does not receive.

## 2. Passive automatic onboarding

When the user selects **Auto**, ARGUS should:

1. Enumerate non-loopback interfaces, MAC addresses, IP addresses, routes, and link state.
2. Observe each candidate interface for a short, configurable sampling interval.
3. Rank interfaces by observed traffic, usable routes, and link status.
4. Infer peers and likely local subnets from ARP, DHCP, DNS, and observed flows.
5. Present one human-readable choice, for example: `Monitor eth1 — detected 10.10.20.0/24 — high confidence — 14 active peers`.
6. If no traffic is visible, clearly explain the problem and offer PCAP import or mirrored-link guidance rather than silently choosing an interface.

Passive observation is the default. ARGUS must not automatically scan networks. Any future active discovery mode is restricted to an explicitly selected lab environment, time-bounded, and audit-logged.

## 3. Establish a benign baseline

Generate controlled ICMP, HTTP, DNS, and normal SSH traffic in the EVE-NG lab. Record:

- CPU and memory consumption
- packet and flow rate
- selected interface and discovered peers/subnets
- false alerts
- tracker eviction and capture-loss counters

Save the PCAP and an expected-alert manifest. These become replayable regression tests for later versions.

## 4. Controlled security test cases

Run each case in isolation before combining them:

- TCP vertical port scan
- SSH authentication-failure burst
- SYN flood
- concurrent attacks
- intended-maximum-load and controlled-overload trials

For each test, capture the DFA transition path, alert evidence, time-to-detect, correct/incorrect outcome, CPU, memory, queue loss, and state evictions.

## 5. Version 0.1 acceptance gate

ARGUS passes the first EVE-NG validation only when all of the following are true:

1. The GUI names the chosen interface and inferred network without requiring manual network-file editing.
2. The expected event is detected from the EVE-NG PCAP or live feed.
3. The alert explains its DFA evidence rather than showing only a severity label.
4. Memory stays under the agreed limit during normal and overload trials.
5. Expired state, evictions, queue loss, and capture loss are observable; none are silently discarded.
