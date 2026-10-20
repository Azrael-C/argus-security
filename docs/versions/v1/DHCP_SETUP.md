# DHCP addressing for the first EVE-NG trial

DHCP removes manual IP configuration from the SSH target and test client. ARGUS reads the protected target's **current** leased address from `capture-metadata.txt`; a lab DNS name lets the client reach that target after its lease changes. One DHCP/DNS service still needs a configured address and range.

## Lab network

Connect the target and client to the same EVE-NG network. Prefer an internal lab network with one DHCP/DNS node so the trial stays isolated. If the lab already provides DHCP and DNS, use that service. EVE-NG also documents a [NAT Cloud with DHCP](https://www.eve-ng.net/index.php/features-compare/); that option provides external connectivity, so use it only when that fits the lab's network boundary.

For an isolated example, a dedicated Ubuntu DHCP/DNS node can use `dnsmasq` on the lab interface. Set that node's interface to `10.77.0.1/24` once, then use [dnsmasq.example.conf](../../../scripts/eve-ng/dnsmasq.example.conf), replacing `eth0` and the target's MAC address. Its contents are:

```ini
interface=eth0
bind-interfaces
domain=argus.test
local=/argus.test/
expand-hosts
dhcp-range=10.77.0.100,10.77.0.199,255.255.255.0,12h
dhcp-option=option:dns-server,10.77.0.1
dhcp-host=aa:bb:cc:dd:ee:ff,argus-target
```

The `dhcp-host` entry binds a **name** to the target's MAC while the address still comes from the pool. The [dnsmasq manual](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html) documents DHCP host naming and DNS answers from DHCP leases. Keep this service on the internal lab network only; do not run a second DHCP server on a segment that already has one.

On the target and client, enable `dhcp4: true` for their lab interface in Netplan, then use `sudo netplan try`. The [Ubuntu Netplan documentation](https://documentation.ubuntu.com/core/networkmanager/networkmanager-and-netplan/) shows the DHCP client setting. Verify the lease on both nodes and the DNS name from the client:

```bash
ip -4 addr show dev eth0
getent ahostsv4 argus-target.argus.test
```

The DNS lookup must return the target's **current** address before running the trial. If your DHCP network has no DNS registration, use the current address shown on the target for the client command; ARGUS still avoids manual IP entry during analysis.

Keep the lease stable for the capture interval. If the target's address changes during a trial, start a new capture so the PCAP filter and metadata describe the same address.

## Capture and replay without typing a target IP

On the target, `auto` reads its single global IPv4 address from the chosen interface and records it in `capture-metadata.txt`:

```bash
sudo bash collect_target.sh eth0 auto 120 /tmp/argus-trial-01 22
```

On the client, use the DNS name rather than a numeric address:

```bash
bash ssh_failures.sh argus-target.argus.test labuser 5 22
```

Transfer the collector's files together. In the ARGUS checkout, the metadata file supplies target IP, SSH port, trial year, and log timezone:

```powershell
.venv\Scripts\argus.exe inspect --pcap lab/trial-01/eve-ng.pcap --auth-log lab/trial-01/auth.log --metadata lab/trial-01/capture-metadata.txt --output lab/trial-01/preflight.json
.venv\Scripts\argus.exe replay --pcap lab/trial-01/eve-ng.pcap --auth-log lab/trial-01/auth.log --metadata lab/trial-01/capture-metadata.txt --output lab/trial-01/replay.json
```

In the GUI, browse to **Settings → Evidence sources → Capture metadata**. ARGUS fills the protected IP, year, timezone, and SSH port. The metadata parser reads data; it does not execute the file. If the interface has no IPv4 lease or several global IPv4 addresses, the collector stops and asks for an explicit target IP rather than guessing.
