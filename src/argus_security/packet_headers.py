"""Read only packet headers needed for offline SSH SYN correlation."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone


_VLAN_TYPES = {0x8100, 0x88A8, 0x9100}
_IPV6_EXTENSIONS = {0, 43, 44, 50, 51, 60, 135}
FALLBACK = object()


def ethernet_ssh_syn(
    data: bytes, ssh_port: int, target: ipaddress.IPv4Address | ipaddress.IPv6Address | None
) -> tuple[str, str] | None | object:
    """Fast path for Ethernet IPv4/IPv6 TCP; defer extension chains to Scapy."""
    if len(data) < 14:
        return None
    protocol = int.from_bytes(data[12:14], "big")
    offset = 14
    for _ in range(4):
        if protocol not in _VLAN_TYPES:
            break
        if len(data) < offset + 4:
            return None
        protocol = int.from_bytes(data[offset + 2:offset + 4], "big")
        offset += 4
    if protocol == 0x0800:
        if len(data) < offset + 20 or data[offset] >> 4 != 4:
            return None
        header_length = (data[offset] & 0x0F) * 4
        if header_length < 20 or len(data) < offset + header_length or data[offset + 9] != 6:
            return None
        if int.from_bytes(data[offset + 6:offset + 8], "big") & 0x1FFF:
            return None
        source = data[offset + 12:offset + 16]
        destination = data[offset + 16:offset + 20]
        tcp_offset = offset + header_length
        family = 4
    elif protocol == 0x86DD:
        if len(data) < offset + 40 or data[offset] >> 4 != 6:
            return None
        next_header = data[offset + 6]
        if next_header in _IPV6_EXTENSIONS:
            return FALLBACK
        if next_header != 6:
            return None
        source = data[offset + 8:offset + 24]
        destination = data[offset + 24:offset + 40]
        tcp_offset = offset + 40
        family = 6
    else:
        return None
    if target is not None and (target.version != family or target.packed != destination):
        return None
    if len(data) < tcp_offset + 14:
        return None
    if int.from_bytes(data[tcp_offset + 2:tcp_offset + 4], "big") != ssh_port:
        return None
    if data[tcp_offset + 13] & 0x12 != 0x02:
        return None
    return str(ipaddress.ip_address(source)), str(ipaddress.ip_address(destination))


def scapy_ssh_syn(data: bytes, linktype: int, ssh_port: int, target: str | None) -> tuple[str, str] | None:
    """Compatibility path for other capture link types and IPv6 extensions."""
    from scapy.config import conf
    from scapy.layers.inet import IP, TCP
    from scapy.layers.inet6 import IPv6

    layer = conf.l2types.num2layer.get(linktype)
    if layer is None:
        return None
    packet = layer(data)
    if TCP not in packet:
        return None
    tcp = packet[TCP]
    if int(tcp.dport) != ssh_port or int(tcp.flags) & 0x12 != 0x02:
        return None
    if IP in packet:
        source, destination = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        source, destination = packet[IPv6].src, packet[IPv6].dst
    else:
        return None
    source = str(ipaddress.ip_address(source))
    destination = str(ipaddress.ip_address(destination))
    return (source, destination) if target is None or destination == target else None


def packet_timestamp(metadata: object, *, nanosecond_pcap: bool) -> datetime:
    """Convert Scapy raw-reader metadata to a UTC event timestamp."""
    if hasattr(metadata, "sec"):
        resolution = 1_000_000_000 if nanosecond_pcap else 1_000_000
        value = metadata.sec + metadata.usec / resolution
    else:
        if metadata.tshigh is None or metadata.tslow is None:
            raise ValueError("PCAPNG packet has no capture timestamp")
        value = ((metadata.tshigh << 32) + metadata.tslow) / metadata.tsresol
    return datetime.fromtimestamp(value, timezone.utc)
