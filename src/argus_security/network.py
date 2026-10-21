"""Bounded Ethernet/IP/TCP/UDP header parsing for the CPU capture path."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime

from .readers import PacketFrame


@dataclass(frozen=True, slots=True)
class PacketSummary:
    timestamp: datetime
    source_ip: str
    target_ip: str
    source_port: int | None
    destination_port: int | None
    protocol: str
    payload_offset: int
    payload_length: int
    tcp_flags: int = 0
    sequence: int | None = None
    acknowledgment: int | None = None

    @property
    def flow_id(self) -> str:
        return f"{self.source_ip}>{self.target_ip}:{self.destination_port or 0}"

    @property
    def event_name(self) -> str:
        if self.protocol == "UDP":
            return "udp_packet"
        if self.protocol != "TCP":
            return "ip_packet"
        if self.tcp_flags & 0x04:
            return "tcp_rst"
        if self.tcp_flags & 0x01:
            return "tcp_fin"
        if self.tcp_flags & 0x02 and not self.tcp_flags & 0x10:
            return "tcp_syn"
        return "tcp_data" if self.payload_length else "tcp_ack"


def parse_frame(frame: PacketFrame) -> PacketSummary | None:
    data = frame.data
    if frame.linktype != 1 or len(data) < 14:
        return None
    offset = 14
    ethertype = int.from_bytes(data[12:14], "big")
    for _ in range(4):
        if ethertype not in {0x8100, 0x88A8, 0x9100}:
            break
        if len(data) < offset + 4:
            return None
        ethertype = int.from_bytes(data[offset + 2:offset + 4], "big")
        offset += 4
    if ethertype == 0x0800:
        if len(data) < offset + 20 or data[offset] >> 4 != 4:
            return None
        ip_len = (data[offset] & 15) * 4
        total = int.from_bytes(data[offset + 2:offset + 4], "big")
        if ip_len < 20 or total < ip_len or len(data) < offset + ip_len:
            return None
        if int.from_bytes(data[offset + 6:offset + 8], "big") & 0x1FFF:
            return None
        protocol = data[offset + 9]
        source = str(ipaddress.ip_address(data[offset + 12:offset + 16]))
        target = str(ipaddress.ip_address(data[offset + 16:offset + 20]))
        transport = offset + ip_len
        end = min(len(data), offset + total)
    elif ethertype == 0x86DD:
        if len(data) < offset + 40 or data[offset] >> 4 != 6:
            return None
        protocol = data[offset + 6]
        source = str(ipaddress.ip_address(data[offset + 8:offset + 24]))
        target = str(ipaddress.ip_address(data[offset + 24:offset + 40]))
        transport = offset + 40
        end = min(len(data), offset + 40 + int.from_bytes(data[offset + 4:offset + 6], "big"))
        # Extension headers are deferred; a parser must not misread them as TCP.
        if protocol in {0, 43, 44, 50, 51, 60, 135}:
            return None
    else:
        return None
    if protocol == 6:
        if end < transport + 20:
            return None
        header = (data[transport + 12] >> 4) * 4
        if header < 20 or end < transport + header:
            return None
        payload_offset = transport + header
        return PacketSummary(frame.timestamp, source, target,
                             int.from_bytes(data[transport:transport + 2], "big"),
                             int.from_bytes(data[transport + 2:transport + 4], "big"),
                             "TCP", payload_offset, end - payload_offset, data[transport + 13],
                             int.from_bytes(data[transport + 4:transport + 8], "big"),
                             int.from_bytes(data[transport + 8:transport + 12], "big"))
    if protocol == 17:
        if end < transport + 8:
            return None
        payload_offset = transport + 8
        return PacketSummary(frame.timestamp, source, target,
                             int.from_bytes(data[transport:transport + 2], "big"),
                             int.from_bytes(data[transport + 2:transport + 4], "big"),
                             "UDP", payload_offset, end - payload_offset)
    return PacketSummary(frame.timestamp, source, target, None, None,
                         f"IP/{protocol}", transport, max(0, end - transport))
