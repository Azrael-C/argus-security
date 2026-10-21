"""Common offline/live frame reader contracts. Live capture is Linux-only."""

from __future__ import annotations

import socket
import struct
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Protocol

from .packet_headers import packet_timestamp


@dataclass(frozen=True, slots=True)
class PacketFrame:
    timestamp: datetime
    data: bytes
    linktype: int = 1
    interface: str | None = None


class PacketReader(Protocol):
    def __iter__(self) -> Iterator[PacketFrame]: ...
    def close(self) -> None: ...


class OfflinePcapReader:
    def __init__(self, path: str | Path) -> None:
        from scapy.utils import RawPcapReader
        self.reader = RawPcapReader(str(path))

    def __iter__(self) -> Iterator[PacketFrame]:
        for data, metadata in self.reader:
            yield PacketFrame(
                timestamp=packet_timestamp(metadata, nanosecond_pcap=getattr(self.reader, "nano", False)),
                data=data,
                linktype=getattr(metadata, "linktype", getattr(self.reader, "linktype", 1)),
            )

    def close(self) -> None:
        self.reader.close()


class LiveAfPacketReader:
    """AF_PACKET SOCK_RAW capture; requires CAP_NET_RAW in the Linux guest."""

    def __init__(self, interface: str, *, snaplen: int = 65535, timeout: float = 1.0) -> None:
        if sys.platform != "linux" or not hasattr(socket, "AF_PACKET"):
            raise RuntimeError("AF_PACKET capture requires Linux")
        if not interface or len(interface) > 15 or snaplen < 64 or snaplen > 65535:
            raise ValueError("invalid interface or snaplen")
        self.interface = interface
        self.snaplen = snaplen
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.socket.bind((interface, 0))
        self.socket.settimeout(timeout)
        self.running = True
        self.packets = 0

    def kernel_statistics(self) -> tuple[int, int] | None:
        """Linux PACKET_STATISTICS; reading resets kernel counters."""
        try:
            raw = self.socket.getsockopt(263, 6, 8)  # SOL_PACKET, PACKET_STATISTICS
            return struct.unpack("II", raw)
        except OSError:
            return None

    def __iter__(self) -> Iterator[PacketFrame]:
        while self.running:
            try:
                data = self.socket.recv(self.snaplen)
            except socket.timeout:
                continue
            self.packets += 1
            yield PacketFrame(datetime.now(timezone.utc), data, 1, self.interface)

    def close(self) -> None:
        self.running = False
        self.socket.close()
