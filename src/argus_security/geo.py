"""Offline Geo-IP and local CIDR threat-intelligence enrichment."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path


class GeoEnricher:
    def __init__(self, mmdb_path: str | Path | None = None, feed_path: str | Path | None = None) -> None:
        self.reader = None
        if mmdb_path is not None:
            import geoip2.database
            self.reader = geoip2.database.Reader(str(mmdb_path))
        self.feed: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
        if feed_path is not None:
            for entry in json.loads(Path(feed_path).read_text(encoding="utf-8")):
                self.feed.append((ipaddress.ip_network(entry["cidr"], strict=False), str(entry["label"])[:100]))

    def enrich(self, address: str) -> dict:
        ip = ipaddress.ip_address(address)
        result = {"ip": str(ip), "latitude": None, "longitude": None, "country": None,
                  "threat_labels": [label for network, label in self.feed if ip in network]}
        if self.reader is not None and ip.is_global:
            import geoip2.errors
            try:
                city = self.reader.city(str(ip))
                result.update(latitude=city.location.latitude, longitude=city.location.longitude,
                              country=city.country.iso_code)
            except geoip2.errors.AddressNotFoundError:
                pass
        return result

    def close(self) -> None:
        if self.reader is not None:
            self.reader.close()
