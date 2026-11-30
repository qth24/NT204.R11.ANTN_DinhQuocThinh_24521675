"""Drop noisy alerts before aggregation (they never open a group).

Input:  normalized Detection Event + mapped Severity.
Output: ``None`` when the alert passes, otherwise a stable reason code
        (``suppressed_sid``, ``min_severity``, ``not_included_sid``,
        ``protocol``, ``src_ip``, ``dst_ip``).

Decision order: suppress_sids -> include_sids -> min_severity -> protocols ->
src_ips -> dst_ips. A SID present in both lists is suppressed (suppress wins).
IP lists accept a single address or a CIDR.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from alert.alert_model import Severity
from config import AlertFilterConfig

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class AlertFilter:
    def __init__(self, config: AlertFilterConfig) -> None:
        self.min_severity = Severity.parse(config.min_severity)
        self.suppress_sids = {int(sid) for sid in config.suppress_sids}
        self.include_sids = {int(sid) for sid in config.include_sids}
        self.protocols = {str(name).upper() for name in config.protocols}
        self.src_networks = _networks(config.src_ips)
        self.dst_networks = _networks(config.dst_ips)

    def check(self, detection: dict, severity: Severity) -> str | None:
        """Return the filter reason, or None when the alert is kept."""
        sid = int(detection["sid"])
        if sid in self.suppress_sids:
            return "suppressed_sid"
        if self.include_sids and sid not in self.include_sids:
            return "not_included_sid"
        if severity < self.min_severity:
            return "min_severity"
        if self.protocols and str(detection["protocol"]).upper() not in self.protocols:
            return "protocol"
        if self.src_networks and not _in_networks(
            detection["src_ip"], self.src_networks
        ):
            return "src_ip"
        if self.dst_networks and not _in_networks(
            detection["dst_ip"], self.dst_networks
        ):
            return "dst_ip"
        return None


def _networks(values: Iterable[str]) -> list[IPNetwork]:
    return [ipaddress.ip_network(str(value), strict=False) for value in values]


def _in_networks(value: str, networks: list[IPNetwork]) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in networks)
