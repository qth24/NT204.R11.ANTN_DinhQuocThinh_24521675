"""Aggregate validated Detection Events into Alert groups.

Input:  one normalized Detection Event + its Severity/status from the stage.
Output: zero or more *closed* Alert objects (the caller stores them).

Window semantics (fixed, do not change):
  * a group is anchored on its ``first_seen``;
  * an event with the same key joins while ``ts - first_seen <= window``
    (inclusive bound);
  * otherwise the old group is closed and a new one (new ``alert_id``) opens.

A group is written exactly once, when it closes (expiry sweep, ``max_open_groups``
eviction, or ``flush()`` at the end of a run), so JSONL stays append-only.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

from alert.alert_model import Alert, alert_id_number, iso_utc
from config import AlertAggregationConfig


class AlertAggregator:
    def __init__(
        self,
        config: AlertAggregationConfig,
        id_factory: Callable[[], str],
        max_refs: int = 20,
    ) -> None:
        self.enabled = config.enabled
        self.window_seconds = float(config.window_seconds)
        self.key_fields = tuple(config.key_fields)
        self.max_open_groups = int(config.max_open_groups)
        self.max_refs = max_refs
        self._id_factory = id_factory
        self._open: dict[tuple[Any, ...], Alert] = {}
        self.groups_opened = 0
        self.groups_closed = 0
        self.groups_evicted = 0

    @property
    def open_groups(self) -> int:
        return len(self._open)

    def add(
        self,
        detection: dict[str, Any],
        severity: str,
        status: str,
        reasons: list[str],
    ) -> list[Alert]:
        """Add one event; return the groups closed by this addition."""
        if not self.enabled:
            alert = self._new_alert(detection, severity, status, reasons)
            self.groups_opened += 1
            self.groups_closed += 1
            return [alert]

        timestamp = float(detection["timestamp"])
        closed = self._sweep(timestamp)
        key = self._key(detection)
        group = self._open.get(key)

        if group is not None and timestamp - group.first_seen > self.window_seconds:
            closed.append(self._close(key))
            group = None

        if group is None:
            if len(self._open) >= self.max_open_groups:
                closed.append(self._evict_oldest())
            self._open[key] = self._new_alert(detection, severity, status, reasons)
            self.groups_opened += 1
        else:
            self._update(group, detection, status, reasons)
        return closed

    def flush(self) -> list[Alert]:
        """Close every open group (mandatory at end of run)."""
        return [self._close(key) for key in self._ordered_keys()]

    # --- internals --------------------------------------------------------

    def _key(self, detection: dict[str, Any]) -> tuple[Any, ...]:
        return tuple(detection.get(name) for name in self.key_fields)

    def _ordered_keys(self) -> list[tuple[Any, ...]]:
        return sorted(
            self._open,
            key=lambda key: (
                self._open[key].first_seen,
                alert_id_number(self._open[key].alert_id),
            ),
        )

    def _sweep(self, timestamp: float) -> list[Alert]:
        """Close groups whose fixed window ended before ``timestamp``."""
        expired = [
            key
            for key, group in self._open.items()
            if timestamp - group.first_seen > self.window_seconds
        ]
        expired.sort(
            key=lambda key: (
                self._open[key].first_seen,
                alert_id_number(self._open[key].alert_id),
            )
        )
        return [self._close(key) for key in expired]

    def _evict_oldest(self) -> Alert:
        key = self._ordered_keys()[0]
        alert = self._close(key)
        self.groups_evicted += 1
        return alert

    def _close(self, key: tuple[Any, ...]) -> Alert:
        alert = self._open.pop(key)
        self.groups_closed += 1
        return alert

    def _new_alert(
        self,
        detection: dict[str, Any],
        severity: str,
        status: str,
        reasons: list[str],
    ) -> Alert:
        timestamp = float(detection["timestamp"])
        packet_id = detection.get("packet_id")
        flow_id = detection.get("flow_id")
        match_info = detection.get("match_info")
        return Alert(
            alert_id=self._id_factory(),
            status=status,
            reasons=list(dict.fromkeys(reasons)),
            sid=int(detection["sid"]),
            rev=detection.get("rev"),
            msg=str(detection["msg"]),
            classtype=detection.get("classtype"),
            priority=detection.get("priority"),
            severity=severity,
            protocol=str(detection["protocol"]),
            application_protocol=detection.get("application_protocol"),
            src_ip=str(detection["src_ip"]),
            dst_ip=str(detection["dst_ip"]),
            src_port=detection.get("src_port"),
            dst_port=detection.get("dst_port"),
            flow_id=flow_id,
            first_seen=timestamp,
            last_seen=timestamp,
            first_seen_iso=iso_utc(timestamp),
            last_seen_iso=iso_utc(timestamp),
            count=1,
            packet_ids=[] if packet_id is None else [int(packet_id)],
            flow_ids=[] if not flow_id else [str(flow_id)],
            match_summary=(
                copy.deepcopy(match_info) if isinstance(match_info, dict) else None
            ),
        )

    def _update(
        self,
        alert: Alert,
        detection: dict[str, Any],
        status: str,
        reasons: list[str],
    ) -> None:
        timestamp = float(detection["timestamp"])
        alert.count += 1
        alert.first_seen = min(alert.first_seen, timestamp)
        alert.last_seen = max(alert.last_seen, timestamp)
        alert.first_seen_iso = iso_utc(alert.first_seen)
        alert.last_seen_iso = iso_utc(alert.last_seen)
        if status == "partial":
            alert.status = "partial"
        for reason in reasons:
            if reason not in alert.reasons:
                alert.reasons.append(reason)
        packet_id = detection.get("packet_id")
        if packet_id is not None and len(alert.packet_ids) < self.max_refs:
            alert.packet_ids.append(int(packet_id))
        flow_id = detection.get("flow_id")
        if flow_id and len(alert.flow_ids) < self.max_refs:
            alert.flow_ids.append(str(flow_id))
