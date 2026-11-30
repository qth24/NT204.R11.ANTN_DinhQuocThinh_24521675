"""Alert object shared by the Alert stage and the Report module.

Input:  a normalized Detection Event (dict) from the BT3 engine.
Output: ``Alert`` (one aggregated group) with the field names fixed below.
Time always comes from the Detection Event timestamp, never from the clock.

``Alert.to_dict()`` is the JSONL/SQLite representation consumed by Report:
every field Report needs is stored explicitly.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any

SEVERITY_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


class Severity(IntEnum):
    """Alert severity with an order usable for ``min_severity`` comparisons."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # IntEnum would print the number otherwise
        return self.name

    @classmethod
    def parse(cls, value: Any) -> Severity:
        """Accept a name ("high"), an enum member or an int (1..4)."""
        if isinstance(value, Severity):
            return value
        if isinstance(value, bool):
            raise ValueError(f"invalid severity: {value!r}")  # noqa: TRY004
        if isinstance(value, int):
            return cls(value)
        name = str(value).strip().upper()
        if name not in cls.__members__:
            raise ValueError(f"invalid severity: {value!r}")
        return cls[name]


class AlertStatus(str, Enum):
    """``rejected`` events never become alerts, so only these two exist."""

    OK = "ok"
    PARTIAL = "partial"


@dataclass
class Alert:
    """One aggregated alert group (the unit stored in the repository)."""

    alert_id: str
    status: str
    reasons: list[str] = field(default_factory=list)
    sid: int = 0
    rev: int | None = None
    msg: str = ""
    classtype: str | None = None
    priority: int | None = None
    severity: str = "MEDIUM"
    protocol: str = "TCP"
    application_protocol: str | None = None
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    flow_id: str | None = None
    first_seen: float = 0.0
    last_seen: float = 0.0
    first_seen_iso: str = ""
    last_seen_iso: str = ""
    count: int = 1
    packet_ids: list[int] = field(default_factory=list)
    flow_ids: list[str] = field(default_factory=list)
    match_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready dict; field names/order are the public contract."""
        return {
            "alert_id": self.alert_id,
            "status": self.status,
            "reasons": list(self.reasons),
            "sid": self.sid,
            "rev": self.rev,
            "msg": self.msg,
            "classtype": self.classtype,
            "priority": self.priority,
            "severity": self.severity,
            "protocol": self.protocol,
            "application_protocol": self.application_protocol,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "flow_id": self.flow_id,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "first_seen_iso": self.first_seen_iso,
            "last_seen_iso": self.last_seen_iso,
            "count": self.count,
            "packet_ids": list(self.packet_ids),
            "flow_ids": list(self.flow_ids),
            "match_summary": self.match_summary,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Alert:
        """Rebuild an Alert read from a repository (raises on bad data)."""
        if not isinstance(data, dict):
            raise ValueError("alert record must be an object")  # noqa: TRY004
        alert = cls(
            alert_id=str(data["alert_id"]),
            status=str(data.get("status", AlertStatus.OK.value)),
            reasons=list(data.get("reasons") or []),
            sid=int(data["sid"]),
            rev=_opt_int(data.get("rev")),
            msg=str(data.get("msg", "")),
            classtype=data.get("classtype"),
            priority=_opt_int(data.get("priority")),
            severity=str(Severity.parse(data.get("severity", "MEDIUM"))),
            protocol=str(data.get("protocol", "TCP")).upper(),
            application_protocol=_opt_upper(data.get("application_protocol")),
            src_ip=str(data["src_ip"]),
            dst_ip=str(data["dst_ip"]),
            src_port=_opt_int(data.get("src_port")),
            dst_port=_opt_int(data.get("dst_port")),
            flow_id=data.get("flow_id"),
            first_seen=float(data["first_seen"]),
            last_seen=float(data["last_seen"]),
            first_seen_iso=str(data.get("first_seen_iso") or ""),
            last_seen_iso=str(data.get("last_seen_iso") or ""),
            count=int(data.get("count", 1)),
            packet_ids=[int(v) for v in data.get("packet_ids") or []],
            flow_ids=[str(v) for v in data.get("flow_ids") or []],
            match_summary=data.get("match_summary"),
        )
        return alert


def alert_id_number(alert_id: str) -> int:
    """``"A000123"`` -> 123 (0 when the id does not follow the format)."""
    text = str(alert_id)
    if text.startswith("A") and text[1:].isdigit():
        return int(text[1:])
    return 0


def format_alert_id(number: int) -> str:
    return f"A{number:06d}"


def iso_utc(timestamp: float, *, compact: bool = False) -> str:
    """Epoch -> UTC ISO-8601; compact = no microseconds and a trailing ``Z``."""
    try:
        moment = datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return ""
    if compact:
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    return moment.isoformat()


def parse_timestamp(value: Any) -> float | None:
    """Parse epoch seconds or an ISO-8601 string (naive values are UTC).

    Returns None for empty/invalid input so callers can treat the bound as
    "unbounded" instead of crashing.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        return number if math.isfinite(number) else None
    text = str(value).strip()
    if not text:
        return None
    try:
        number = float(text)
    except ValueError:
        pass
    else:
        return number if math.isfinite(number) else None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


def _opt_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _opt_upper(value: Any) -> str | None:
    return str(value).upper() if value else None
