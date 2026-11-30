"""Validate and normalize one Detection Event before it becomes an Alert.

Input:  raw dict produced by the BT3 Detection Event Generator (never mutated).
Output: ``ValidationResult(status, detection, reasons)`` where status is
        ``ok``, ``partial`` or ``rejected``.

Core fields missing/invalid => ``rejected`` (no alert). Optional fields
missing/invalid => ``partial`` (alert still created, value ``None``).
Reason codes are stable and used by the statistics, e.g.
``missing_field:sid``, ``invalid_ip:src_ip``, ``invalid_field:priority``.
"""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass, field
from typing import Any

from alert.alert_model import iso_utc

PROTOCOLS = ("TCP", "UDP")
CORE_FIELDS = ("timestamp", "sid", "msg", "src_ip", "dst_ip", "protocol")
OPTIONAL_FIELDS = (
    "rev",
    "classtype",
    "priority",
    "src_port",
    "dst_port",
    "application_protocol",
    "flow_id",
    "packet_id",
    "match_info",
)


@dataclass
class ValidationResult:
    """Outcome of validating one Detection Event."""

    status: str
    detection: dict[str, Any] | None
    reasons: list[str] = field(default_factory=list)


class DetectionEventValidator:
    """Check/normalize fields; never raises on bad input."""

    def validate(self, detection: Any) -> ValidationResult:
        if not isinstance(detection, dict):
            return ValidationResult("rejected", None, ["invalid_event_type"])

        reasons: list[str] = []
        normalized: dict[str, Any] = {}

        # --- core fields: timestamp, sid, msg, src_ip, dst_ip, protocol ----
        timestamp = self._timestamp(detection, reasons)
        sid = self._sid(detection, reasons)
        msg = self._msg(detection, reasons)
        src_ip = self._ip(detection, "src_ip", reasons)
        dst_ip = self._ip(detection, "dst_ip", reasons)
        protocol = self._protocol(detection, reasons)

        if reasons:
            return ValidationResult("rejected", None, reasons)

        normalized.update(
            timestamp=timestamp,
            sid=sid,
            msg=msg,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
        )
        normalized["timestamp_iso"] = _text(detection.get("timestamp_iso")) or iso_utc(
            timestamp
        )

        # --- optional fields: missing/invalid -> partial, value None -------
        normalized["rev"] = self._optional_int(
            detection, "rev", reasons, minimum=0
        )[0]
        normalized["classtype"] = self._optional_text(
            detection, "classtype", reasons
        )
        normalized["priority"] = self._optional_int(
            detection, "priority", reasons, minimum=0
        )[0]
        normalized["src_port"] = self._optional_port(detection, "src_port", reasons)
        normalized["dst_port"] = self._optional_port(detection, "dst_port", reasons)
        app = self._optional_text(
            detection, "application_protocol", reasons, upper=True
        )
        normalized["application_protocol"] = app
        normalized["flow_id"] = self._optional_text(detection, "flow_id", reasons)
        normalized["packet_id"] = self._optional_int(
            detection, "packet_id", reasons, minimum=0
        )[0]
        normalized["match_info"] = self._optional_match_info(detection, reasons)
        normalized["direction"] = _text(detection.get("direction"))

        return ValidationResult(
            "partial" if reasons else "ok", normalized, _dedupe(reasons)
        )

    # --- core helpers -----------------------------------------------------

    def _timestamp(self, event: dict[str, Any], reasons: list[str]) -> float:
        value = event.get("timestamp")
        if "timestamp" not in event or value is None:
            reasons.append("missing_field:timestamp")
            return 0.0
        if isinstance(value, bool):
            reasons.append("invalid_timestamp")
            return 0.0
        try:
            number = float(value)
        except (TypeError, ValueError):
            reasons.append("invalid_timestamp")
            return 0.0
        if not math.isfinite(number) or number < 0:
            reasons.append("invalid_timestamp")
            return 0.0
        return number

    def _sid(self, event: dict[str, Any], reasons: list[str]) -> int:
        if "sid" not in event or event.get("sid") is None:
            reasons.append("missing_field:sid")
            return 0
        value = _as_int(event.get("sid"))
        if value is None or value <= 0:
            reasons.append("invalid_sid")
            return 0
        return value

    def _msg(self, event: dict[str, Any], reasons: list[str]) -> str:
        value = event.get("msg")
        if "msg" not in event or value is None:
            reasons.append("missing_field:msg")
            return ""
        if not isinstance(value, str) or not value.strip():
            reasons.append("invalid_msg")
            return ""
        return value.strip()

    def _ip(
        self, event: dict[str, Any], name: str, reasons: list[str]
    ) -> str | None:
        value = event.get(name)
        if name not in event or value is None:
            reasons.append(f"missing_field:{name}")
            return None
        if not isinstance(value, str):
            reasons.append(f"invalid_ip:{name}")
            return None
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            reasons.append(f"invalid_ip:{name}")
            return None

    def _protocol(self, event: dict[str, Any], reasons: list[str]) -> str | None:
        value = event.get("protocol")
        if "protocol" not in event or value is None:
            reasons.append("missing_field:protocol")
            return None
        if not isinstance(value, str) or value.strip().upper() not in PROTOCOLS:
            reasons.append("invalid_protocol")
            return None
        return value.strip().upper()

    # --- optional helpers -------------------------------------------------

    def _optional_int(
        self,
        event: dict[str, Any],
        name: str,
        reasons: list[str],
        minimum: int = 0,
    ) -> tuple[int | None, str | None]:
        if name not in event:
            reasons.append(f"missing_field:{name}")
            return None, "missing"
        value = event.get(name)
        if value is None:
            return None, None
        number = _as_int(value)
        if number is None or number < minimum:
            reasons.append(f"invalid_field:{name}")
            return None, "invalid"
        return number, None

    def _optional_port(
        self, event: dict[str, Any], name: str, reasons: list[str]
    ) -> int | None:
        if name not in event:
            reasons.append(f"missing_field:{name}")
            return None
        value = event.get(name)
        if value is None:
            return None
        number = _as_int(value)
        if number is None or not 0 <= number <= 65535:
            reasons.append(f"invalid_field:{name}")
            return None
        return number

    def _optional_text(
        self,
        event: dict[str, Any],
        name: str,
        reasons: list[str],
        upper: bool = False,
    ) -> str | None:
        if name not in event:
            reasons.append(f"missing_field:{name}")
            return None
        value = event.get(name)
        if value is None:
            return None
        if not isinstance(value, str) or not value.strip():
            reasons.append(f"invalid_field:{name}")
            return None
        text = value.strip()
        return text.upper() if upper else text

    def _optional_match_info(
        self, event: dict[str, Any], reasons: list[str]
    ) -> dict[str, Any] | None:
        if "match_info" not in event:
            reasons.append("missing_field:match_info")
            return None
        value = event.get("match_info")
        if value is None:
            return None
        if not isinstance(value, dict):
            reasons.append("invalid_field:match_info")
            return None
        return value


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number) or number != int(number):
        return None
    return int(number)


def _text(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
