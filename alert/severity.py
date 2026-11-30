"""Priority -> Severity mapping: the single source of that logic.

Input:  Snort ``priority`` (int or None) from the Detection Event.
Output: ``Severity`` + reasons (``severity_defaulted`` when unmapped).

The mapping comes from ``alert.severity_map`` in the config. Snort uses a
lower number for a more severe rule, so 1 = CRITICAL ... 4 = LOW. A missing
priority or one outside the map falls back to ``alert.default_severity``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from alert.alert_model import Severity


class SeverityMapper:
    def __init__(
        self,
        severity_map: Mapping[int, str] | None = None,
        default_severity: str = "MEDIUM",
    ) -> None:
        source = severity_map or {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
        self.mapping: dict[int, Severity] = {
            int(priority): Severity.parse(name)
            for priority, name in source.items()
        }
        self.default = Severity.parse(default_severity)

    def map(self, priority: Any) -> tuple[Severity, list[str]]:
        """Return the severity and a ``severity_defaulted`` reason if unmapped."""
        number = _as_priority(priority)
        if number is not None and number in self.mapping:
            return self.mapping[number], []
        return self.default, ["severity_defaulted"]


def _as_priority(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None
