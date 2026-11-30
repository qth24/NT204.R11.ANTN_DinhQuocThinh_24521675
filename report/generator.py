"""Build ReportData from the Alert Repository (the only data source).

Input:  AlertRepository + optional [from_ts, to_ts] + top_n + time_bucket.
Output: a dict with the fixed JSON field names expected by the assignment.

The report never reads packets/detections and never mutates the repository.
When a bound is omitted, the period shown comes from the data itself
(min first_seen / max last_seen), so output stays deterministic.
"""

from __future__ import annotations

from typing import Any

from alert.alert_model import iso_utc, parse_timestamp
from alert.repository import AlertRepository
from report.stats import build_statistics


class ReportGenerator:
    def __init__(
        self,
        repository: AlertRepository,
        top_n: int = 5,
        time_bucket: str = "hour",
    ) -> None:
        self.repository = repository
        self.top_n = top_n
        self.time_bucket = time_bucket

    def generate(
        self,
        from_ts: float | str | None = None,
        to_ts: float | str | None = None,
    ) -> dict[str, Any]:
        start = parse_timestamp(from_ts)
        end = parse_timestamp(to_ts)
        alerts = self.repository.query(from_ts=start, to_ts=end)
        data = build_statistics(alerts, self.top_n, self.time_bucket)

        if start is None and alerts:
            start = min(alert.first_seen for alert in alerts)
        if end is None and alerts:
            end = max(alert.last_seen for alert in alerts)

        report: dict[str, Any] = {
            "period": {
                "from": start,
                "to": end,
                "from_iso": iso_utc(start, compact=True) if start is not None else None,
                "to_iso": iso_utc(end, compact=True) if end is not None else None,
            }
        }
        report.update(data)
        report["generated_from"] = {
            "storage_type": self.repository.storage_type,
            "storage_path": self.repository.path,
        }
        return report
