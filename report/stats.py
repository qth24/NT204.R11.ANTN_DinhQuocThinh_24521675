"""Pure statistics over a list of Alerts (no repository, easy to unit test).

Input:  ``list[Alert]`` already selected by the Report time range.
Output: the ReportData dict (except ``period``/``generated_from`` added by
        the generator) with the fixed JSON field names used by both outputs.

Ranking rule: Top-N is ordered by total event ``count`` descending, then by
the key ascending. Severity/protocol distributions always contain every level
(0 included) so the invariants in the README are easy to assert.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from alert.alert_model import Alert, Severity, iso_utc

SEVERITY_LEVELS = tuple(name for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
PROTOCOLS = ("TCP", "UDP")


def build_statistics(
    alerts: list[Alert], top_n: int = 5, time_bucket: str = "hour"
) -> dict[str, Any]:
    ordered = sorted(alerts, key=lambda a: (a.first_seen, a.alert_id))
    total_alerts = len(ordered)
    total_count = sum(alert.count for alert in ordered)

    severity = {
        name: {"alerts": 0, "events": 0} for name in SEVERITY_LEVELS
    }
    by_sid: dict[int, dict[str, Any]] = {}
    by_classtype: dict[str, dict[str, Any]] = {}
    by_src: dict[str, dict[str, int]] = defaultdict(
        lambda: {"alerts": 0, "events": 0}
    )
    by_dst: dict[str, dict[str, int]] = defaultdict(
        lambda: {"alerts": 0, "events": 0}
    )
    protocol = {name: {"alerts": 0, "events": 0} for name in PROTOCOLS}
    application: dict[str, dict[str, int]] = defaultdict(
        lambda: {"alerts": 0, "events": 0}
    )
    timeline: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"alerts": 0, "events": 0}
    )

    for alert in ordered:
        level = _severity_name(alert.severity)
        severity[level]["alerts"] += 1
        severity[level]["events"] += alert.count

        sid_row = by_sid.setdefault(
            alert.sid, {"sid": alert.sid, "msg": alert.msg, "alerts": 0, "events": 0}
        )
        sid_row["alerts"] += 1
        sid_row["events"] += alert.count

        class_name = alert.classtype or "unclassified"
        class_row = by_classtype.setdefault(
            class_name, {"classtype": class_name, "alerts": 0, "events": 0}
        )
        class_row["alerts"] += 1
        class_row["events"] += alert.count

        for table, key in ((by_src, alert.src_ip), (by_dst, alert.dst_ip)):
            table[key]["alerts"] += 1
            table[key]["events"] += alert.count

        transport = alert.protocol.upper()
        if transport not in protocol:
            protocol[transport] = {"alerts": 0, "events": 0}
        protocol[transport]["alerts"] += 1
        protocol[transport]["events"] += alert.count

        app = alert.application_protocol.upper() if alert.application_protocol else "none"
        application[app]["alerts"] += 1
        application[app]["events"] += alert.count

        bucket = _bucket(alert.first_seen, time_bucket)
        timeline[bucket]["alerts"] += 1
        timeline[bucket]["events"] += alert.count

    sid_rows = _sorted_rows(by_sid.values(), "sid")
    class_rows = _sorted_rows(by_classtype.values(), "classtype")
    src_rows = _sorted_rows(
        ({"ip": ip, **row} for ip, row in by_src.items()), "ip"
    )
    dst_rows = _sorted_rows(
        ({"ip": ip, **row} for ip, row in by_dst.items()), "ip"
    )
    app_rows = _sorted_rows(
        ({"application_protocol": name, **row} for name, row in application.items()),
        "application_protocol",
    )

    return {
        "summary": {"total_alerts": total_alerts, "total_count": total_count},
        "severity": severity,
        "by_sid": sid_rows,
        "by_classtype": class_rows,
        "top_sid": sid_rows[:top_n],
        "top_src_ip": src_rows[:top_n],
        "top_dst_ip": dst_rows[:top_n],
        "protocol": protocol,
        "application_protocol": {
            row["application_protocol"]: {
                "alerts": row["alerts"],
                "events": row["events"],
            }
            for row in app_rows
        },
        "timeline": [
            {"bucket": bucket, **timeline[bucket]} for bucket in sorted(timeline)
        ],
    }


def _severity_name(value: str) -> str:
    try:
        return str(Severity.parse(value))
    except ValueError:
        return "MEDIUM"


def _sorted_rows(rows: Any, key_name: str) -> list[dict[str, Any]]:
    """Sort by events desc then key asc (the documented tie-break)."""
    return sorted(
        rows,
        key=lambda row: (-int(row["events"]), row[key_name]),
    )


def _bucket(timestamp: float, time_bucket: str) -> str:
    moment = datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
    if time_bucket == "minute":
        moment = moment.replace(second=0, microsecond=0)
    else:
        moment = moment.replace(minute=0, second=0, microsecond=0)
    return iso_utc(moment.timestamp(), compact=True)
