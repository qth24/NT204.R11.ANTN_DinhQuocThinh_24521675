"""Render ReportData as human-readable text or machine-readable JSON.

Both functions read the same dict, so every number in the text can be checked
against the JSON and the repository (invariants in the README).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any


def format_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def format_text(report: dict[str, Any], top_n: int | None = None) -> str:
    summary = report["summary"]
    severity = report["severity"]
    lines = [
        "IDS SECURITY REPORT",
        f"Period: {_period(report['period'])}",
        (
            f"Total alerts: {summary['total_alerts']} | "
            f"Critical: {severity['CRITICAL']['alerts']} | "
            f"High: {severity['HIGH']['alerts']} | "
            f"Medium: {severity['MEDIUM']['alerts']} | "
            f"Low: {severity['LOW']['alerts']}"
        ),
        f"Total events: {summary['total_count']}",
        "",
        "Severity:",
    ]
    for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        row = severity[name]
        lines.append(f"  {name:<8}: {row['alerts']} alerts / {row['events']} events")

    lines += ["", "Top SID:"]
    lines += _sid_lines(report["top_sid"])
    lines += ["", "Classtype:"]
    lines += _class_lines(report["by_classtype"], top_n or _top_n(report))
    lines += ["", "Top source IP:"]
    lines += _ip_lines(report["top_src_ip"])
    lines += ["", "Top destination IP:"]
    lines += _ip_lines(report["top_dst_ip"])
    lines += ["", "Protocol:"]
    for name in sorted(report["protocol"]):
        row = report["protocol"][name]
        lines.append(f"  {name:<8}: {row['alerts']} alerts / {row['events']} events")
    lines += ["", "Application protocol:"]
    app = report["application_protocol"]
    if app:
        for name in sorted(app):
            row = app[name]
            lines.append(
                f"  {name:<8}: {row['alerts']} alerts / {row['events']} events"
            )
    else:
        lines.append("  (none)")
    lines += ["", f"Timeline ({_bucket_name(report)}):"]
    timeline = report["timeline"]
    if timeline:
        for row in timeline:
            lines.append(
                f"  {row['bucket']}: {row['alerts']} alerts / {row['events']} events"
            )
    else:
        lines.append("  (no alerts)")
    return "\n".join(lines) + "\n"


def _sid_lines(rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return ["  (none)"]
    return [
        (
            f"  {index}. sid={row['sid']} events={row['events']} "
            f"alerts={row['alerts']} - {row['msg']}"
        )
        for index, row in enumerate(rows, start=1)
    ]


def _class_lines(rows: list[dict[str, Any]], top_n: int) -> list[str]:
    if not rows:
        return ["  (none)"]
    return [
        (
            f"  {index}. {row['classtype']}: events={row['events']} "
            f"alerts={row['alerts']}"
        )
        for index, row in enumerate(rows[:top_n], start=1)
    ]


def _ip_lines(rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return ["  (none)"]
    return [
        (
            f"  {index}. {row['ip']}: events={row['events']} "
            f"alerts={row['alerts']}"
        )
        for index, row in enumerate(rows, start=1)
    ]


def _period(period: dict[str, Any]) -> str:
    start = _format_time(period.get("from"))
    end = _format_time(period.get("to"))
    return f"{start} -> {end} (UTC)"


def _format_time(timestamp: Any) -> str:
    if timestamp is None:
        return "unbounded"
    try:
        moment = datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return "unbounded"
    return moment.strftime("%Y-%m-%d %H:%M")


def _bucket_name(report: dict[str, Any]) -> str:
    timeline = report.get("timeline") or []
    if timeline:
        bucket = str(timeline[0]["bucket"])
        # "2026-11-15T10:00:00Z" -> minute vs hour can be inferred from :00:00
        if len(bucket) >= 17 and bucket[14:16] == "00":
            return "hour"
        return "minute"
    return "hour"


def _top_n(report: dict[str, Any]) -> int:
    return len(report.get("top_sid") or []) or 5
