"""TC14 - text/JSON report output, consistency, and an empty range."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from report.formatters import format_json, format_text
from tests.bt4.conftest import build_report, case_dir

EMPTY_FROM = datetime(2030, 1, 1, tzinfo=timezone.utc).timestamp()
EMPTY_TO = datetime(2030, 1, 2, tzinfo=timezone.utc).timestamp()


def test_text_and_json_agree_with_repository():
    folder = case_dir("14")
    report = build_report(folder / "alerts.jsonl", top_n=5)
    text = format_text(report)
    payload = json.loads(format_json(report))

    assert payload["summary"] == {"total_alerts": 3, "total_count": 3}
    assert payload["severity"]["CRITICAL"] == {"alerts": 1, "events": 1}
    assert "Total alerts: 3 | Critical: 1 | High: 1 | Medium: 1 | Low: 0" in text
    assert "Total events: 3" in text
    assert "sid=5001" in text and "sid=5003" in text

    committed = json.loads((folder / "report.json").read_text("utf-8"))
    committed.pop("generated_from")
    payload.pop("generated_from")
    assert payload == committed
    assert text == (folder / "report.txt").read_text("utf-8")


def test_invariants_hold_for_text_and_json():
    report = build_report(case_dir("14") / "alerts.jsonl")
    total_alerts = report["summary"]["total_alerts"]
    total_count = report["summary"]["total_count"]
    assert sum(row["alerts"] for row in report["severity"].values()) == total_alerts
    assert sum(row["events"] for row in report["severity"].values()) == total_count
    assert sum(row["alerts"] for row in report["protocol"].values()) == total_alerts
    assert sum(row["alerts"] for row in report["timeline"]) == total_alerts
    assert sum(row["events"] for row in report["timeline"]) == total_count


def test_empty_range_is_a_valid_empty_report():
    folder = case_dir("14")
    report = build_report(
        folder / "alerts.jsonl",
        top_n=5,
        from_ts=EMPTY_FROM,
        to_ts=EMPTY_TO,
    )
    assert report["summary"] == {"total_alerts": 0, "total_count": 0}
    assert all(row == {"alerts": 0, "events": 0} for row in report["severity"].values())
    assert report["by_sid"] == [] and report["top_sid"] == []
    assert report["top_src_ip"] == [] and report["top_dst_ip"] == []
    assert report["timeline"] == []
    assert report["period"]["from"] == EMPTY_FROM
    assert report["period"]["to"] == EMPTY_TO

    text = format_text(report)
    assert "Total alerts: 0" in text
    assert "(no alerts)" in text

    empty = json.loads((folder / "report_empty.json").read_text("utf-8"))
    empty.pop("generated_from")
    payload = json.loads(format_json(report))
    payload.pop("generated_from")
    assert payload == empty
    assert text == (folder / "report_empty.txt").read_text("utf-8")
