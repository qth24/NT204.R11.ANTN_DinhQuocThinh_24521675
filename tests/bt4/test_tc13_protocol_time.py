"""TC13 - transport/application protocol and UTC time buckets (boundary)."""

from __future__ import annotations

from report.stats import build_statistics
from tests.bt4.conftest import case_dir, read_alerts


def test_protocol_and_hour_buckets():
    alerts = read_alerts(case_dir("13") / "alerts.jsonl")
    report = build_statistics(alerts, top_n=5, time_bucket="hour")
    assert report["protocol"] == {
        "TCP": {"alerts": 2, "events": 3},
        "UDP": {"alerts": 2, "events": 2},
    }
    assert report["application_protocol"] == {
        "HTTP": {"alerts": 1, "events": 2},
        "DNS": {"alerts": 1, "events": 1},
        "none": {"alerts": 2, "events": 2},
    }
    assert report["timeline"] == [
        {"bucket": "2026-11-15T10:00:00Z", "alerts": 2, "events": 3},
        {"bucket": "2026-11-15T11:00:00Z", "alerts": 2, "events": 2},
    ]


def test_minute_buckets_split_at_the_hour_boundary():
    report = build_statistics(
        read_alerts(case_dir("13") / "alerts.jsonl"),
        top_n=5,
        time_bucket="minute",
    )
    assert report["timeline"] == [
        {"bucket": "2026-11-15T10:59:00Z", "alerts": 2, "events": 3},
        {"bucket": "2026-11-15T11:00:00Z", "alerts": 2, "events": 2},
    ]


def test_consistency_invariants():
    report = build_statistics(read_alerts(case_dir("13") / "alerts.jsonl"))
    total_alerts = report["summary"]["total_alerts"]
    total_count = report["summary"]["total_count"]
    assert sum(row["alerts"] for row in report["protocol"].values()) == total_alerts
    assert sum(row["events"] for row in report["protocol"].values()) == total_count
    assert sum(row["alerts"] for row in report["timeline"]) == total_alerts
    assert sum(row["events"] for row in report["timeline"]) == total_count
    assert sum(row["alerts"] for row in report["application_protocol"].values()) == (
        total_alerts
    )
