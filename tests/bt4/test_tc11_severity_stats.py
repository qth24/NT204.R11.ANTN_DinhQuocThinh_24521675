"""TC11 - severity statistics (alerts and events) with all four levels."""

from __future__ import annotations

import json

from report.stats import build_statistics
from tests.bt4.conftest import case_dir, read_alerts


def test_severity_distribution_and_totals():
    report = build_statistics(read_alerts(case_dir("11") / "alerts.jsonl"))
    assert report["summary"] == {"total_alerts": 4, "total_count": 7}
    assert report["severity"] == {
        "CRITICAL": {"alerts": 1, "events": 3},
        "HIGH": {"alerts": 1, "events": 2},
        "MEDIUM": {"alerts": 1, "events": 1},
        "LOW": {"alerts": 1, "events": 1},
    }
    assert set(report["severity"]) == {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


def test_committed_report_uses_same_numbers():
    folder = case_dir("11")
    committed = json.loads((folder / "report.json").read_text("utf-8"))
    report = build_statistics(read_alerts(folder / "alerts.jsonl"))
    assert committed["summary"] == report["summary"]
    assert committed["severity"] == report["severity"]
    assert committed["period"]["from"] == 1794736800.0
    assert committed["period"]["to"] == 1794736860.0


def test_severity_invariants():
    report = build_statistics(read_alerts(case_dir("11") / "alerts.jsonl"))
    assert (
        sum(row["alerts"] for row in report["severity"].values())
        == report["summary"]["total_alerts"]
    )
    assert (
        sum(row["events"] for row in report["severity"].values())
        == report["summary"]["total_count"]
    )
    assert (
        sum(row["alerts"] for row in report["protocol"].values())
        == report["summary"]["total_alerts"]
    )
    assert (
        sum(row["alerts"] for row in report["timeline"])
        == report["summary"]["total_alerts"]
    )
