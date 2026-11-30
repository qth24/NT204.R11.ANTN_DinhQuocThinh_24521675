"""TC10 - query by time range (inclusive), severity, SID and AND combination."""

from __future__ import annotations

import re

from alert.repository import open_repository_values
from tests.bt4.conftest import BASE, case_dir, committed, run_ingest

ID_RE = re.compile(r"A\d{6}")


def _ids(path) -> list[str]:
    return ID_RE.findall(path.read_text("utf-8"))


def test_query_filters_and_inclusive_boundaries(tmp_path):
    run = run_ingest("10", tmp_path)
    assert [alert["alert_id"] for alert in run.alerts] == [
        "A000001",
        "A000002",
        "A000003",
        "A000004",
    ]

    repository = open_repository_values("jsonl", str(tmp_path / "alerts.jsonl"))
    try:
        assert [
            a.alert_id for a in repository.query(from_ts=BASE, to_ts=BASE + 100)
        ] == ["A000001", "A000002"]
        # both ends inclusive
        assert [
            a.alert_id for a in repository.query(from_ts=BASE + 100, to_ts=BASE + 100)
        ] == ["A000002"]
        assert [a.alert_id for a in repository.query(severity="CRITICAL")] == [
            "A000001",
            "A000003",
        ]
        assert [a.alert_id for a in repository.query(sid=2002)] == ["A000002"]
        assert repository.query(src_ip="10.0.0.99") == []
        # AND combination: time range + severity
        assert [
            a.alert_id
            for a in repository.query(from_ts=BASE, to_ts=BASE + 100, severity="LOW")
        ] == ["A000002"]
        assert repository.count(severity=["CRITICAL", "LOW"]) == 3
    finally:
        repository.close()


def test_committed_query_files(tmp_path):
    run_ingest("10", tmp_path)
    folder = case_dir("10")
    assert _ids(folder / "query_time.txt") == ["A000001", "A000002"]
    assert _ids(folder / "query_critical.txt") == ["A000001", "A000003"]
    assert _ids(folder / "query_sid.txt") == ["A000002"]
    assert _ids(folder / "query_none.txt") == []


def test_committed_alerts_match_current_program(tmp_path):
    assert run_ingest("10", tmp_path).alerts == committed("10", "alerts.jsonl")
