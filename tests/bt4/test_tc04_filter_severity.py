"""TC04 - severity filter: below min_severity dropped, equal kept."""

from __future__ import annotations

from tests.bt4.conftest import committed, manager_for, run_ingest, sample


def test_below_threshold_is_filtered_equal_is_kept(tmp_path):
    run = run_ingest("04", tmp_path)
    assert [alert["sid"] for alert in run.alerts] == [1403, 1404]
    assert [alert["severity"] for alert in run.alerts] == ["HIGH", "CRITICAL"]

    manager, repository = manager_for(
        tmp_path / "direct", ["alert.filter.min_severity=HIGH"]
    )
    low = manager.process(sample(sid=1, priority=4))  # LOW < HIGH
    assert low.status == "filtered" and low.reasons == ["min_severity"]
    equal = manager.process(sample(sid=2, priority=2))  # HIGH == HIGH
    assert equal.status == "accepted"
    medium = manager.process(sample(sid=3, priority=3))  # MEDIUM < HIGH
    assert medium.status == "filtered"
    manager.flush()

    assert [alert.sid for alert in repository.query()] == [2]
    assert manager.stats.filtered == 2
    assert manager.stats.filtered_reasons["min_severity"] == 2


def test_committed_alerts_match_current_program(tmp_path):
    assert run_ingest("04", tmp_path).alerts == committed("04", "alerts.jsonl")
