"""TC05 - SID suppression/include lists; suppress wins over include."""

from __future__ import annotations

from tests.bt4.conftest import committed, manager_for, run_ingest, sample


def test_suppressed_sid_is_not_stored(tmp_path):
    run = run_ingest("05", tmp_path)
    assert [alert["sid"] for alert in run.alerts] == [1502, 1503]
    assert 1501 not in {alert["sid"] for alert in run.alerts}


def test_suppress_wins_over_include_and_include_restricts(tmp_path):
    manager, repository = manager_for(
        tmp_path,
        [
            "alert.filter.suppress_sids=1234",
            "alert.filter.include_sids=1234,5678",
        ],
    )
    suppressed = manager.process(sample(sid=1234))
    assert suppressed.status == "filtered"
    assert suppressed.reasons == ["suppressed_sid"]

    kept = manager.process(sample(sid=5678))
    assert kept.status == "accepted"

    not_included = manager.process(sample(sid=9999))
    assert not_included.status == "filtered"
    assert not_included.reasons == ["not_included_sid"]

    manager.flush()
    assert [alert.sid for alert in repository.query()] == [5678]
    assert manager.stats.filtered_reasons["suppressed_sid"] == 1
    assert manager.stats.filtered_reasons["not_included_sid"] == 1


def test_committed_alerts_match_current_program(tmp_path):
    assert run_ingest("05", tmp_path).alerts == committed("05", "alerts.jsonl")
