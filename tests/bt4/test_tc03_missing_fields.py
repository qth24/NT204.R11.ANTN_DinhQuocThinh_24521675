"""TC03 - missing core/optional fields; None/non-dict never crash the run."""

from __future__ import annotations

from tests.bt4.conftest import committed, manager_for, run_ingest, sample


def test_core_missing_is_rejected_optional_missing_is_partial(tmp_path):
    manager, repository = manager_for(tmp_path)

    assert manager.process(sample()).status == "accepted"

    partial = sample(sid=9002, packet_id=2)
    partial.pop("classtype")
    result = manager.process(partial)
    assert result.status == "partial"
    assert "missing_field:classtype" in result.reasons

    bad = sample(sid=9003, packet_id=3)
    bad.pop("sid")
    result = manager.process(bad)
    assert result.status == "rejected"
    assert result.reasons == ["missing_field:sid"]

    bad_ip = sample(sid=9004, packet_id=4)
    bad_ip["src_ip"] = "not-an-ip"
    result = manager.process(bad_ip)
    assert result.status == "rejected"
    assert "invalid_ip:src_ip" in result.reasons

    for value in (None, ["not", "a", "dict"], 42):
        result = manager.process(value)
        assert result.status == "rejected"
        assert result.reasons == ["invalid_event_type"]

    # A bad event does not stop the following ones.
    assert manager.process(sample(sid=9005, packet_id=5)).status == "accepted"
    manager.flush()

    alerts = repository.query()
    assert [alert.sid for alert in alerts] == [9001, 9002, 9005]
    assert alerts[1].status == "partial"
    assert "missing_field:classtype" in alerts[1].reasons
    assert manager.stats.rejected == 5
    assert manager.stats.rejected_reasons["invalid_event_type"] == 3


def test_ingest_case_keeps_processing_after_bad_lines(tmp_path):
    run = run_ingest("03", tmp_path)
    assert [alert["sid"] for alert in run.alerts] == [1301, 1302]
    assert run.alerts[1]["status"] == "partial"
    assert "missing_field:classtype" in run.alerts[1]["reasons"]


def test_committed_alerts_match_current_program(tmp_path):
    assert run_ingest("03", tmp_path).alerts == committed("03", "alerts.jsonl")
