"""TC07 - repeated events inside the window become one alert (inclusive)."""

from __future__ import annotations

from tests.bt4.conftest import BASE, committed, run_ingest


def test_repeated_events_aggregate_with_boundary_inclusive(tmp_path):
    run = run_ingest("07", tmp_path)
    assert len(run.alerts) == 1
    alert = run.alerts[0]
    assert alert["count"] == 4
    assert alert["first_seen"] == BASE
    assert alert["last_seen"] == BASE + 60  # exactly window -> still inside
    assert alert["packet_ids"] == [1, 2, 3, 4]
    assert alert["flow_ids"] == [
        "TCP-1701-1",
        "TCP-1701-2",
        "TCP-1701-3",
        "TCP-1701-4",
    ]


def test_committed_alerts_match_current_program(tmp_path):
    assert run_ingest("07", tmp_path).alerts == committed("07", "alerts.jsonl")
