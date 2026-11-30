"""TC08 - an event past the window closes the group and opens a new one."""

from __future__ import annotations

from tests.bt4.conftest import BASE, committed, run_ingest


def test_next_window_creates_new_alert_and_keeps_old_values(tmp_path):
    run = run_ingest("08", tmp_path)
    assert len(run.alerts) == 2
    old, new = run.alerts
    assert (old["count"], old["first_seen"], old["last_seen"]) == (
        2,
        BASE,
        BASE + 60,
    )
    assert old["packet_ids"] == [1, 2]
    assert (new["count"], new["first_seen"], new["last_seen"]) == (
        1,
        BASE + 120.1,
        BASE + 120.1,
    )
    assert new["packet_ids"] == [3]
    assert old["alert_id"] != new["alert_id"]


def test_committed_alerts_match_current_program(tmp_path):
    assert run_ingest("08", tmp_path).alerts == committed("08", "alerts.jsonl")
