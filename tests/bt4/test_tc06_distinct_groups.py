"""TC06 - different SID / source / destination -> independent groups."""

from __future__ import annotations

from tests.bt4.conftest import committed, run_ingest


def test_distinct_keys_are_separate_groups(tmp_path):
    run = run_ingest("06", tmp_path)
    assert len(run.alerts) == 3
    keys = {(a["sid"], a["src_ip"], a["dst_ip"]) for a in run.alerts}
    assert keys == {
        (1601, "10.0.0.5", "192.168.1.20"),
        (1602, "10.0.0.5", "192.168.1.20"),
        (1601, "10.0.0.3", "192.168.1.20"),
    }
    assert all(alert["count"] == 1 for alert in run.alerts)
    assert len({alert["alert_id"] for alert in run.alerts}) == 3


def test_committed_alerts_match_current_program(tmp_path):
    assert run_ingest("06", tmp_path).alerts == committed("06", "alerts.jsonl")
