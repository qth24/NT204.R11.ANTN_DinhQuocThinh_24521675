"""TC01 - a valid Detection Event becomes an Alert with every required field."""

from __future__ import annotations

import re

from tests.bt4.conftest import committed, run_ingest

REQUIRED = {
    "alert_id",
    "status",
    "reasons",
    "sid",
    "rev",
    "msg",
    "classtype",
    "priority",
    "severity",
    "protocol",
    "application_protocol",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "flow_id",
    "first_seen",
    "last_seen",
    "first_seen_iso",
    "last_seen_iso",
    "count",
    "packet_ids",
    "flow_ids",
    "match_summary",
}


def test_valid_event_has_all_fields(tmp_path):
    run = run_ingest("01", tmp_path)
    assert len(run.alerts) == 2
    for alert in run.alerts:
        assert REQUIRED <= set(alert)
        assert re.fullmatch(r"A\d{6}", alert["alert_id"])
        assert alert["status"] == "ok"
        assert alert["count"] == 1
        assert alert["first_seen"] == alert["last_seen"]
        assert alert["packet_ids"] == [alert["packet_ids"][0]]
        assert alert["match_summary"]["contents"] == []


def test_two_alerts_have_different_ids_and_values(tmp_path):
    run = run_ingest("01", tmp_path)
    first, second = run.alerts
    assert first["alert_id"] != second["alert_id"]
    assert (first["sid"], first["severity"]) == (10001, "CRITICAL")
    assert (second["sid"], second["severity"]) == (10002, "HIGH")
    assert first["src_ip"] == "10.0.0.5" and second["src_ip"] == "10.0.0.6"
    assert first["protocol"] == "TCP" and second["protocol"] == "UDP"
    assert first["application_protocol"] == "HTTP"
    assert second["application_protocol"] == "DNS"
    assert first["first_seen_iso"].endswith("+00:00")


def test_committed_alerts_match_current_program(tmp_path):
    assert run_ingest("01", tmp_path).alerts == committed("01", "alerts.jsonl")
