"""TC09 - repository round-trip, id continuation, corrupt line handling."""

from __future__ import annotations

import json

from alert.manager import AlertManager
from alert.repository import JsonlAlertRepository, SqliteAlertRepository
from config import load_config
from tests.bt4.conftest import (
    case_dir,
    manager_for,
    read_jsonl,
    read_jsonl_lenient,
    sample,
)


def test_jsonl_roundtrip_keeps_every_field(tmp_path):
    manager, repository = manager_for(tmp_path)
    manager.process(sample(sid=1, packet_id=1))
    manager.process(sample(sid=2, packet_id=2, src_ip="10.0.0.9"))
    manager.flush()
    repository.close()

    records = read_jsonl(tmp_path / "alerts.jsonl")
    assert len(records) == 2
    assert records[0]["alert_id"] == "A000001"
    assert records[1]["alert_id"] == "A000002"
    assert records[0]["packet_ids"] == [1]
    assert isinstance(records[0]["first_seen"], float)
    assert isinstance(records[0]["reasons"], list)
    assert isinstance(records[0]["match_summary"], dict)

    reopened = JsonlAlertRepository(str(tmp_path / "alerts.jsonl"))
    try:
        again = reopened.query()
        assert [alert.to_dict() for alert in again] == records
    finally:
        reopened.close()


def test_reopening_continues_alert_id_sequence(tmp_path):
    path = tmp_path / "alerts.jsonl"
    manager, repository = manager_for(tmp_path)
    manager.process(sample(sid=1))
    manager.process(sample(sid=2))
    manager.flush()
    repository.close()

    repository = JsonlAlertRepository(str(path))
    manager = AlertManager(load_config(None, []).alert, repository, None)
    assert manager._next_id == 3  # continued from the two stored alerts
    manager.process(sample(sid=3))
    closed = manager.flush()
    assert [alert.alert_id for alert in closed] == ["A000003"]
    repository.close()

    ids = [record["alert_id"] for record in read_jsonl(path)]
    assert ids == ["A000001", "A000002", "A000003"]
    assert len(set(ids)) == len(ids)


def test_corrupt_jsonl_line_is_skipped(tmp_path):
    manager, repository = manager_for(tmp_path)
    manager.process(sample(sid=1))
    manager.flush()
    repository.close()
    with open(tmp_path / "alerts.jsonl", "a", encoding="utf-8") as file:
        file.write("this is not json\n")

    repository = JsonlAlertRepository(str(tmp_path / "alerts.jsonl"))
    try:
        alerts = repository.query()
    finally:
        repository.close()
    assert len(alerts) == 1
    assert repository.warnings == 1


def test_sqlite_roundtrip_matches_jsonl(tmp_path):
    manager, repository = manager_for(tmp_path, sqlite=True)
    manager.process(sample(sid=1, packet_id=1))
    manager.process(sample(sid=2, packet_id=2, src_ip="10.0.0.9"))
    manager.flush()
    first = [alert.to_dict() for alert in repository.query()]
    repository.close()

    repository = SqliteAlertRepository(str(tmp_path / "alerts.db"))
    try:
        second = [alert.to_dict() for alert in repository.query()]
    finally:
        repository.close()
    assert first == second
    assert [alert["alert_id"] for alert in first] == ["A000001", "A000002"]


def test_second_ingest_run_appends_two_more_alerts(tmp_path):
    from tests.bt4.conftest import run_ingest

    run_ingest("09", tmp_path)
    run_ingest("09", tmp_path)
    records = read_jsonl(tmp_path / "alerts.jsonl")
    assert [record["alert_id"] for record in records] == [
        "A000001",
        "A000002",
        "A000003",
        "A000004",
    ]
    assert records == read_jsonl_lenient(case_dir("09") / "alerts.jsonl")
    assert len({record["alert_id"] for record in records}) == 4


def test_committed_query_and_show_files(tmp_path):
    from tests.bt4.conftest import run_ingest

    run_ingest("09", tmp_path)
    run_ingest("09", tmp_path)
    with open(tmp_path / "alerts.jsonl", "a", encoding="utf-8") as file:
        file.write("this is not json\n")
    repository = JsonlAlertRepository(str(tmp_path / "alerts.jsonl"))
    try:
        alerts = repository.query()
    finally:
        repository.close()
    assert [alert.alert_id for alert in alerts] == [
        "A000001",
        "A000003",
        "A000002",
        "A000004",
    ]
    show = json.loads((case_dir("09") / "show_A000003.json").read_text("utf-8"))
    assert show["alert_id"] == "A000003" and show["sid"] == 1901
    assert (case_dir("09") / "query_all.txt").read_text("utf-8").count("sid=") == 4
