"""TC02 - priority -> severity mapping, config change and default fallback."""

from __future__ import annotations

from tests.bt4.conftest import (
    committed,
    manager_for,
    run_ingest,
    sample,
)


def test_each_priority_maps_to_expected_severity(tmp_path):
    run = run_ingest("02", tmp_path)
    got = [(alert["priority"], alert["severity"]) for alert in run.alerts]
    assert got == [
        (1, "CRITICAL"),
        (2, "HIGH"),
        (3, "MEDIUM"),
        (4, "LOW"),
        (None, "MEDIUM"),
        (9, "MEDIUM"),
    ]
    assert run.alerts[4]["reasons"] == ["severity_defaulted"]
    assert run.alerts[5]["reasons"] == ["severity_defaulted"]


def test_changing_config_changes_mapping(tmp_path):
    manager, repository = manager_for(
        tmp_path,
        ["alert.severity_map=1=HIGH,2=CRITICAL,3=LOW,4=MEDIUM"],
    )
    assert manager.process(sample(priority=1)).status == "accepted"
    manager.flush()
    alert = repository.query()[0]
    assert alert.severity == "HIGH"


def test_missing_priority_uses_default_and_still_valid(tmp_path):
    manager, repository = manager_for(tmp_path, ["alert.default_severity=LOW"])
    result = manager.process(sample(priority=None))
    assert result.status == "accepted"
    assert "severity_defaulted" in result.reasons
    manager.flush()
    (alert,) = repository.query()
    assert alert.severity == "LOW"
    assert alert.status == "ok"  # defaulted severity is not a partial alert


def test_committed_alerts_match_current_program(tmp_path):
    assert run_ingest("02", tmp_path).alerts == committed("02", "alerts.jsonl")
