"""Shared helpers for the BT4 test cases (tests/bt4/test_tcNN_*.py)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import alert.cli as alert_cli
from alert.alert_model import Alert, parse_timestamp
from alert.manager import AlertManager
from alert.repository import (
    JsonlAlertRepository,
    SqliteAlertRepository,
    open_repository_values,
)
from config import load_config
from report.generator import ReportGenerator
from tests.gen_detections_bt4 import BASE, detection

BT4_DIR = Path(__file__).resolve().parents[2] / "TEST" / "BT4"


def case_dir(case: str) -> Path:
    (folder,) = BT4_DIR.glob(f"tc_{case}_*")
    return folder


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line]


def read_jsonl_lenient(path: Path) -> list[dict[str, Any]]:
    """Like read_jsonl but silently skips corrupt lines (repository output)."""
    records = []
    for line in path.read_text("utf-8").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def read_alerts(path: Path) -> list[Alert]:
    return [Alert.from_dict(record) for record in read_jsonl(path)]


@dataclass
class CaseRun:
    folder: Path
    alerts: list[dict[str, Any]]


def run_ingest(
    case: str,
    tmp_path: Path,
    extra: list[str] | None = None,
    store_name: str = "alerts.jsonl",
) -> CaseRun:
    folder = case_dir(case)
    store = tmp_path / store_name
    code = alert_cli.main(
        [
            "ingest",
            "--input",
            str(folder / "detections.jsonl"),
            "--config",
            str(folder / "config.json"),
            "--store",
            str(store),
            "--no-console",
            *(extra or []),
        ]
    )
    assert code == 0
    return CaseRun(folder, read_jsonl(store))


def committed(case: str, name: str) -> list[dict[str, Any]]:
    return read_jsonl(case_dir(case) / name)


def manager_for(
    tmp_path: Path,
    overrides: list[str] | None = None,
    sqlite: bool = False,
) -> tuple[AlertManager, Any]:
    config = load_config(None, overrides or [])
    if sqlite:
        repository = SqliteAlertRepository(str(tmp_path / "alerts.db"))
    else:
        repository = JsonlAlertRepository(str(tmp_path / "alerts.jsonl"))
    return AlertManager(config.alert, repository, None), repository


def sample(**overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "timestamp": BASE,
        "sid": 9001,
        "msg": "sample",
        "priority": 1,
        "packet_id": 1,
    }
    values.update(overrides)
    return detection(**values)


def build_report(
    store: Path,
    top_n: int = 5,
    time_bucket: str = "hour",
    from_ts: float | str | None = None,
    to_ts: float | str | None = None,
) -> dict[str, Any]:
    repository = open_repository_values("jsonl", str(store))
    try:
        generator = ReportGenerator(repository, top_n, time_bucket)
        return generator.generate(
            parse_timestamp(from_ts) if from_ts is not None else None,
            parse_timestamp(to_ts) if to_ts is not None else None,
        )
    finally:
        repository.close()
