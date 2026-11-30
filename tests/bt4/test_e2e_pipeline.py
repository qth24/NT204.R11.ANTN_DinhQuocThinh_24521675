"""End-to-end (not one of the 14): PCAP -> detections -> alerts -> report."""

from __future__ import annotations

import json
from pathlib import Path

import main as cli
import report.cli as report_cli
from tests.bt4.conftest import read_jsonl

CASE14 = (
    Path(__file__).resolve().parents[2] / "TEST" / "BT3" / "case_14_detection_event"
)


def test_pcap_alerts_report(tmp_path):
    store = tmp_path / "alerts.jsonl"
    code = cli.main(
        [
            "--pcap",
            str(CASE14 / "input.pcap"),
            "--rules",
            str(CASE14),
            "-o",
            str(tmp_path / "events.jsonl"),
            "--flow-output",
            str(tmp_path / "flows.jsonl"),
            "--detection-output",
            str(tmp_path / "detections.jsonl"),
            "--alert-store",
            str(store),
            "--no-alert-console",
        ]
    )
    assert code == 0
    alerts = read_jsonl(store)
    assert [alert["sid"] for alert in alerts] == [1401, 1402]
    assert [alert["severity"] for alert in alerts] == ["CRITICAL", "MEDIUM"]

    code = report_cli.main(
        [
            "--store",
            str(store),
            "--top-n",
            "5",
            "--report-output",
            str(tmp_path / "report.txt"),
            "--report-json",
            str(tmp_path / "report.json"),
        ]
    )
    assert code == 0
    report = json.loads((tmp_path / "report.json").read_text("utf-8"))
    assert report["summary"] == {"total_alerts": 2, "total_count": 2}
    assert report["severity"]["CRITICAL"] == {"alerts": 1, "events": 1}
    assert report["severity"]["MEDIUM"] == {"alerts": 1, "events": 1}


def test_no_alert_keeps_bt3_behaviour(tmp_path):
    store = tmp_path / "alerts.jsonl"
    code = cli.main(
        [
            "--pcap",
            str(CASE14 / "input.pcap"),
            "--rules",
            str(CASE14),
            "-o",
            str(tmp_path / "events.jsonl"),
            "--flow-output",
            str(tmp_path / "flows.jsonl"),
            "--detection-output",
            str(tmp_path / "detections.jsonl"),
            "--alert-store",
            str(store),
            "--no-alert",
        ]
    )
    assert code == 0
    assert not store.exists()
    detections = read_jsonl(tmp_path / "detections.jsonl")
    assert [item["sid"] for item in detections] == [1401, 1402]
