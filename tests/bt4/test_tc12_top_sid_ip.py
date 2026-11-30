"""TC12 - Top-N SID / source / destination, ordering and tie-break."""

from __future__ import annotations

from alert.alert_model import Alert
from report.stats import build_statistics
from tests.bt4.conftest import case_dir, read_alerts


def test_top_n_uses_event_count_and_cuts_to_n():
    report = build_statistics(read_alerts(case_dir("12") / "alerts.jsonl"), top_n=2)
    assert [(row["sid"], row["events"]) for row in report["top_sid"]] == [
        (3101, 4),
        (3102, 3),
    ]
    assert [(row["ip"], row["events"]) for row in report["top_src_ip"]] == [
        ("10.0.0.5", 7),
        ("10.0.0.6", 2),
    ]
    assert [(row["ip"], row["events"]) for row in report["top_dst_ip"]] == [
        ("192.168.1.20", 6),
        ("192.168.1.21", 3),
    ]
    # by_sid keeps every row even though top_sid was cut to 2
    assert len(report["by_sid"]) == 4


def test_equal_counts_break_ties_by_key_ascending():
    alerts = [
        Alert(
            alert_id="A000010",
            status="ok",
            sid=10,
            severity="LOW",
            src_ip="10.0.0.10",
            dst_ip="192.168.1.10",
            first_seen=1,
            count=2,
        ),
        Alert(
            alert_id="A000011",
            status="ok",
            sid=2,
            severity="LOW",
            src_ip="10.0.0.2",
            dst_ip="192.168.1.2",
            first_seen=1,
            count=2,
        ),
        Alert(
            alert_id="A000012",
            status="ok",
            sid=7,
            severity="LOW",
            src_ip="10.0.0.7",
            dst_ip="192.168.1.7",
            first_seen=1,
            count=2,
        ),
    ]
    report = build_statistics(alerts, top_n=3)
    assert [row["sid"] for row in report["top_sid"]] == [2, 7, 10]
    # string keys compare lexicographically, as documented
    assert [row["ip"] for row in report["top_src_ip"]] == [
        "10.0.0.10",
        "10.0.0.2",
        "10.0.0.7",
    ]
