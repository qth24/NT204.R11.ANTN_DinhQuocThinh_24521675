"""Generate the deterministic Detection Event inputs for the BT4 test cases.

Usage (from the repo root):
    python tests/gen_detections_bt4.py                # all TEST/BT4/tc_* cases
    python tests/gen_detections_bt4.py 01 07          # only those cases

Timestamps are fixed around 2026-11-15T10:00:00Z (never ``time.time()``), so
regenerating the files gives byte-identical input and reproducible outputs.
Each case folder gets ``detections.jsonl`` and ``config.json``.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE = datetime(2026, 11, 15, 10, 0, 0, tzinfo=timezone.utc).timestamp()


def iso_utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


CASE_NAMES = {
    "01": "valid_event",
    "02": "severity_mapping",
    "03": "missing_fields",
    "04": "filter_severity",
    "05": "filter_sid",
    "06": "distinct_groups",
    "07": "window_inside",
    "08": "window_outside",
    "09": "repository",
    "10": "query",
    "11": "severity_stats",
    "12": "top_sid_ip",
    "13": "protocol_time",
    "14": "report_output",
}

CASE_CONFIGS: dict[str, dict[str, Any]] = {
    "01": {},
    "02": {},
    "03": {},
    "04": {"alert": {"filter": {"min_severity": "HIGH"}}},
    "05": {"alert": {"filter": {"suppress_sids": [1501]}}},
    "06": {},
    "07": {"alert": {"aggregation": {"window_seconds": 60}}},
    "08": {"alert": {"aggregation": {"window_seconds": 60}}},
    "09": {},
    "10": {},
    "11": {},
    "12": {"report": {"top_n": 2}},
    "13": {"report": {"time_bucket": "hour"}},
    "14": {},
}


def t(offset: float) -> float:
    return BASE + offset


def detection(
    timestamp: float,
    *,
    sid: int,
    msg: str = "Test alert",
    priority: int | None = 2,
    classtype: str | None = "misc-activity",
    src_ip: str = "10.0.0.5",
    src_port: int | None = 50000,
    dst_ip: str = "192.168.1.20",
    dst_port: int | None = 80,
    protocol: str = "TCP",
    application_protocol: str | None = "HTTP",
    packet_id: int = 1,
) -> dict[str, Any]:
    flow_id = f"{protocol.upper()}-{sid}-{packet_id}"
    return {
        "timestamp": timestamp,
        "timestamp_iso": iso_utc(timestamp),
        "sid": sid,
        "rev": 1,
        "msg": msg,
        "classtype": classtype,
        "priority": priority,
        "action": "alert",
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol.upper(),
        "application_protocol": application_protocol,
        "flow_id": flow_id,
        "direction": "forward",
        "packet_id": packet_id,
        "match_info": {
            "contents": [],
            "flow": None,
            "flags": None,
            "dsize": None,
        },
    }


def case_01() -> list[Any]:
    return [
        detection(
            t(0),
            sid=10001,
            msg="SQLi attempt",
            priority=1,
            classtype="web-application-attack",
            packet_id=1,
        ),
        detection(
            t(5),
            sid=10002,
            msg="DNS query",
            priority=2,
            classtype="misc-activity",
            protocol="UDP",
            application_protocol="DNS",
            src_ip="10.0.0.6",
            src_port=53000,
            dst_ip="192.168.1.1",
            dst_port=53,
            packet_id=2,
        ),
    ]


def case_02() -> list[Any]:
    events = []
    for index, priority in enumerate((1, 2, 3, 4, None, 9), start=1):
        events.append(
            detection(
                t(index * 5),
                sid=1100 + index,
                msg=f"priority-{priority}",
                priority=priority,
                packet_id=index,
            )
        )
    return events


def case_03() -> list[Any]:
    valid = detection(t(0), sid=1301, msg="valid", packet_id=1)
    partial = detection(t(5), sid=1302, msg="partial", packet_id=2)
    partial.pop("classtype")
    rejected_sid = detection(t(10), sid=1303, msg="missing sid", packet_id=3)
    rejected_sid.pop("sid")
    rejected_ip = detection(t(15), sid=1304, msg="bad ip", packet_id=4)
    rejected_ip["src_ip"] = "not-an-ip"
    return [valid, partial, rejected_sid, rejected_ip, None, ["not", "an", "event"]]


def case_04() -> list[Any]:
    return [
        detection(t(0), sid=1401, msg="low", priority=4, packet_id=1),
        detection(t(10), sid=1402, msg="medium", priority=3, packet_id=2),
        detection(t(20), sid=1403, msg="high", priority=2, packet_id=3),
        detection(t(30), sid=1404, msg="critical", priority=1, packet_id=4),
    ]


def case_05() -> list[Any]:
    return [
        detection(t(0), sid=1501, msg="suppressed", priority=1, packet_id=1),
        detection(t(5), sid=1502, msg="kept one", priority=1, packet_id=2),
        detection(t(10), sid=1503, msg="kept two", priority=1, packet_id=3),
    ]


def case_06() -> list[Any]:
    return [
        detection(t(0), sid=1601, msg="sid A", priority=1, packet_id=1),
        detection(t(0), sid=1602, msg="sid B", priority=1, packet_id=2),
        detection(
            t(0), sid=1601, msg="src C", priority=1, src_ip="10.0.0.3", packet_id=3
        ),
    ]


def case_07() -> list[Any]:
    return [
        detection(t(0), sid=1701, msg="repeat", priority=1, packet_id=1),
        detection(t(10), sid=1701, msg="repeat", priority=1, packet_id=2),
        detection(t(30), sid=1701, msg="repeat", priority=1, packet_id=3),
        detection(t(60), sid=1701, msg="repeat", priority=1, packet_id=4),
    ]


def case_08() -> list[Any]:
    return [
        detection(t(0), sid=1801, msg="outside", priority=1, packet_id=1),
        detection(t(60), sid=1801, msg="outside", priority=1, packet_id=2),
        detection(t(120.1), sid=1801, msg="outside", priority=1, packet_id=3),
    ]


def case_09() -> list[Any]:
    return [
        detection(t(0), sid=1901, msg="repo one", priority=1, packet_id=1),
        detection(
            t(5),
            sid=1902,
            msg="repo two",
            priority=2,
            src_ip="10.0.0.9",
            dst_ip="10.0.0.10",
            packet_id=2,
        ),
    ]


def case_10() -> list[Any]:
    return [
        detection(
            t(0),
            sid=2001,
            msg="query critical",
            priority=1,
            src_ip="10.0.0.5",
            dst_ip="192.168.1.20",
            packet_id=1,
        ),
        detection(
            t(100),
            sid=2002,
            msg="query low",
            priority=4,
            src_ip="10.0.0.6",
            dst_ip="192.168.1.21",
            packet_id=2,
        ),
        detection(
            t(200),
            sid=2001,
            msg="query critical",
            priority=1,
            src_ip="10.0.0.5",
            dst_ip="192.168.1.22",
            packet_id=3,
        ),
        detection(
            t(300),
            sid=2003,
            msg="query medium",
            priority=3,
            src_ip="10.0.0.7",
            dst_ip="192.168.1.23",
            packet_id=4,
        ),
    ]


def case_11() -> list[Any]:
    return [
        detection(
            t(0),
            sid=3001,
            msg="critical repeated",
            priority=1,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            packet_id=1,
        ),
        detection(
            t(10),
            sid=3001,
            msg="critical repeated",
            priority=1,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            packet_id=2,
        ),
        detection(
            t(20),
            sid=3001,
            msg="critical repeated",
            priority=1,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            packet_id=3,
        ),
        detection(
            t(30),
            sid=3002,
            msg="high repeated",
            priority=2,
            src_ip="10.0.0.3",
            dst_ip="10.0.0.4",
            packet_id=4,
        ),
        detection(
            t(40),
            sid=3002,
            msg="high repeated",
            priority=2,
            src_ip="10.0.0.3",
            dst_ip="10.0.0.4",
            packet_id=5,
        ),
        detection(
            t(50),
            sid=3003,
            msg="medium once",
            priority=3,
            src_ip="10.0.0.5",
            dst_ip="10.0.0.6",
            packet_id=6,
        ),
        detection(
            t(60),
            sid=3004,
            msg="low once",
            priority=4,
            src_ip="10.0.0.7",
            dst_ip="10.0.0.8",
            packet_id=7,
        ),
    ]


def case_12() -> list[Any]:
    events = []
    packet = 1
    for offset in (0, 5, 10, 15):
        events.append(
            detection(
                t(offset),
                sid=3101,
                msg="top sid",
                priority=1,
                src_ip="10.0.0.5",
                dst_ip="192.168.1.20",
                packet_id=packet,
            )
        )
        packet += 1
    for offset in (20, 25, 30):
        events.append(
            detection(
                t(offset),
                sid=3102,
                msg="second sid",
                priority=2,
                src_ip="10.0.0.5",
                dst_ip="192.168.1.21",
                packet_id=packet,
            )
        )
        packet += 1
    for offset in (35, 40):
        events.append(
            detection(
                t(offset),
                sid=3103,
                msg="third sid",
                priority=3,
                src_ip="10.0.0.6",
                dst_ip="192.168.1.20",
                packet_id=packet,
            )
        )
        packet += 1
    events.append(
        detection(
            t(45),
            sid=3104,
            msg="fourth sid",
            priority=4,
            src_ip="10.0.0.7",
            dst_ip="192.168.1.22",
            packet_id=packet,
        )
    )
    return events


def case_13() -> list[Any]:
    return [
        detection(
            t(3599),
            sid=4001,
            msg="tcp http boundary",
            priority=1,
            protocol="TCP",
            application_protocol="HTTP",
            packet_id=1,
        ),
        detection(
            t(3599.5),
            sid=4001,
            msg="tcp http boundary",
            priority=1,
            protocol="TCP",
            application_protocol="HTTP",
            packet_id=2,
        ),
        detection(
            t(3600),
            sid=4002,
            msg="udp dns next hour",
            priority=2,
            protocol="UDP",
            application_protocol="DNS",
            src_port=53000,
            dst_port=53,
            packet_id=3,
        ),
        detection(
            t(3600),
            sid=4003,
            msg="udp none next hour",
            priority=3,
            protocol="UDP",
            application_protocol=None,
            src_port=53001,
            dst_port=9999,
            packet_id=4,
        ),
        detection(
            t(3599),
            sid=4004,
            msg="tcp none boundary",
            priority=4,
            protocol="TCP",
            application_protocol=None,
            src_port=50001,
            dst_port=8080,
            packet_id=5,
        ),
    ]


def case_14() -> list[Any]:
    return [
        detection(
            t(0),
            sid=5001,
            msg="report critical",
            priority=1,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            packet_id=1,
        ),
        detection(
            t(10),
            sid=5002,
            msg="report high",
            priority=2,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.3",
            packet_id=2,
        ),
        detection(
            t(20),
            sid=5003,
            msg="report medium",
            priority=3,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.2",
            packet_id=3,
        ),
    ]


BUILDERS = {
    "01": case_01,
    "02": case_02,
    "03": case_03,
    "04": case_04,
    "05": case_05,
    "06": case_06,
    "07": case_07,
    "08": case_08,
    "09": case_09,
    "10": case_10,
    "11": case_11,
    "12": case_12,
    "13": case_13,
    "14": case_14,
}


def case_folder(root: Path, case: str) -> Path:
    return root / f"tc_{case}_{CASE_NAMES[case]}"


def write_cases(root: Path, cases: list[str] | None = None) -> list[Path]:
    written = []
    for case in cases or sorted(BUILDERS):
        folder = case_folder(root, case)
        folder.mkdir(parents=True, exist_ok=True)
        events = BUILDERS[case]()
        with open(folder / "detections.jsonl", "w", encoding="utf-8") as file:
            file.writelines(
                json.dumps(event, ensure_ascii=False) + "\n" for event in events
            )
        (folder / "config.json").write_text(
            json.dumps(CASE_CONFIGS[case], indent=2) + "\n", encoding="utf-8"
        )
        written.append(folder)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="*", help="case numbers (default: all)")
    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parents[1] / "TEST" / "BT4"),
    )
    args = parser.parse_args(argv)
    cases = args.cases or sorted(BUILDERS)
    unknown = [case for case in cases if case not in BUILDERS]
    if unknown:
        parser.error(f"unknown case(s): {', '.join(unknown)}")
    for folder in write_cases(Path(args.output_dir), cases):
        print(folder)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
