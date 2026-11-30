"""Offline Alert CLI (no PCAP, no rules).

    python -m alert.cli ingest --input detections.jsonl --config config.json
    python -m alert.cli query --store alerts.jsonl --from ... --to ... \
        --severity HIGH --sid 10001 --src-ip 10.0.0.5
    python -m alert.cli show --store alerts.jsonl --alert-id A000001

``ingest`` is the way to build alert test data: it reads Detection Events from
a JSONL file, runs the same AlertManager as the live pipeline, then flushes.
Bad input lines are skipped with a warning and never stop the run.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from typing import Any

from alert.alert_model import Alert, parse_timestamp
from alert.manager import AlertManager
from alert.output import AlertOutput, format_alert
from alert.repository import open_repository
from config import ConfigError, load_config


def build_arg_parser() -> argparse.ArgumentParser:
    base = argparse.ArgumentParser(add_help=False)
    base.add_argument("--config", help="config file (.json, or .yaml)")
    base.add_argument(
        "--set",
        action="append",
        default=[],
        metavar="SECTION.KEY=VALUE",
        help="override one config value (repeatable)",
    )
    base.add_argument("-v", "--verbose", action="store_true")

    parser = argparse.ArgumentParser(
        prog="python -m alert.cli",
        description="BT4 Alert stage: ingest Detection Events, query alerts",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ingest = sub.add_parser("ingest", parents=[base], help="detections -> alerts")
    ingest.add_argument("--input", required=True, help="Detection Event JSONL")
    ingest.add_argument("--store", help="alert repository path")
    ingest.add_argument(
        "--storage-type", choices=("jsonl", "sqlite"), help="repository backend"
    )
    ingest.add_argument("--alert-window", type=float, help="aggregation window")
    ingest.add_argument("--min-severity", help="drop alerts below this severity")
    ingest.add_argument("--no-console", action="store_true")
    ingest.add_argument("--no-aggregate", action="store_true")
    ingest.add_argument("--output-file", help="also write short alert lines here")

    query = sub.add_parser("query", parents=[base], help="query stored alerts")
    _add_repository_args(query)
    query.add_argument("--from", dest="from_ts", help="ISO-8601 or epoch")
    query.add_argument("--to", dest="to_ts", help="ISO-8601 or epoch")
    query.add_argument(
        "--severity", action="append", help="exact severity (repeatable)"
    )
    query.add_argument("--min-severity")
    query.add_argument("--sid", type=int)
    query.add_argument("--src-ip")
    query.add_argument("--dst-ip")
    query.add_argument("--protocol")
    query.add_argument("--classtype")
    query.add_argument("--limit", type=int)
    query.add_argument(
        "--json", action="store_true", help="print full Alert JSON instead of text"
    )

    show = sub.add_parser("show", parents=[base], help="show one alert as JSON")
    _add_repository_args(show)
    show.add_argument("--alert-id", required=True)
    return parser


def _add_repository_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--store", help="alert repository path")
    parser.add_argument(
        "--storage-type", choices=("jsonl", "sqlite"), help="repository backend"
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    try:
        if args.command == "ingest":
            return _ingest(args)
        if args.command == "query":
            return _query(args)
        return _show(args)
    except ConfigError as exc:
        print(f"error: config: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _alert_config(args: argparse.Namespace) -> Any:
    overrides = list(args.set)
    if getattr(args, "store", None):
        overrides.append(f"alert.storage.path={args.store}")
    if getattr(args, "storage_type", None):
        overrides.append(f"alert.storage.type={args.storage_type}")
    if getattr(args, "alert_window", None) is not None:
        overrides.append(f"alert.aggregation.window_seconds={args.alert_window}")
    if getattr(args, "min_severity", None):
        overrides.append(f"alert.filter.min_severity={args.min_severity}")
    if getattr(args, "no_console", False):
        overrides.append("alert.console.enabled=false")
    if getattr(args, "no_aggregate", False):
        overrides.append("alert.aggregation.enabled=false")
    if getattr(args, "output_file", None):
        overrides.append(f"alert.output_file={args.output_file}")
    return load_config(args.config, overrides)


def _ingest(args: argparse.Namespace) -> int:
    config = _alert_config(args)
    repository = open_repository(config.alert.storage)
    output = AlertOutput(config.alert.console.enabled, config.alert.output_file)
    manager = AlertManager(config.alert, repository, output)
    input_errors = 0
    try:
        with output:
            with open(args.input, encoding="utf-8", errors="replace") as source:
                for number, line in enumerate(source, start=1):
                    if not line.strip():
                        continue
                    try:
                        detection = json.loads(line)
                    except json.JSONDecodeError as exc:
                        input_errors += 1
                        print(
                            f"warning: {args.input}:{number}: invalid JSON "
                            f"({exc.msg}), skipped",
                            file=sys.stderr,
                        )
                        continue
                    manager.process(detection)
            manager.flush()
    finally:
        repository.close()

    if repository.warnings:
        print(
            f"warning: {repository.warnings} invalid alert record(s) in store",
            file=sys.stderr,
        )
    if input_errors:
        print(f"warning: {input_errors} invalid input line(s) skipped", file=sys.stderr)
    print(manager.summary_text(), file=sys.stderr)
    return 0


def _query(args: argparse.Namespace) -> int:
    config = _alert_config(args)
    from_ts = _time_arg("--from", args.from_ts)
    to_ts = _time_arg("--to", args.to_ts)
    if from_ts is None and args.from_ts:
        return 2
    if to_ts is None and args.to_ts:
        return 2
    repository = open_repository(config.alert.storage)
    try:
        alerts = repository.query(
            from_ts=from_ts,
            to_ts=to_ts,
            severity=args.severity,
            min_severity=args.min_severity,
            sid=args.sid,
            src_ip=args.src_ip,
            dst_ip=args.dst_ip,
            protocol=args.protocol,
            classtype=args.classtype,
            limit=args.limit,
        )
    finally:
        repository.close()
    for alert in alerts:
        print(_render(alert, args.json))
    if repository.warnings:
        print(
            f"warning: {repository.warnings} invalid alert record(s) skipped",
            file=sys.stderr,
        )
    print(f"alerts matched    : {len(alerts)}", file=sys.stderr)
    return 0


def _show(args: argparse.Namespace) -> int:
    config = _alert_config(args)
    repository = open_repository(config.alert.storage)
    try:
        alert = repository.get(args.alert_id)
    finally:
        repository.close()
    if alert is None:
        print(f"error: alert not found: {args.alert_id}", file=sys.stderr)
        return 1
    print(json.dumps(alert.to_dict(), indent=2, ensure_ascii=False))
    return 0


def _render(alert: Alert, as_json: bool) -> str:
    if as_json:
        return json.dumps(alert.to_dict(), ensure_ascii=False)
    return format_alert(alert)


def _time_arg(name: str, value: str | None) -> float | None:
    if value is None:
        return None
    parsed = parse_timestamp(value)
    if parsed is None:
        print(f"error: invalid {name} value: {value!r}", file=sys.stderr)
    return parsed


if __name__ == "__main__":
    sys.exit(main())
