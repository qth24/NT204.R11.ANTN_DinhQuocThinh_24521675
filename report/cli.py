"""BT4 Report CLI: read the Alert Repository and write report.txt/report.json.

    python -m report.cli --store alerts.jsonl \
        --from 2026-11-15T00:00:00 --to 2026-11-16T23:59:59 \
        --top-n 5 --report-output report.txt --report-json report.json

No --report-output means the text report goes to stdout. The repository is
only read; no packets, events or detections are needed.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from alert.alert_model import parse_timestamp
from alert.repository import open_repository
from config import ConfigError, load_config
from report.formatters import format_json, format_text
from report.generator import ReportGenerator


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m report.cli",
        description="BT4 Report: statistics from the Alert Repository",
    )
    parser.add_argument("--store", help="alert repository path")
    parser.add_argument(
        "--storage-type", choices=("jsonl", "sqlite"), help="repository backend"
    )
    parser.add_argument("--config", help="config file (.json, or .yaml)")
    parser.add_argument(
        "--set",
        action="append",
        default=[],
        metavar="SECTION.KEY=VALUE",
        help="override one config value (repeatable)",
    )
    parser.add_argument("--from", dest="from_ts", help="ISO-8601 or epoch")
    parser.add_argument("--to", dest="to_ts", help="ISO-8601 or epoch")
    parser.add_argument("--top-n", type=int, help="number of Top-N rows")
    parser.add_argument("--time-bucket", choices=("hour", "minute"))
    parser.add_argument("--report-output", help="write the text report here")
    parser.add_argument("--report-json", help="write the JSON report here")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    overrides = list(args.set)
    if args.store:
        overrides.append(f"alert.storage.path={args.store}")
    if args.storage_type:
        overrides.append(f"alert.storage.type={args.storage_type}")
    if args.top_n is not None:
        overrides.append(f"report.top_n={args.top_n}")
    if args.time_bucket:
        overrides.append(f"report.time_bucket={args.time_bucket}")
    try:
        config = load_config(args.config, overrides)
    except ConfigError as exc:
        print(f"error: config: {exc}", file=sys.stderr)
        return 1

    from_ts = _time_arg("--from", args.from_ts)
    to_ts = _time_arg("--to", args.to_ts)
    if from_ts is None and args.from_ts:
        return 2
    if to_ts is None and args.to_ts:
        return 2

    repository = open_repository(config.alert.storage)
    try:
        generator = ReportGenerator(
            repository, config.report.top_n, config.report.time_bucket
        )
        report = generator.generate(from_ts, to_ts)
    finally:
        repository.close()

    text = format_text(report, config.report.top_n)
    if args.report_output:
        _write(args.report_output, text)
    else:
        sys.stdout.write(text)
    if args.report_json:
        _write(args.report_json, format_json(report))
    if repository.warnings:
        print(
            f"warning: {repository.warnings} invalid alert record(s) skipped",
            file=sys.stderr,
        )
    return 0


def _time_arg(name: str, value: str | None) -> float | None:
    if value is None:
        return None
    parsed = parse_timestamp(value)
    if parsed is None:
        print(f"error: invalid {name} value: {value!r}", file=sys.stderr)
    return parsed


def _write(path: str, text: str) -> None:
    parent = Path(path).parent
    if str(parent) not in ("", "."):
        parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
