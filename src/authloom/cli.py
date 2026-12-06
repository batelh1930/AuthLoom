from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from authloom.engine import run_engine
from authloom.output import format_json, format_summary, format_table
from authloom.parsers.linux_auth import parse_log
from authloom.rules import load_rules


def _default_rules_dir() -> str:
    return str(Path.cwd() / "rules")


def scan(
    log_path: str,
    rules_dir: str,
    output_format: str,
    year: int,
    tz_name: str,
) -> int:
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        print(f"Error: unknown timezone: {tz_name}", file=sys.stderr)
        return 2

    if not Path(log_path).is_file():
        print(f"Error: file not found: {log_path}", file=sys.stderr)
        return 2

    try:
        events, lines_read, lines_skipped = parse_log(log_path, year, tz)
        rules = load_rules(rules_dir)
        alerts = run_engine(events, rules)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if output_format == "json":
        print(format_json(alerts))
    else:
        print(format_table(alerts))
    print(format_summary(lines_read, len(events), lines_skipped, alerts))

    if alerts:
        return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="authloom")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan")
    scan_parser.add_argument("--log", required=True)
    scan_parser.add_argument("--rules", default=_default_rules_dir())
    scan_parser.add_argument("--format", choices=("table", "json"), default="table")
    scan_parser.add_argument("--year", type=int, default=datetime.now().year)
    scan_parser.add_argument("--tz", default="UTC")

    args = parser.parse_args()
    if args.command == "scan":
        raise SystemExit(
            scan(
                log_path=args.log,
                rules_dir=args.rules,
                output_format=args.format,
                year=args.year,
                tz_name=args.tz,
            )
        )


if __name__ == "__main__":
    main()
