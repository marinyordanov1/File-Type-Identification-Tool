from __future__ import annotations

import argparse
from pathlib import Path

from file_type_id import __version__
from file_type_id.reporting import format_console_table, summarize_results, write_csv_report, write_json_report
from file_type_id.scanner import scan_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="magic-scan",
        description="Identify real file types from magic numbers and flag filename mismatches.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("path", type=Path, help="File or directory to scan.")
    parser.add_argument("--json", dest="json_output", type=Path, help="Write a JSON report to this path.")
    parser.add_argument("--csv", dest="csv_output", type=Path, help="Write a CSV report to this path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        results = scan_target(args.path)
    except (FileNotFoundError, ValueError) as exc:
        parser.exit(status=2, message=f"{exc}\n")

    print(format_console_table(results))
    summary = summarize_results(results)
    print()
    print(
        "Summary: "
        f"total={summary['total']} "
        f"match={summary['matches']} "
        f"mismatch={summary['mismatches']} "
        f"unknown={summary['unknown']} "
        f"errors={summary['errors']} "
        f"suspicious={summary['suspicious']}"
    )

    if args.json_output:
        output_path = write_json_report(results, args.path, args.json_output)
        print(f"JSON report: {output_path}")

    if args.csv_output:
        output_path = write_csv_report(results, args.csv_output)
        print(f"CSV report: {output_path}")

    return 0
