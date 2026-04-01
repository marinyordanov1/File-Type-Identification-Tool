from __future__ import annotations

import csv
import json
from datetime import UTC, datetime
from pathlib import Path

from file_type_id.models import ScanResult

TABLE_COLUMNS = (
    ("filename", "Filename", 26),
    ("extension", "Extension", 10),
    ("detected_type", "Detected Type", 34),
    ("status", "Status", 18),
    ("confidence", "Confidence", 10),
    ("notes", "Notes", 48),
)


def summarize_results(results: list[ScanResult]) -> dict[str, int]:
    summary = {
        "total": len(results),
        "matches": 0,
        "mismatches": 0,
        "unknown": 0,
        "errors": 0,
        "suspicious": 0,
    }
    for result in results:
        if result.status == "match":
            summary["matches"] += 1
        elif result.status == "mismatch":
            summary["mismatches"] += 1
        elif result.status == "error":
            summary["errors"] += 1
        else:
            summary["unknown"] += 1

        if result.suspicious:
            summary["suspicious"] += 1

    return summary


def write_json_report(results: list[ScanResult], scanned_path: Path, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "scanned_path": str(scanned_path),
        "generated_at": datetime.now(UTC).isoformat(),
        "summary": summarize_results(results),
        "results": [result.to_dict() for result in results],
    }
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path


def write_csv_report(results: list[ScanResult], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["path", "filename", "extension", "detected_type", "detected_key", "status", "suspicious", "confidence", "notes", "error"],
        )
        writer.writeheader()
        for result in results:
            row = result.to_dict()
            row["notes"] = " | ".join(result.notes)
            writer.writerow(row)
    return output_path


def format_console_table(results: list[ScanResult]) -> str:
    rows: list[dict[str, str]] = []
    for result in results:
        rows.append(
            {
                "filename": truncate(result.filename, 26),
                "extension": result.extension or "-",
                "detected_type": truncate(result.detected_type, 34),
                "status": result.status,
                "confidence": "-" if result.confidence is None else f"{result.confidence:.2f}",
                "notes": truncate(" | ".join(result.notes) if result.notes else result.error or "-", 48),
            }
        )

    header = "  ".join(label.ljust(width) for _, label, width in TABLE_COLUMNS)
    separator = "  ".join("-" * width for _, _, width in TABLE_COLUMNS)
    body = [
        "  ".join(row[column].ljust(width) for column, _, width in TABLE_COLUMNS)
        for row in rows
    ]
    return "\n".join([header, separator, *body]) if body else "\n".join([header, separator])


def truncate(value: str, width: int) -> str:
    if len(value) <= width:
        return value
    return value[: width - 3] + "..."
