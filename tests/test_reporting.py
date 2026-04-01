from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from file_type_id.reporting import summarize_results, write_csv_report, write_json_report
from file_type_id.scanner import scan_target


class ReportingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_scan_target_collects_directory_results(self) -> None:
        (self.root / "clean.pdf").write_bytes(b"%PDF-1.7\nsafe\n")
        (self.root / "suspicious.jpg").write_bytes(b"MZ\x90\x00safe\n")

        results = scan_target(self.root)

        self.assertEqual(len(results), 2)
        summary = summarize_results(results)
        self.assertEqual(summary["matches"], 1)
        self.assertEqual(summary["mismatches"], 1)
        self.assertEqual(summary["suspicious"], 1)

    def test_json_and_csv_reports_are_written(self) -> None:
        (self.root / "clean.pdf").write_bytes(b"%PDF-1.7\nsafe\n")
        results = scan_target(self.root)

        json_path = self.root / "report.json"
        csv_path = self.root / "report.csv"

        write_json_report(results, self.root, json_path)
        write_csv_report(results, csv_path)

        json_payload = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(json_payload["summary"]["total"], 1)
        self.assertEqual(json_payload["results"][0]["detected_key"], "pdf")

        with csv_path.open("r", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["detected_key"], "pdf")


if __name__ == "__main__":
    unittest.main()
