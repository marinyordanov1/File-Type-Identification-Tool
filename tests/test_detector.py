from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from file_type_id.detector import analyze_file


class FileTypeDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def write_bytes(self, relative_path: str, content: bytes) -> Path:
        path = self.root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def test_detects_pdf_by_magic_number(self) -> None:
        path = self.write_bytes("report.pdf", b"%PDF-1.7\nsafe sample\n")

        result = analyze_file(path)

        self.assertEqual(result.detected_key, "pdf")
        self.assertEqual(result.status, "match")
        self.assertFalse(result.suspicious)

    def test_flags_extension_mismatch_for_disguised_executable(self) -> None:
        path = self.write_bytes("holiday-photo.jpg", b"MZ\x90\x00header only")

        result = analyze_file(path)

        self.assertEqual(result.detected_key, "pe_executable")
        self.assertEqual(result.status, "mismatch")
        self.assertTrue(result.suspicious)

    def test_detects_word_document_inside_zip_container(self) -> None:
        path = self.root / "briefing.docx"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("[Content_Types].xml", "<Types></Types>")
            archive.writestr("word/document.xml", "<w:document></w:document>")

        result = analyze_file(path)

        self.assertEqual(result.detected_key, "ooxml_word")
        self.assertEqual(result.status, "match")

    def test_detects_python_script_from_shebang(self) -> None:
        path = self.write_bytes("triage.py", b"#!/usr/bin/env python3\nprint('safe')\n")

        result = analyze_file(path)

        self.assertEqual(result.detected_key, "python_script")
        self.assertEqual(result.status, "match")

    def test_marks_double_extension_as_suspicious_even_when_final_extension_matches(self) -> None:
        path = self.write_bytes("invoice.pdf.exe", b"MZ\x90\x00header only")

        result = analyze_file(path)

        self.assertEqual(result.detected_key, "pe_executable")
        self.assertEqual(result.status, "match")
        self.assertTrue(result.suspicious)
        self.assertTrue(any("Multiple extensions present" in note for note in result.notes))

    def test_returns_unknown_when_no_signature_matches(self) -> None:
        path = self.write_bytes("blob.bin", b"\x10\x11\x12\x13random")

        result = analyze_file(path)

        self.assertEqual(result.detected_key, "unknown")
        self.assertEqual(result.status, "unknown")


if __name__ == "__main__":
    unittest.main()
