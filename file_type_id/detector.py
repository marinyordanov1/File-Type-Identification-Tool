from __future__ import annotations

import string
import zipfile
from pathlib import Path

from file_type_id.models import Detection, ScanResult
from file_type_id.signatures import EXPECTED_TYPES_BY_EXTENSION, MAX_MAGIC_BYTES, SCRIPT_TYPE_BY_EXTENSION, SIGNATURES

HEADER_READ_BYTES = max(4096, MAX_MAGIC_BYTES)
TEXT_BYTE_WHITELIST = set(bytes(string.printable, "ascii")) | {9, 10, 13}


def read_header(path: Path, limit: int = HEADER_READ_BYTES) -> bytes:
    with path.open("rb") as handle:
        return handle.read(limit)


def match_signature(data: bytes) -> Detection | None:
    for signature in SIGNATURES:
        end_offset = signature.offset + len(signature.magic)
        if len(data) >= end_offset and data[signature.offset:end_offset] == signature.magic:
            return Detection(
                key=signature.key,
                label=signature.label,
                confidence=1.0,
                notes=[signature.description] if signature.description else [],
            )
    return None


def is_probably_text(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data:
        return False
    allowed_count = sum(1 for byte in data if byte in TEXT_BYTE_WHITELIST)
    return allowed_count / len(data) >= 0.85


def detect_script(path: Path, data: bytes) -> Detection | None:
    header_chunk = data[:512]
    if not is_probably_text(header_chunk):
        return None

    text = header_chunk.decode("utf-8", errors="ignore")
    first_line = text.splitlines()[0].strip() if text.splitlines() else ""

    if first_line.startswith("#!"):
        normalized = first_line.lower()
        if "python" in normalized:
            return Detection("python_script", "Python script", 0.9, ["Detected from shebang."])
        if "bash" in normalized or normalized.endswith("/sh"):
            return Detection("shell_script", "Shell script", 0.9, ["Detected from shebang."])
        if "powershell" in normalized or "pwsh" in normalized:
            return Detection("powershell_script", "PowerShell script", 0.9, ["Detected from shebang."])
        return Detection("script", "Script file", 0.75, ["Detected from generic shebang."])

    extension = path.suffix.lower()
    if extension in SCRIPT_TYPE_BY_EXTENSION:
        script_key, label = SCRIPT_TYPE_BY_EXTENSION[extension]
        return Detection(script_key, label, 0.6, ["Extension and text content suggest a script."])

    return None


def detect_zip_variant(path: Path) -> Detection:
    try:
        with zipfile.ZipFile(path, "r") as archive:
            names = archive.namelist()
    except (zipfile.BadZipFile, OSError):
        return Detection(
            "zip",
            "ZIP archive",
            0.7,
            ["ZIP header present but archive structure could not be parsed."],
        )

    normalized_names = {name for name in names}
    if "[Content_Types].xml" in normalized_names:
        if any(name.startswith("word/") for name in normalized_names):
            return Detection("ooxml_word", "Microsoft Word document (OOXML)", 0.98, ["ZIP-based Office structure detected."])
        if any(name.startswith("xl/") for name in normalized_names):
            return Detection("ooxml_excel", "Microsoft Excel workbook (OOXML)", 0.98, ["ZIP-based Office structure detected."])
        if any(name.startswith("ppt/") for name in normalized_names):
            return Detection("ooxml_powerpoint", "Microsoft PowerPoint presentation (OOXML)", 0.98, ["ZIP-based Office structure detected."])

    return Detection("zip", "ZIP archive", 0.95, ["Valid ZIP container detected."])


def detect_type(path: Path, data: bytes) -> Detection:
    signature_detection = match_signature(data)
    if signature_detection:
        if signature_detection.key == "zip":
            return detect_zip_variant(path)
        if signature_detection.key == "ole_compound":
            signature_detection.notes.append("Used by several legacy Office formats; extension helps narrow intent.")
        return signature_detection

    script_detection = detect_script(path, data)
    if script_detection:
        return script_detection

    if not data:
        return Detection("unknown", "Unknown", 0.0, ["File is empty or unreadable beyond zero bytes."])

    return Detection("unknown", "Unknown", 0.0, ["No known signature matched the file header."])


def determine_status(extension: str, suffixes: list[str], detection: Detection) -> tuple[str, bool, list[str]]:
    notes: list[str] = []
    suspicious = False

    if len(suffixes) > 1:
        notes.append(f"Multiple extensions present: {' '.join(suffixes)}")
        prior_expected_types: set[str] = set()
        for suffix in suffixes[:-1]:
            prior_expected_types.update(EXPECTED_TYPES_BY_EXTENSION.get(suffix, set()))
        if prior_expected_types and detection.key not in prior_expected_types:
            suspicious = True
            notes.append("Earlier extension segments do not align with the detected file type.")

    if detection.key == "unknown":
        if extension and extension in EXPECTED_TYPES_BY_EXTENSION:
            notes.append(f"Expected {', '.join(sorted(EXPECTED_TYPES_BY_EXTENSION[extension]))} based on the extension, but no known header matched.")
        return "unknown", suspicious, notes

    if not extension:
        notes.append("No filename extension present.")
        return "no_extension", suspicious, notes

    expected_types = EXPECTED_TYPES_BY_EXTENSION.get(extension)
    if not expected_types:
        notes.append("Extension not mapped in the local expectation database.")
        return "unknown_extension", suspicious, notes

    if detection.key in expected_types:
        return "match", suspicious, notes

    suspicious = True
    notes.append(f"Extension suggests {', '.join(sorted(expected_types))}, but the header indicates {detection.key}.")
    return "mismatch", suspicious, notes


def build_error_result(path: Path, error: Exception | str) -> ScanResult:
    return ScanResult(
        path=str(path),
        filename=path.name,
        extension=path.suffix.lower(),
        detected_type="Error",
        detected_key="error",
        status="error",
        suspicious=False,
        confidence=None,
        notes=[],
        error=str(error),
    )


def analyze_file(path: Path) -> ScanResult:
    suffixes = [suffix.lower() for suffix in path.suffixes]
    extension = suffixes[-1] if suffixes else ""

    try:
        header = read_header(path)
    except (PermissionError, OSError) as exc:
        return build_error_result(path, exc)

    detection = detect_type(path, header)
    status, suspicious, status_notes = determine_status(extension, suffixes, detection)

    return ScanResult(
        path=str(path),
        filename=path.name,
        extension=extension,
        detected_type=detection.label,
        detected_key=detection.key,
        status=status,
        suspicious=suspicious,
        confidence=detection.confidence,
        notes=detection.notes + status_notes,
        error=None,
    )
