# File Type Identification Tool

Defensive Python CLI for identifying a file's real type from magic numbers, comparing that result to the filename extension, and flagging suspicious mismatches for analyst review.

This project is designed for safe malware-triage style workflows. It does not execute files, run payloads, or include evasion logic.

## Why This Project Matters

Security teams regularly receive files with misleading names such as `photo.jpg`, `invoice.pdf`, or `statement.pdf.exe` that are not what they appear to be. Relying on extensions alone is weak triage. This tool helps by:

- Detecting disguised files before a user or analyst trusts the filename.
- Surfacing suspicious mismatches and double-extension lures quickly.
- Producing JSON and CSV output that can feed DFIR, SOC, and reporting workflows.
- Demonstrating practical defensive engineering rather than toy cybersecurity exercises.

## Features

- Safe bounded header reads.
- File and folder scanning.
- Local signature database stored in `file_type_id/data/signatures.json`.
- Detection for PDF, PNG, JPEG, GIF, ZIP, EXE, ELF, legacy OLE Office containers, and OOXML Office files.
- Script detection through shebang analysis and text heuristics.
- Match, mismatch, unknown, and error status handling.
- Suspicious-file notes for mismatches and double extensions.
- JSON report generation and optional CSV export.
- Zero-dependency standard-library test suite.

## Project Goal

Build a defensive utility that inspects binary headers and determines the real file type regardless of extension so analysts can quickly spot disguised or mislabeled files during triage.

## Business Value

This is not just a parsing exercise. It maps directly to real operational needs:

- Malware intake: catch files whose names are meant to mislead.
- SOC triage: reduce manual time spent validating suspicious attachments.
- Security awareness: demonstrate why filename-based trust is unsafe.
- Consulting and portfolio value: frame the tool as a business control that improves detection and analyst efficiency.

## Architecture

The MVP uses a small layered architecture:

1. CLI layer
   Accepts a file or directory target plus report output options.
2. Scanner layer
   Walks the target safely and normalizes file-level results.
3. Detection layer
   Reads a bounded number of bytes, compares them to the local signature database, and performs safe secondary checks for ZIP-based Office files and scripts.
4. Reporting layer
   Prints a terminal table and writes JSON or CSV output.

## Recommended Tech Stack

- Python 3.11+
- `argparse`
- `pathlib`
- `zipfile`
- `json`
- `csv`
- `unittest`

## Folder Structure

```text
.
├── .github/workflows/ci.yml
├── file_type_id/
│   ├── cli.py
│   ├── detector.py
│   ├── reporting.py
│   ├── scanner.py
│   ├── signatures.py
│   └── data/signatures.json
├── samples/
│   ├── benign/
│   └── suspicious/
├── tests/
├── tools/generate_samples.py
├── .gitignore
├── LICENSE
├── Makefile
├── pyproject.toml
└── README.md
```

## Phased Implementation Plan

### Phase 1: Runnable MVP

- CLI scanning for one file or one folder.
- Local magic-number database.
- Safe detection and mismatch logic.
- JSON and CSV reporting.
- Graceful handling for invalid files and permission errors.
- Tests for detection and reporting behavior.
- Safe sample files.

### Phase 2: Hardening

- More signature coverage.
- Better legacy Office differentiation.
- Exit codes for automation pipelines.
- Optional severity scoring and richer analyst notes.

### Phase 3: Web UI

- Small local dashboard for search, filtering, and downloadable reports.

## Installation

Clone the project, move into the root directory, and install it in editable mode:

```bash
python3 -m pip install -e .
```

After that you can use either:

```bash
python3 -m file_type_id --version
magic-scan --version
```

## Usage

Scan one file:

```bash
python3 -m file_type_id samples/suspicious/fake_image.jpg
```

Scan a clean sample folder:

```bash
python3 -m file_type_id samples/benign
```

Scan the suspicious sample set and write reports:

```bash
python3 -m file_type_id samples/suspicious --json reports/sample-report.json --csv reports/sample-report.csv
```

Use the helper targets:

```bash
make samples
make test
make demo
```

## Example Output

```text
Filename                    Extension   Detected Type                       Status              Confidence  Notes
--------------------------  ----------  ----------------------------------  ------------------  ----------  ------------------------------------------------
fake_binary.pdf             .pdf        ELF binary                          mismatch            1.00        ELF header | Extension suggests pdf, but the header indicates elf_executable.
fake_image.jpg              .jpg        Windows PE executable               mismatch            1.00        DOS MZ header used by PE files | Extension suggests jpeg, but the header indicates pe_executable.
invoice.pdf.exe             .exe        Windows PE executable               match               1.00        DOS MZ header used by PE files | Multiple extensions present: .pdf .exe
```

## Testing

Run the full test suite:

```bash
python3 -m unittest discover -s tests -v
```

## Sample Files

The files in `samples/benign/` and `samples/suspicious/` are inert test artifacts. The `.exe` and `.elf` examples contain only identifying header bytes and are not runnable programs.

Regenerate them at any time with:

```bash
python3 tools/generate_samples.py
```

## Safety and Scope

- Defensive use only.
- No malware execution.
- No payload handling or evasion features.
- No persistence, exploitation, or offensive automation.

## License

MIT
