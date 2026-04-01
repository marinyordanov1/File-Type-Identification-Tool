from __future__ import annotations

import os
from pathlib import Path

from file_type_id.detector import analyze_file, build_error_result
from file_type_id.models import ScanResult


def scan_target(target: Path) -> list[ScanResult]:
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    if target.is_file():
        return [analyze_file(target)]

    if not target.is_dir():
        raise ValueError(f"Target path is not a file or directory: {target}")

    results: list[ScanResult] = []

    def on_walk_error(error: OSError) -> None:
        failed_path = Path(error.filename) if error.filename else target
        results.append(build_error_result(failed_path, error))

    for root, directories, files in os.walk(target, onerror=on_walk_error):
        directories[:] = sorted(directory for directory in directories if not Path(root, directory).is_symlink())
        for filename in sorted(files):
            file_path = Path(root, filename)
            results.append(analyze_file(file_path))

    return sorted(results, key=lambda item: item.path.lower())
