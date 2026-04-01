from __future__ import annotations

import shutil
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = ROOT / "samples"
BENIGN_DIR = SAMPLES_DIR / "benign"
SUSPICIOUS_DIR = SAMPLES_DIR / "suspicious"


def recreate_directories() -> None:
    root_metadata_file = SAMPLES_DIR / ".DS_Store"
    if root_metadata_file.exists():
        root_metadata_file.unlink()
    for metadata_file in SAMPLES_DIR.glob("**/.DS_Store"):
        metadata_file.unlink()
    for directory in (BENIGN_DIR, SUSPICIOUS_DIR):
        if directory.exists():
            shutil.rmtree(directory)
        directory.mkdir(parents=True, exist_ok=True)


def write_samples() -> None:
    (BENIGN_DIR / "sample.pdf").write_bytes(b"%PDF-1.7\n% safe sample\n")
    (BENIGN_DIR / "sample.png").write_bytes(bytes.fromhex("89504E470D0A1A0A") + b"PNG-SAFE")
    (BENIGN_DIR / "sample.jpg").write_bytes(bytes.fromhex("FFD8FFE000104A464946") + b"JPEG-SAFE")
    (BENIGN_DIR / "sample.gif").write_bytes(b"GIF89a" + b"GIFSAFE")
    (BENIGN_DIR / "sample.exe").write_bytes(b"MZ\x90\x00header only sample")
    (BENIGN_DIR / "sample.elf").write_bytes(b"\x7fELF\x02\x01\x01header only sample")
    (BENIGN_DIR / "sample.py").write_text("#!/usr/bin/env python3\nprint('safe sample')\n", encoding="utf-8")

    with zipfile.ZipFile(BENIGN_DIR / "sample.zip", "w") as archive:
        archive.writestr("readme.txt", "safe zip sample")

    with zipfile.ZipFile(BENIGN_DIR / "sample.docx", "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types></Types>")
        archive.writestr("word/document.xml", "<w:document></w:document>")

    (SUSPICIOUS_DIR / "fake_image.jpg").write_bytes(b"MZ\x90\x00header only sample")
    (SUSPICIOUS_DIR / "fake_binary.pdf").write_bytes(b"\x7fELF\x02\x01\x01header only sample")
    (SUSPICIOUS_DIR / "invoice.pdf.exe").write_bytes(b"MZ\x90\x00header only sample")


def main() -> None:
    recreate_directories()
    write_samples()
    print(f"Sample files generated under {SAMPLES_DIR}")


if __name__ == "__main__":
    main()
