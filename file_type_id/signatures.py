from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources

from file_type_id.models import Signature


@lru_cache(maxsize=1)
def load_signatures() -> tuple[Signature, ...]:
    signature_path = resources.files("file_type_id.data").joinpath("signatures.json")
    raw_data = json.loads(signature_path.read_text(encoding="utf-8"))
    signatures = [
        Signature(
            key=entry["key"],
            label=entry["label"],
            extensions=tuple(entry["extensions"]),
            magic=bytes.fromhex(entry["magic"]),
            offset=int(entry.get("offset", 0)),
            description=entry.get("description", ""),
        )
        for entry in raw_data
    ]
    return tuple(sorted(signatures, key=lambda item: len(item.magic), reverse=True))


SIGNATURES = load_signatures()
MAX_MAGIC_BYTES = max(signature.offset + len(signature.magic) for signature in SIGNATURES)

EXPECTED_TYPES_BY_EXTENSION: dict[str, set[str]] = {
    ".pdf": {"pdf"},
    ".png": {"png"},
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".gif": {"gif"},
    ".zip": {"zip"},
    ".exe": {"pe_executable"},
    ".elf": {"elf_executable"},
    ".doc": {"ole_compound"},
    ".xls": {"ole_compound"},
    ".ppt": {"ole_compound"},
    ".docx": {"ooxml_word"},
    ".xlsx": {"ooxml_excel"},
    ".pptx": {"ooxml_powerpoint"},
    ".py": {"python_script"},
    ".sh": {"shell_script"},
    ".ps1": {"powershell_script"},
    ".js": {"javascript_script"},
}

SCRIPT_TYPE_BY_EXTENSION: dict[str, tuple[str, str]] = {
    ".py": ("python_script", "Python script"),
    ".sh": ("shell_script", "Shell script"),
    ".ps1": ("powershell_script", "PowerShell script"),
    ".js": ("javascript_script", "JavaScript file"),
}
