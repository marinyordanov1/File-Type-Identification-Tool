from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Signature:
    key: str
    label: str
    extensions: tuple[str, ...]
    magic: bytes
    offset: int = 0
    description: str = ""


@dataclass
class Detection:
    key: str
    label: str
    confidence: float
    notes: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    path: str
    filename: str
    extension: str
    detected_type: str
    status: str
    suspicious: bool
    confidence: float | None
    notes: list[str] = field(default_factory=list)
    error: str | None = None
    detected_key: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "filename": self.filename,
            "extension": self.extension,
            "detected_type": self.detected_type,
            "detected_key": self.detected_key,
            "status": self.status,
            "suspicious": self.suspicious,
            "confidence": self.confidence,
            "notes": list(self.notes),
            "error": self.error,
        }
