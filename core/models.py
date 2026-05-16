from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Finding:
    category: str
    title: str
    severity: str = "info"
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanReport:
    target: Path
    file_type: str
    findings: list[Finding] = field(default_factory=list)
    artefacts: list[str] = field(default_factory=list)

    def add(self, category: str, title: str, severity: str = "info", **details: Any) -> None:
        self.findings.append(Finding(category=category, title=title, severity=severity, details=details))

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": str(self.target),
            "file_type": self.file_type,
            "findings": [
                {
                    "category": row.category,
                    "title": row.title,
                    "severity": row.severity,
                    "details": row.details,
                }
                for row in self.findings
            ],
            "artefacts": self.artefacts,
        }

