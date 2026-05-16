from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from specter.core.models import ScanReport


class Analyzer(ABC):
    name = "base"

    @abstractmethod
    def supports(self, target: Path, file_type: str) -> bool:
        ...

    @abstractmethod
    def run(self, target: Path, report: ScanReport) -> None:
        ...

