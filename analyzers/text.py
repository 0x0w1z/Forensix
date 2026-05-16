from __future__ import annotations

from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport


ZERO_WIDTH = ["\u200b", "\u200c", "\u200d", "\ufeff"]


class TextAnalyzer(Analyzer):
    name = "text"

    def supports(self, target: Path, file_type: str) -> bool:
        return file_type in {"txt", "csv", "json", "xml", "html"} or target.suffix.lower() in {".txt", ".md", ".csv", ".json", ".xml", ".html"}

    def run(self, target: Path, report: ScanReport) -> None:
        text = target.read_text("utf-8", errors="replace")
        trailing_spaces = sum(line.endswith(" ") or line.endswith("\t") for line in text.splitlines())
        zero_width_hits = {char.encode("unicode_escape").decode(): text.count(char) for char in ZERO_WIDTH if char in text}
        if trailing_spaces:
            report.add("text-steg", "Trailing whitespace found", severity="medium", lines=trailing_spaces)
        if zero_width_hits:
            report.add("text-steg", "Zero-width characters present", severity="high", hits=zero_width_hits)

