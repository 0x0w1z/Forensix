from __future__ import annotations

from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport
from specter.utils.files import read_head


class BinaryHeuristicAnalyzer(Analyzer):
    name = "binary"

    def supports(self, target: Path, file_type: str) -> bool:
        return target.is_file()

    def run(self, target: Path, report: ScanReport) -> None:
        data = read_head(target)
        tail = target.read_bytes()[-1024:] if target.stat().st_size <= 4 * 1024 * 1024 else b""
        markers = {
            "flag{": b"flag{",
            "ctf{": b"ctf{",
            "JFIF": b"JFIF",
            "PNG": b"\x89PNG",
            "PKZIP": b"PK\x03\x04",
        }
        hits = [name for name, marker in markers.items() if marker in data or marker in tail]
        if hits:
            report.add("binary", "Interesting binary markers found", severity="medium", hits=hits)

