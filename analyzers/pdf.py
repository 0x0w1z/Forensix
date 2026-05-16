from __future__ import annotations

import re
from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport
from specter.utils.files import detect_encoded_blobs, extract_strings, read_head


OBJ_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj")
STREAM_RE = re.compile(rb"stream\r?\n", re.MULTILINE)


class PdfAnalyzer(Analyzer):
    name = "pdf"

    def supports(self, target: Path, file_type: str) -> bool:
        return file_type == "pdf" or target.suffix.lower() == ".pdf"

    def run(self, target: Path, report: ScanReport) -> None:
        data = read_head(target, limit=4 * 1024 * 1024)
        objects = OBJ_RE.findall(data)
        streams = STREAM_RE.findall(data)
        report.add("pdf", "PDF structure parsed", objects=len(objects), streams=len(streams))

        strings = extract_strings(data, limit=100)
        pdf_interesting = [
            row for row in strings
            if any(token in row.lower() for token in ("javascript", "/embeddedfile", "/launch", "/openaction", "flag{", "ctf"))
        ]
        if pdf_interesting:
            report.add("pdf", "Interesting PDF strings found", severity="high", sample=pdf_interesting[:20])

        encoded = detect_encoded_blobs(data, limit=10)
        if encoded["base64"] or encoded["hex"]:
            report.add("pdf", "Encoded blobs found in PDF content", severity="medium", encoded=encoded)

