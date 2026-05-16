from __future__ import annotations

import bz2
import gzip
import io
import tarfile
import zipfile
from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport


class ArchiveAnalyzer(Analyzer):
    name = "archive"

    def supports(self, target: Path, file_type: str) -> bool:
        return file_type in {"zip", "tar", "gz", "bz2", "xz"} or target.suffix.lower() in {".zip", ".tar", ".gz", ".tgz", ".bz2"}

    def run(self, target: Path, report: ScanReport) -> None:
        suffix = target.suffix.lower()
        if zipfile.is_zipfile(target):
            with zipfile.ZipFile(target) as handle:
                names = handle.namelist()
                suspicious = [name for name in names if any(token in name.lower() for token in ("flag", "secret", "password", "hidden", "part"))]
                report.add("archive", "ZIP archive members listed", count=len(names), members=names[:30], comment=handle.comment.decode("utf-8", errors="replace"))
                if suspicious or handle.comment:
                    report.add("archive", "Interesting ZIP metadata found", severity="medium", suspicious=suspicious[:20], comment=handle.comment.decode("utf-8", errors="replace"))
            return
        if tarfile.is_tarfile(target):
            with tarfile.open(target) as handle:
                names = handle.getnames()
                report.add("archive", "TAR archive members listed", count=len(names), members=names[:30])
            return
        if suffix == ".gz":
            data = gzip.decompress(target.read_bytes())
            report.add("archive", "GZip stream decoded", decompressed_size=len(data))
            return
        if suffix == ".bz2":
            data = bz2.decompress(target.read_bytes())
            report.add("archive", "BZip2 stream decoded", decompressed_size=len(data))
            return
