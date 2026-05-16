"""SpecterEngine — orchestrates all analyzers with full file-type routing."""
from __future__ import annotations

from pathlib import Path

from specter.analyzers.archive import ArchiveAnalyzer
from specter.analyzers.audio import AudioAnalyzer
from specter.analyzers.base import Analyzer
from specter.analyzers.binary import BinaryHeuristicAnalyzer
from specter.analyzers.disk import DiskAnalyzer
from specter.analyzers.elf import ElfAnalyzer
from specter.analyzers.general import GeneralAnalyzer
from specter.analyzers.gif import GifAnalyzer
from specter.analyzers.image import ImageAnalyzer
from specter.analyzers.jpeg import JpegAnalyzer
from specter.analyzers.memory import MemoryAnalyzer
from specter.analyzers.network import PcapAnalyzer
from specter.analyzers.office import OfficeAnalyzer
from specter.analyzers.pdf import PdfAnalyzer
from specter.analyzers.pe import PeAnalyzer
from specter.analyzers.png import PngChunkAnalyzer
from specter.analyzers.sqlite_anal import SqliteAnalyzer
from specter.analyzers.text import TextAnalyzer
from specter.core.models import ScanReport
from specter.core.tooling import run_tool, tool_status
from specter.extractors.carver import carve_known_blobs
from specter.utils.signatures import magic_guess


class SpecterEngine:
    def __init__(self) -> None:
        self.analyzers: list[Analyzer] = [
            # Always runs first — fingerprinting & general patterns
            GeneralAnalyzer(),
            # Binary heuristics
            BinaryHeuristicAnalyzer(),
            # Executable formats
            ElfAnalyzer(),
            PeAnalyzer(),
            # Disk / filesystem
            DiskAnalyzer(),
            # Archives & documents
            ArchiveAnalyzer(),
            OfficeAnalyzer(),
            PdfAnalyzer(),
            SqliteAnalyzer(),
            # Image formats
            ImageAnalyzer(),
            JpegAnalyzer(),
            PngChunkAnalyzer(),
            GifAnalyzer(),
            # Audio
            AudioAnalyzer(),
            # Text steganography
            TextAnalyzer(),
            # Network captures
            PcapAnalyzer(),
            # Memory dumps (runs last — expensive)
            MemoryAnalyzer(),
        ]

    def scan(self, target: str | Path, with_external: bool = True) -> ScanReport:
        path = Path(target).expanduser().resolve()
        if not path.exists():
            raise FileNotFoundError(path)
        file_type = magic_guess(path)
        report = ScanReport(target=path, file_type=file_type)
        for analyzer in self.analyzers:
            try:
                if analyzer.supports(path, file_type):
                    analyzer.run(path, report)
            except Exception as exc:
                report.add('error', f'{analyzer.name} analyzer failed',
                           error=str(exc), severity='info')
        if with_external:
            self._external_enrichment(path, report)
        return report

    def solve(self, target: str | Path, out_dir: str | Path | None = None,
              with_external: bool = True) -> ScanReport:
        report = self.scan(target, with_external=with_external)
        output_dir = (Path(out_dir) if out_dir
                      else report.target.parent / f'{report.target.stem}_specter_out')
        artefacts = carve_known_blobs(report.target, output_dir)
        if artefacts:
            report.artefacts.extend(artefacts)
            report.add('carving', 'Known embedded blobs carved', severity='medium',
                       artefacts=artefacts[:20])
        return report

    def _external_enrichment(self, path: Path, report: ScanReport) -> None:
        available = {row['tool']: row['available'] for row in tool_status()}

        # exiftool — wide metadata support
        if available.get('exiftool') and report.file_type in {
            'png', 'jpg', 'jpeg', 'gif', 'tiff', 'webp', 'pdf', 'mp3',
            'flac', 'mp4', 'mkv', 'docx', 'xlsx', 'pptx',
        }:
            result = run_tool(['exiftool', str(path)])
            if result['stdout']:
                lines = result['stdout'].splitlines()
                report.add('metadata', 'ExifTool metadata', lines=lines[:40])
                # Hunt for flags in metadata values
                import re
                flag_pat = re.compile(r'(?:flag|ctf|htb|thm)\{[^}]{1,100}\}', re.IGNORECASE)
                for line in lines:
                    if flag_pat.search(line):
                        report.add('metadata', 'Flag found in metadata!', severity='high',
                                   line=line.strip())

        # zsteg — PNG/BMP channel bruteforce
        if available.get('zsteg') and report.file_type in {'png', 'bmp'}:
            result = run_tool(['zsteg', '-a', str(path)], timeout=90)
            if result['stdout']:
                report.add('steg', 'zsteg channel scan', severity='high',
                            preview=result['stdout'].splitlines()[:30])

        # steghide probe
        if available.get('steghide') and report.file_type in {'jpg', 'jpeg', 'bmp', 'wav', 'au'}:
            info = run_tool(['steghide', 'info', str(path)], timeout=20)
            if info['stdout'] or info['stderr']:
                report.add('steg', 'steghide probe', severity='medium',
                            output=(info['stdout'] or info['stderr']).splitlines()[:15])

        # binwalk — embedded file detection
        if available.get('binwalk'):
            result = run_tool(['binwalk', str(path)], timeout=60)
            if result['stdout']:
                report.add('carving', 'binwalk signatures', severity='medium',
                            preview=result['stdout'].splitlines()[:30])

        # foremost — file carving
        if available.get('foremost') and report.file_type in {'bin', 'unknown', 'raw', 'disk-image'}:
            pass  # foremost needs output directory, handled in autosolve

        # strings enrichment
        if available.get('strings'):
            result = run_tool(['strings', '-n', '6', str(path)], timeout=30)
            if result['stdout']:
                lines = result['stdout'].splitlines()
                report.add('strings', 'strings(1) output', count=len(lines),
                            sample=lines[:20])

        # file command
        result = run_tool(['file', str(path)], timeout=10)
        if result['ok'] and result['stdout']:
            report.add('general', 'file(1) type detection',
                       output=result['stdout'].strip())
