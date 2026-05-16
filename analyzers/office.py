"""Office document analyzer — DOCX, XLSX, PPTX, ODT, ODS (all ZIP-based XML)."""
from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from typing import Any

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport

OFFICE_MAGIC = b'PK\x03\x04'  # ZIP magic (all Office Open XML formats)

# OOXML content type markers
OFFICE_CONTENT_TYPES = {
    'word/': 'docx',
    'xl/': 'xlsx',
    'ppt/': 'pptx',
    'mimetype': 'odf',
}

# Suspicious patterns inside Office XML
SUSPICIOUS_XML_PATTERNS = [
    (re.compile(rb'<\s*w:instrText[^>]*>.*?</\s*w:instrText\s*>', re.DOTALL), 'Field instructions (possible hidden data)'),
    (re.compile(rb'http[s]?://[^\s"<>]+'), 'External URL references'),
    (re.compile(rb'<\s*Relationships[^>]*>'), 'Relationship definitions (external links)'),
    (re.compile(rb'Target="[^"]*\.(?:exe|dll|bat|ps1|vbs|js|cmd)[^"]*"', re.IGNORECASE), 'Suspicious target extension'),
    (re.compile(rb'<\s*(?:w:)?macroButton', re.IGNORECASE), 'Macro button detected'),
    (re.compile(rb'vbaProject\.bin', re.IGNORECASE), 'VBA macro project'),
    (re.compile(rb'<\s*oleObject', re.IGNORECASE), 'OLE object embedding'),
    (re.compile(rb'ddeService|ddeLink', re.IGNORECASE), 'DDE link (possible code execution)'),
]

CTF_PATTERNS = [
    re.compile(rb'flag\{[^}]{1,100}\}', re.IGNORECASE),
    re.compile(rb'[A-Z]{2,8}\{[^}]{1,60}\}'),
    re.compile(rb'password\s*[=:]\s*\S+', re.IGNORECASE),
    re.compile(rb'secret\s*[=:]\s*\S+', re.IGNORECASE),
]


class OfficeAnalyzer(Analyzer):
    name = 'office'

    def supports(self, target: Path, file_type: str) -> bool:
        if target.stat().st_size < 32:
            return False
        try:
            magic = target.read_bytes()[:4]
            if magic != OFFICE_MAGIC:
                return False
            # Confirm it's an Office file by checking ZIP contents
            with zipfile.ZipFile(target, 'r') as zf:
                names = zf.namelist()
            return any(any(name.startswith(k) for k in OFFICE_CONTENT_TYPES) for name in names)
        except Exception:
            return False

    def run(self, target: Path, report: ScanReport) -> None:
        try:
            with zipfile.ZipFile(target, 'r') as zf:
                names = zf.namelist()
        except Exception as exc:
            report.add('office', 'Failed to open as ZIP', error=str(exc))
            return

        # Detect Office type
        doc_type = 'unknown'
        for name in names:
            for prefix, dtype in OFFICE_CONTENT_TYPES.items():
                if name.startswith(prefix):
                    doc_type = dtype
                    break

        report.add('office', 'Office document parsed', doc_type=doc_type,
                   total_parts=len(names), parts_sample=names[:20])

        with zipfile.ZipFile(target, 'r') as zf:
            # Check for encrypted/password-protected content
            encrypted = any(zi.flag_bits & 0x1 for zi in zf.infolist())
            if encrypted:
                report.add('office', 'Encrypted/password-protected content detected', severity='high')

            # Analyze all parts
            all_flags: list[str] = []
            suspicious_hits: list[dict[str, Any]] = []
            embedded_files: list[str] = []
            hidden_sheets: list[str] = []
            comments_found: list[str] = []
            metadata: dict[str, Any] = {}

            for name in names:
                try:
                    content = zf.read(name)
                except Exception:
                    continue

                # Check for CTF flags in raw content
                for pat in CTF_PATTERNS:
                    for m in pat.finditer(content):
                        all_flags.append(m.group().decode('utf-8', errors='replace'))

                # Check suspicious patterns
                for pat, desc in SUSPICIOUS_XML_PATTERNS:
                    if pat.search(content):
                        suspicious_hits.append({'part': name, 'issue': desc})

                # Embedded objects/media
                if name.startswith(('word/media/', 'xl/media/', 'ppt/media/', 'word/embeddings/', 'xl/embeddings/')):
                    embedded_files.append(name)

                # Core properties / metadata
                if name == 'docProps/core.xml':
                    metadata = self._parse_core_props(content)

                # App properties
                if name == 'docProps/app.xml':
                    app_meta = self._parse_app_props(content)
                    metadata.update(app_meta)

                # Hidden sheets (xlsx)
                if name.startswith('xl/worksheets/') and name.endswith('.xml'):
                    hidden = self._find_hidden_rows_cols(content)
                    if hidden:
                        hidden_sheets.append(f'{name}: {hidden}')

                # Comments
                if 'comment' in name.lower():
                    text = re.sub(rb'<[^>]+>', b' ', content).decode('utf-8', errors='replace')
                    text = ' '.join(text.split())
                    if text.strip():
                        comments_found.append(f'{name}: {text[:200]}')

                # Custom XML / hidden parts
                if name.startswith('customXml/'):
                    text = content.decode('utf-8', errors='replace')
                    report.add('office', 'Custom XML part found', severity='medium',
                               part=name, preview=text[:200])

        if metadata:
            report.add('office', 'Document metadata extracted', metadata=metadata)

        if embedded_files:
            report.add('office', 'Embedded media/objects found', severity='medium',
                       files=embedded_files[:20])

        if suspicious_hits:
            report.add('office', 'Suspicious content patterns found', severity='high',
                       hits=suspicious_hits[:10])

        if all_flags:
            report.add('office', 'Potential flag strings found', severity='high',
                       flags=list(set(all_flags))[:10])

        if hidden_sheets:
            report.add('office', 'Hidden rows/columns/sheets detected', severity='medium',
                       details=hidden_sheets[:10])

        if comments_found:
            report.add('office', 'Document comments found', severity='medium',
                       comments=comments_found[:5])

        # Check for VBA macro
        vba_parts = [n for n in names if 'vbaProject' in n or n.endswith('.bin')]
        if vba_parts:
            report.add('office', 'VBA macro project detected', severity='high',
                       parts=vba_parts,
                       hint='Use olevba or oletools to extract VBA macros')

    def _parse_core_props(self, content: bytes) -> dict[str, Any]:
        meta: dict[str, Any] = {}
        fields = ['creator', 'lastModifiedBy', 'created', 'modified', 'description', 'subject', 'title', 'keywords']
        for field in fields:
            m = re.search(rb'<(?:dc:|cp:)?' + field.encode() + rb'[^>]*>([^<]+)</[^>]+>', content, re.IGNORECASE)
            if m:
                meta[field] = m.group(1).decode('utf-8', errors='replace').strip()
        return meta

    def _parse_app_props(self, content: bytes) -> dict[str, Any]:
        meta: dict[str, Any] = {}
        for field in ['Application', 'Company', 'Manager', 'AppVersion']:
            m = re.search(rb'<' + field.encode() + rb'>([^<]+)</', content, re.IGNORECASE)
            if m:
                meta[field.lower()] = m.group(1).decode('utf-8', errors='replace').strip()
        return meta

    def _find_hidden_rows_cols(self, content: bytes) -> str:
        hidden = []
        if b'hidden="1"' in content or b'hidden="true"' in content:
            hidden.append('hidden rows/cols')
        if b'sheetView' in content and b'tabSelected' not in content:
            pass  # Not necessarily hidden
        # Hidden rows
        rows = re.findall(rb'<row[^>]+hidden="1"[^>]*/>', content)
        if rows:
            hidden.append(f'{len(rows)} hidden rows')
        return ', '.join(hidden)
