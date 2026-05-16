"""SQLite database analyzer — tables, hidden data, deleted records, flag hunting."""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport

SQLITE_MAGIC = b'SQLite format 3\x00'

CTF_PATTERNS = [
    re.compile(rb'flag\{[^}]{1,100}\}', re.IGNORECASE),
    re.compile(rb'[A-Z]{2,8}\{[^}]{1,60}\}'),
    re.compile(rb'password\s*[=:]\s*\S+', re.IGNORECASE),
]


class SqliteAnalyzer(Analyzer):
    name = 'sqlite'

    def supports(self, target: Path, file_type: str) -> bool:
        try:
            return target.read_bytes()[:16] == SQLITE_MAGIC
        except Exception:
            return False

    def run(self, target: Path, report: ScanReport) -> None:
        data = target.read_bytes()
        if len(data) < 100:
            return

        # Parse header
        page_size = struct.unpack_from('>H', data, 16)[0]
        if page_size == 1:
            page_size = 65536
        write_ver = data[18]
        read_ver = data[19]
        num_pages = struct.unpack_from('>I', data, 28)[0]
        text_encoding = struct.unpack_from('>I', data, 56)[0]
        user_version = struct.unpack_from('>I', data, 60)[0]
        schema_format = struct.unpack_from('>I', data, 44)[0]

        encoding_name = {1: 'UTF-8', 2: 'UTF-16LE', 3: 'UTF-16BE'}.get(text_encoding, 'unknown')

        report.add('database', 'SQLite header parsed',
                   page_size=page_size, num_pages=num_pages,
                   text_encoding=encoding_name, user_version=user_version,
                   schema_format=schema_format)

        # Try to open with sqlite3 module
        tables_found, records = self._read_with_sqlite3(target)
        if tables_found:
            report.add('database', 'SQLite tables found', tables=tables_found)

        if records:
            report.add('database', 'SQLite record samples', severity='medium',
                       records=records[:20])

        # Hunt for flags in raw data
        flags_found = []
        for pat in CTF_PATTERNS:
            for m in pat.finditer(data):
                val = m.group().decode('utf-8', errors='replace')
                if val not in flags_found:
                    flags_found.append(val)

        if flags_found:
            report.add('database', 'Flag/credential patterns found in SQLite', severity='high',
                       matches=list(set(flags_found))[:10])

        # Check for WAL file (Write-Ahead Log)
        wal_path = target.with_suffix('.db-wal') if target.suffix == '.db' else Path(str(target) + '-wal')
        if wal_path.exists():
            report.add('database', 'SQLite WAL file found', severity='medium',
                       wal_path=str(wal_path),
                       hint='WAL may contain deleted/uncommitted records')

        # Check for journal file
        journal_path = Path(str(target) + '-journal')
        if journal_path.exists():
            report.add('database', 'SQLite journal file found', severity='medium',
                       journal_path=str(journal_path),
                       hint='Journal may contain previously deleted data')

        # Detect freelist pages (deleted data)
        freelist_trunk = struct.unpack_from('>I', data, 32)[0]
        freelist_count = struct.unpack_from('>I', data, 36)[0]
        if freelist_count > 0:
            report.add('database', 'SQLite freelist pages detected', severity='medium',
                       freelist_pages=freelist_count,
                       hint='Freelist pages may contain deleted records — use sqlite-dissect or forensic tools')

        # Search for strings in raw SQLite file (catches deleted data)
        import re as _re
        string_pat = _re.compile(rb'[\x20-\x7e]{6,}')
        strings = [m.group().decode('utf-8', errors='replace') for m in string_pat.finditer(data)]
        interesting_strings = [s for s in strings
                                if any(kw in s.lower() for kw in ('flag', 'pass', 'secret', 'admin', 'key', 'token', 'auth'))]
        if interesting_strings:
            report.add('database', 'Interesting strings in SQLite raw data', severity='medium',
                       strings=list(set(interesting_strings))[:15])

    def _read_with_sqlite3(self, target: Path) -> tuple[list[str], list[str]]:
        try:
            import sqlite3
            conn = sqlite3.connect(str(target))
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # Get table names
            cursor.execute("SELECT name, sql FROM sqlite_master WHERE type='table'")
            tables_raw = cursor.fetchall()
            tables = [row[0] for row in tables_raw]
            schemas = {row[0]: row[1] for row in tables_raw}

            records: list[str] = []
            for table in tables[:10]:
                try:
                    # Get column names
                    cursor.execute(f'SELECT * FROM "{table}" LIMIT 5')
                    rows = cursor.fetchall()
                    col_names = [d[0] for d in cursor.description] if cursor.description else []
                    for row in rows:
                        record = ', '.join(f'{col}={val!r}' for col, val in zip(col_names, row))
                        records.append(f'[{table}] {record}')
                except Exception:
                    records.append(f'[{table}] (read error)')

            # Also check views
            cursor.execute("SELECT name FROM sqlite_master WHERE type='view'")
            views = [row[0] for row in cursor.fetchall()]
            if views:
                tables.append(f'VIEWS: {", ".join(views)}')

            conn.close()
            return tables, records
        except Exception as exc:
            return [], [f'sqlite3 read error: {exc}']
