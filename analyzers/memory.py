"""Memory dump analyzer — process artifacts, credential patterns, flag hunting."""
from __future__ import annotations

import re
import struct
from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport
from specter.utils.files import extract_strings, file_entropy

# Memory dump heuristics
WIN_MAGIC_PE = b'MZ'
LIN_MAGIC_ELF = b'\x7fELF'
KDBG_SIG = b'KDBG'
POOL_TAGS = [b'Proc', b'Thre', b'File', b'Driv', b'Muta', b'Even', b'Sema', b'Port']

CTF_FLAG_PATTERNS = [
    re.compile(rb'flag\{[^}\x00]{1,100}\}', re.IGNORECASE),
    re.compile(rb'[A-Z]{2,8}\{[^}\x00]{1,60}\}'),
    re.compile(rb'CTF\{[^}\x00]{1,60}\}'),
    re.compile(rb'picoCTF\{[^}\x00]{1,60}\}', re.IGNORECASE),
    re.compile(rb'DUCTF\{[^}\x00]{1,60}\}', re.IGNORECASE),
    re.compile(rb'HTB\{[^}\x00]{1,60}\}', re.IGNORECASE),
    re.compile(rb'THM\{[^}\x00]{1,60}\}', re.IGNORECASE),
]

CREDENTIAL_PATTERNS = [
    (re.compile(rb'password\s*[=:]\s*([^\x00\r\n]{1,80})', re.IGNORECASE), 'password'),
    (re.compile(rb'passwd\s*[=:]\s*([^\x00\r\n]{1,80})', re.IGNORECASE), 'passwd'),
    (re.compile(rb'secret\s*[=:]\s*([^\x00\r\n]{1,80})', re.IGNORECASE), 'secret'),
    (re.compile(rb'api[_\-]?key\s*[=:]\s*([^\x00\r\n]{1,80})', re.IGNORECASE), 'api_key'),
    (re.compile(rb'token\s*[=:]\s*([^\x00\r\n]{1,80})', re.IGNORECASE), 'token'),
    (re.compile(rb'Authorization:\s*(?:Bearer|Basic)\s+([^\x00\r\n]{1,100})', re.IGNORECASE), 'auth_header'),
]

INTERESTING_STRINGS = [
    re.compile(rb'https?://[^\x00\r\n\s]{8,200}'),
    re.compile(rb'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}'),  # emails
    re.compile(rb'\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b'),  # IPv4 addresses
    re.compile(rb'[0-9a-fA-F]{32}'),  # MD5-like hashes
    re.compile(rb'[0-9a-fA-F]{40}'),  # SHA1-like hashes
    re.compile(rb'[0-9a-fA-F]{64}'),  # SHA256-like hashes
    re.compile(rb'(?:ssh-rsa|ssh-ed25519|ecdsa-sha2)[^\x00\r\n]{20,400}'),
    re.compile(rb'-----BEGIN (?:RSA |EC )?(?:PRIVATE|PUBLIC) KEY-----'),
    re.compile(rb'-----BEGIN CERTIFICATE-----'),
]

# Windows process name patterns
WIN_PROCESS_NAMES = [
    b'lsass.exe', b'winlogon.exe', b'cmd.exe', b'powershell.exe',
    b'explorer.exe', b'svchost.exe', b'services.exe', b'csrss.exe',
    b'smss.exe', b'wininit.exe', b'System', b'ntoskrnl.exe',
]

CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB chunks for large dumps


class MemoryAnalyzer(Analyzer):
    name = 'memory'

    def supports(self, target: Path, file_type: str) -> bool:
        # Heuristic: large binary files without recognized format
        size = target.stat().st_size
        if size < 1024 * 1024:  # Less than 1 MB, unlikely to be a memory dump
            return False
        suffix = target.suffix.lower()
        if suffix in {'.mem', '.raw', '.dmp', '.vmem', '.lime', '.dump', '.img'}:
            return True
        # Large files with no recognized extension that aren't archives/images
        if file_type in {'unknown', 'raw', 'binary'} and size > 64 * 1024 * 1024:
            return True
        return False

    def run(self, target: Path, report: ScanReport) -> None:
        size = target.stat().st_size
        report.add('memory', 'Memory dump detected', size_mb=round(size / 1024 / 1024, 2))

        # Read in chunks to avoid OOM on large dumps
        flags_found: list[str] = []
        creds_found: list[dict] = []
        interesting: list[dict] = []
        process_names: list[str] = []
        pe_headers: int = 0
        elf_headers: int = 0
        pool_hits: dict[str, int] = {}

        with open(target, 'rb') as f:
            chunk_num = 0
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                base_offset = chunk_num * CHUNK_SIZE

                # CTF flag hunting
                for pat in CTF_FLAG_PATTERNS:
                    for m in pat.finditer(chunk):
                        val = m.group().decode('utf-8', errors='replace')
                        if val not in flags_found:
                            flags_found.append(val)

                # Credential hunting
                for pat, label in CREDENTIAL_PATTERNS:
                    for m in pat.finditer(chunk):
                        val = m.group(1).decode('utf-8', errors='replace').strip()
                        if len(val) > 3 and not any(c['value'] == val for c in creds_found):
                            creds_found.append({'type': label, 'value': val[:80], 'offset': hex(base_offset + m.start())})
                        if len(creds_found) >= 20:
                            break

                # Interesting strings
                for pat in INTERESTING_STRINGS:
                    for m in pat.finditer(chunk):
                        val = m.group().decode('utf-8', errors='replace')
                        entry = {'value': val[:120], 'offset': hex(base_offset + m.start())}
                        if entry not in interesting and len(interesting) < 30:
                            interesting.append(entry)

                # PE/ELF header counting (indicates loaded modules)
                pe_headers += chunk.count(WIN_MAGIC_PE + b'\x90') + chunk.count(WIN_MAGIC_PE + b'\x00')
                elf_headers += chunk.count(LIN_MAGIC_ELF)

                # Windows pool tags
                for tag in POOL_TAGS:
                    count = chunk.count(tag)
                    if count:
                        pool_hits[tag.decode()] = pool_hits.get(tag.decode(), 0) + count

                # Windows process names
                for proc in WIN_PROCESS_NAMES:
                    if proc in chunk and proc.decode() not in process_names:
                        process_names.append(proc.decode())

                chunk_num += 1
                if chunk_num > 64:  # Cap at 256 MB analysis
                    report.add('memory', 'Analysis capped at 256 MB', severity='info')
                    break

        if flags_found:
            report.add('memory', 'FLAG STRINGS FOUND IN MEMORY DUMP', severity='high',
                       flags=list(set(flags_found))[:20])

        if creds_found:
            report.add('memory', 'Credential-like strings found', severity='high',
                       credentials=creds_found[:15])

        if interesting:
            report.add('memory', 'Interesting strings found', severity='medium',
                       items=interesting[:20])

        if process_names:
            report.add('memory', 'Windows process names detected', severity='info',
                       processes=process_names,
                       hint='Try volatility2/3 for full process listing: vol.py -f <dump> pslist')

        if pool_hits:
            report.add('memory', 'Windows pool tags detected', severity='info',
                       pool_tags=pool_hits,
                       hint='Likely Windows memory dump — use Volatility for analysis')

        if pe_headers > 5:
            report.add('memory', 'Multiple PE headers detected', severity='medium',
                       count=pe_headers,
                       hint='May be a Windows memory dump with loaded DLLs')

        if elf_headers > 5:
            report.add('memory', 'Multiple ELF headers detected', severity='medium',
                       count=elf_headers,
                       hint='May be a Linux memory dump')

        # Detect Volatility profile hints
        if b'KDBG' in target.read_bytes()[:1024 * 1024]:
            report.add('memory', 'KDBG signature found', severity='high',
                       hint='Windows kernel debugger block — try: vol.py imageinfo')

        report.add('memory', 'Volatility usage hints', severity='info',
                   commands=[
                       'volatility -f <dump> imageinfo',
                       'volatility -f <dump> --profile=<PROFILE> pslist',
                       'volatility -f <dump> --profile=<PROFILE> pstree',
                       'volatility -f <dump> --profile=<PROFILE> netscan',
                       'volatility -f <dump> --profile=<PROFILE> filescan',
                       'volatility -f <dump> --profile=<PROFILE> dumpfiles -D ./out',
                       'volatility -f <dump> --profile=<PROFILE> cmdscan',
                       'volatility -f <dump> --profile=<PROFILE> clipboard',
                       'volatility -f <dump> --profile=<PROFILE> hashdump',
                       'volatility -f <dump> --profile=<PROFILE> printkey',
                       'vol3 -f <dump> windows.pslist',
                       'vol3 -f <dump> windows.dumpfiles',
                   ])
