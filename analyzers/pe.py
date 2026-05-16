"""PE (Windows) binary analyzer — headers, sections, imports, packers, overlays."""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport

PE_MAGIC = b'MZ'
PE_SIGNATURE = b'PE\x00\x00'

# Machine types
MACHINE_TYPES = {
    0x014c: 'x86 (i386)', 0x0200: 'IA64', 0x8664: 'x86-64 (AMD64)',
    0x01c0: 'ARM', 0xaa64: 'ARM64', 0x0162: 'MIPS R3000',
    0x01F0: 'PowerPC', 0x0EBC: 'EFI Bytecode',
}

# Subsystems
SUBSYSTEMS = {
    1: 'Native', 2: 'Windows GUI', 3: 'Windows CUI', 7: 'POSIX CUI',
    9: 'Windows CE GUI', 10: 'EFI Application', 14: 'Xbox',
    16: 'Windows Boot Application',
}

# Section characteristics flags
SECTION_CHARS = {
    0x20: 'CODE', 0x40: 'INITIALIZED_DATA', 0x80: 'UNINITIALIZED_DATA',
    0x200: 'INFO', 0x1000000: 'DISCARDABLE', 0x2000000: 'NOT_CACHED',
    0x4000000: 'NOT_PAGED', 0x8000000: 'SHARED', 0x10000000: 'EXECUTE',
    0x20000000: 'READ', 0x40000000: 'WRITE',
}

SUSPICIOUS_IMPORTS = [
    'VirtualAlloc', 'VirtualProtect', 'CreateRemoteThread', 'WriteProcessMemory',
    'OpenProcess', 'NtCreateThread', 'RtlCreateUserThread', 'SetWindowsHookEx',
    'CreateThread', 'WinExec', 'ShellExecute', 'ShellExecuteEx',
    'URLDownloadToFile', 'InternetOpen', 'HttpOpenRequest', 'HttpSendRequest',
    'WSAStartup', 'socket', 'connect', 'recv', 'send',
    'RegCreateKey', 'RegSetValue', 'RegOpenKey',
    'CreateFile', 'WriteFile', 'CopyFile', 'MoveFile', 'DeleteFile',
    'IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'NtQueryInformationProcess',
    'GetProcAddress', 'LoadLibrary', 'GetModuleHandle',
    'CryptEncrypt', 'CryptDecrypt', 'CryptGenKey',
]

PACKER_SIGS = [
    (b'UPX0', 'UPX packer'),
    (b'UPX1', 'UPX packer'),
    (b'UPX2', 'UPX packer'),
    (b'.MPRESS1', 'MPRESS packer'),
    (b'.MPRESS2', 'MPRESS packer'),
    (b'PECompact', 'PECompact packer'),
    (b'PEPACK', 'PEPack packer'),
    (b'ASPack', 'ASPack packer'),
    (b'Petite', 'Petite packer'),
    (b'FSG!', 'FSG packer'),
    (b'yoda\'s', "Yoda's Protector"),
    (b'Themida', 'Themida protector'),
    (b'VMProtect', 'VMProtect'),
    (b'NsPack', 'NsPack packer'),
]

CTF_PATTERNS = [
    re.compile(rb'flag\{[^}]{1,100}\}', re.IGNORECASE),
    re.compile(rb'[A-Z]{2,8}\{[^}]{1,60}\}'),
    re.compile(rb'password\s*=\s*["\']?([^\x00\r\n"\']{1,40})', re.IGNORECASE),
]


def _read_str_pe(data: bytes, offset: int, maxlen: int = 256) -> str:
    end = data.find(b'\x00', offset, offset + maxlen)
    if end == -1:
        end = min(offset + maxlen, len(data))
    return data[offset:end].decode('utf-8', errors='replace')


class PeAnalyzer(Analyzer):
    name = 'pe'

    def supports(self, target: Path, file_type: str) -> bool:
        try:
            data = target.read_bytes()[:64]
            if data[:2] != PE_MAGIC:
                return False
            e_lfanew = struct.unpack_from('<I', data, 60)[0]
            return e_lfanew < target.stat().st_size
        except Exception:
            return False

    def run(self, target: Path, report: ScanReport) -> None:
        data = target.read_bytes()
        if len(data) < 64:
            return

        e_lfanew = struct.unpack_from('<I', data, 60)[0]
        if e_lfanew + 24 > len(data):
            return

        # Check PE signature
        if data[e_lfanew:e_lfanew + 4] != PE_SIGNATURE:
            return

        coff_offset = e_lfanew + 4
        machine = struct.unpack_from('<H', data, coff_offset)[0]
        num_sections = struct.unpack_from('<H', data, coff_offset + 2)[0]
        timestamp = struct.unpack_from('<I', data, coff_offset + 4)[0]
        opt_header_size = struct.unpack_from('<H', data, coff_offset + 16)[0]
        characteristics = struct.unpack_from('<H', data, coff_offset + 18)[0]

        is_dll = bool(characteristics & 0x2000)
        is_exe = bool(characteristics & 0x0002)

        machine_name = MACHINE_TYPES.get(machine, f'0x{machine:04x}')

        # Optional header
        opt_offset = coff_offset + 20
        pe_type = None
        subsystem = 0
        entry_point = 0
        image_base = 0
        if opt_header_size >= 28 and opt_offset + 28 <= len(data):
            magic = struct.unpack_from('<H', data, opt_offset)[0]
            pe_type = {0x10b: 'PE32', 0x20b: 'PE32+ (64-bit)', 0x107: 'ROM'}.get(magic, f'0x{magic:04x}')
            entry_point = struct.unpack_from('<I', data, opt_offset + 16)[0]
            if magic == 0x10b and opt_header_size >= 68:
                image_base = struct.unpack_from('<I', data, opt_offset + 28)[0]
                if opt_header_size >= 92:
                    subsystem = struct.unpack_from('<H', data, opt_offset + 68)[0]
            elif magic == 0x20b and opt_header_size >= 56:
                image_base = struct.unpack_from('<Q', data, opt_offset + 24)[0]
                if opt_header_size >= 84:
                    subsystem = struct.unpack_from('<H', data, opt_offset + 68)[0]

        from datetime import datetime, timezone
        try:
            ts_str = datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
        except Exception:
            ts_str = str(timestamp)

        report.add('binary', 'PE header parsed',
                   machine=machine_name, pe_type=pe_type,
                   is_dll=is_dll, is_exe=is_exe,
                   num_sections=num_sections,
                   entry_point=hex(entry_point),
                   image_base=hex(image_base),
                   subsystem=SUBSYSTEMS.get(subsystem, subsystem),
                   compile_timestamp=ts_str)

        # Parse sections
        sections = self._parse_sections(data, e_lfanew, num_sections, opt_header_size)
        section_info = [{'name': s['name'], 'vsize': s['vsize'], 'rsize': s['rsize'],
                         'entropy': round(s['entropy'], 3), 'flags': s['flags']} for s in sections]
        report.add('binary', 'PE sections parsed', sections=section_info)

        # High entropy sections (packed/encrypted)
        high_entropy = [s for s in sections if s['entropy'] > 7.0]
        if high_entropy:
            report.add('binary', 'High-entropy PE sections (possible packing/encryption)', severity='high',
                       sections=[{'name': s['name'], 'entropy': round(s['entropy'], 3)} for s in high_entropy])

        # Packer detection
        for sig, name in PACKER_SIGS:
            if sig in data[:4096] or any(sig in s['name'].encode() for s in sections):
                report.add('binary', f'Packer detected: {name}', severity='high',
                           hint=f'Unpack before analysis (e.g. upx -d for UPX)')

        # Import analysis
        imports = self._extract_imports(data, e_lfanew, opt_offset, pe_type or '')
        if imports:
            report.add('binary', 'PE imports found', count=sum(len(v) for v in imports.values()),
                       dlls=list(imports.keys())[:15])
            sus = [fn for fns in imports.values() for fn in fns if fn in SUSPICIOUS_IMPORTS]
            if sus:
                report.add('binary', 'Suspicious imports detected', severity='high', functions=sus[:20])

        # Overlay detection (data after last section)
        overlay = self._detect_overlay(data, sections)
        if overlay:
            report.add('binary', 'PE overlay detected (data after last section)', severity='high',
                       offset=hex(overlay['offset']), size=overlay['size'],
                       preview=overlay['preview'],
                       hint='May contain hidden file, appended data, or config')

        # Debug directory (PDB path)
        pdb = self._extract_pdb_path(data, e_lfanew, opt_offset, pe_type or '')
        if pdb:
            report.add('binary', 'PDB debug path found', severity='medium', pdb_path=pdb)

        # CTF flag hunting in all string data
        flags = []
        for pat in CTF_PATTERNS:
            for m in pat.finditer(data):
                flags.append(m.group().decode('utf-8', errors='replace'))
        if flags:
            report.add('strings', 'Potential flags/credentials in PE', severity='high',
                       matches=list(set(flags))[:10])

        # Resources section check
        rsrc = [s for s in sections if s['name'] == '.rsrc']
        if rsrc:
            report.add('binary', 'PE resources section present', severity='info',
                       hint='Use Resource Hacker or binwalk to inspect embedded resources')

        # Check for .NET
        if any(s['name'] in ('.text', '_CorExeMain', '_CorDllMain') for s in sections):
            if b'mscoree.dll' in data or b'_CorExeMain' in data:
                report.add('binary', '.NET assembly detected', severity='info',
                            hint='Use dotnet-decompiler (ILSpy, dnSpy, Ghidra with .NET plugin)')

    def _parse_sections(self, data: bytes, e_lfanew: int, num_sections: int, opt_size: int) -> list[dict]:
        sections = []
        section_table_offset = e_lfanew + 4 + 20 + opt_size
        for i in range(min(num_sections, 96)):
            off = section_table_offset + i * 40
            if off + 40 > len(data):
                break
            name = data[off:off + 8].rstrip(b'\x00').decode('utf-8', errors='replace')
            vsize = struct.unpack_from('<I', data, off + 8)[0]
            rva = struct.unpack_from('<I', data, off + 12)[0]
            rsize = struct.unpack_from('<I', data, off + 16)[0]
            raw_offset = struct.unpack_from('<I', data, off + 20)[0]
            chars = struct.unpack_from('<I', data, off + 36)[0]
            flags = [v for k, v in SECTION_CHARS.items() if chars & k]

            chunk = data[raw_offset:raw_offset + min(rsize, 65536)]
            from specter.utils.files import file_entropy
            entropy = file_entropy(chunk) if chunk else 0.0

            sections.append({
                'name': name, 'vsize': vsize, 'rva': rva,
                'rsize': rsize, 'raw_offset': raw_offset,
                'entropy': entropy, 'flags': flags,
            })
        return sections

    def _detect_overlay(self, data: bytes, sections: list[dict]) -> dict | None:
        if not sections:
            return None
        last_end = max((s['raw_offset'] + s['rsize'] for s in sections), default=0)
        if last_end < len(data) - 16:
            overlay_data = data[last_end:]
            return {
                'offset': last_end,
                'size': len(overlay_data),
                'preview': overlay_data[:32].hex(),
            }
        return None

    def _extract_imports(self, data: bytes, e_lfanew: int, opt_offset: int, pe_type: str) -> dict[str, list[str]]:
        imports: dict[str, list[str]] = {}
        try:
            # Get import directory RVA from data directory
            if pe_type == 'PE32' and opt_offset + 104 <= len(data):
                import_rva = struct.unpack_from('<I', data, opt_offset + 104)[0]
            elif 'PE32+' in pe_type and opt_offset + 120 <= len(data):
                import_rva = struct.unpack_from('<I', data, opt_offset + 120)[0]
            else:
                return imports

            if import_rva == 0:
                return imports

            # Simplified: scan for DLL names in data
            dll_pat = re.compile(rb'[A-Za-z0-9_\-]+\.dll', re.IGNORECASE)
            for m in dll_pat.finditer(data):
                dll = m.group().decode('ascii', errors='replace')
                if dll not in imports:
                    imports[dll] = []
        except Exception:
            pass
        return imports

    def _extract_pdb_path(self, data: bytes, e_lfanew: int, opt_offset: int, pe_type: str) -> str | None:
        # Look for PDB path as RSDS/NB10 debug record
        idx = data.find(b'RSDS')
        if idx != -1 and idx + 24 < len(data):
            pdb_start = idx + 24
            end = data.find(b'\x00', pdb_start, pdb_start + 512)
            if end != -1:
                return data[pdb_start:end].decode('utf-8', errors='replace')
        idx = data.find(b'NB10')
        if idx != -1 and idx + 16 < len(data):
            pdb_start = idx + 16
            end = data.find(b'\x00', pdb_start, pdb_start + 512)
            if end != -1:
                return data[pdb_start:end].decode('utf-8', errors='replace')
        return None
