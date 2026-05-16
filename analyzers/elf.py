"""ELF binary analyzer — sections, symbols, imports, suspicious patterns."""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport

# ELF magic
ELF_MAGIC = b'\x7fELF'

# Section types
SHT = {0: 'NULL', 1: 'PROGBITS', 2: 'SYMTAB', 3: 'STRTAB', 4: 'RELA',
       5: 'HASH', 6: 'DYNAMIC', 7: 'NOTE', 8: 'NOBITS', 9: 'REL',
       11: 'DYNSYM', 14: 'INIT_ARRAY', 15: 'FINI_ARRAY'}

# Program header types
PT = {0: 'NULL', 1: 'LOAD', 2: 'DYNAMIC', 3: 'INTERP', 4: 'NOTE',
      5: 'SHLIB', 6: 'PHDR', 7: 'TLS'}

SUSPICIOUS_STRINGS = [
    b'system', b'execve', b'execl', b'popen', b'/bin/sh', b'/bin/bash',
    b'ptrace', b'mprotect', b'mmap', b'dlopen', b'dlsym',
    b'setuid', b'setgid', b'chmod', b'chown',
    b'socket', b'connect', b'bind', b'listen', b'recv', b'send',
    b'fork', b'clone', b'prctl',
    b'strcpy', b'strcat', b'gets', b'sprintf',  # unsafe functions
    b'UPX', b'upx', b'packed',  # packers
    b'MPRESS', b'themida',
]

CTF_PATTERNS = [
    rb'flag\{[^}]{1,100}\}',
    rb'FLAG\{[^}]{1,100}\}',
    rb'CTF\{[^}]{1,100}\}',
    rb'[A-Z]{2,8}\{[^}]{1,50}\}',
    rb'password\s*[=:]\s*\S+',
    rb'secret\s*[=:]\s*\S+',
    rb'key\s*[=:]\s*\S+',
]


def _read_str(data: bytes, offset: int, maxlen: int = 256) -> str:
    end = data.find(b'\x00', offset, offset + maxlen)
    if end == -1:
        end = min(offset + maxlen, len(data))
    return data[offset:end].decode('utf-8', errors='replace')


class ElfAnalyzer(Analyzer):
    name = 'elf'

    def supports(self, target: Path, file_type: str) -> bool:
        if target.stat().st_size < 64:
            return False
        try:
            return target.read_bytes()[:4] == ELF_MAGIC
        except Exception:
            return False

    def run(self, target: Path, report: ScanReport) -> None:
        data = target.read_bytes()
        if len(data) < 64:
            return

        # Parse ELF header
        ei_class = data[4]  # 1=32-bit, 2=64-bit
        ei_data = data[5]   # 1=LE, 2=BE
        ei_type = data[16]  # 2=ET_EXEC, 3=ET_DYN
        ei_machine = struct.unpack_from('<H', data, 18)[0]

        bits = '64-bit' if ei_class == 2 else '32-bit'
        endian = 'little' if ei_data == 1 else 'big'
        elf_type = {1: 'relocatable', 2: 'executable', 3: 'shared', 4: 'core'}.get(ei_type, f'unknown({ei_type})')
        arch = {
            0x03: 'x86', 0x3E: 'x86-64', 0x28: 'ARM', 0xB7: 'AArch64',
            0x08: 'MIPS', 0x14: 'PowerPC', 0x16: 'S390', 0x32: 'IA-64',
        }.get(ei_machine, f'0x{ei_machine:02x}')

        report.add('binary', 'ELF header parsed', bits=bits, endian=endian, type=elf_type, arch=arch, severity='info')

        # Parse sections
        sections = self._parse_sections(data, ei_class, ei_data)
        section_names = [s['name'] for s in sections]
        report.add('binary', 'ELF sections found', count=len(sections), names=section_names[:20])

        # Detect packers / stripped
        has_symtab = any(s['type_name'] == 'SYMTAB' for s in sections)
        has_debug = any(s['name'].startswith('.debug') for s in sections)
        has_upx = any('upx' in s['name'].lower() or 'UPX' in s['name'] for s in sections)

        if has_upx:
            report.add('binary', 'UPX packer detected', severity='high',
                       hint='Try: upx -d <file> to unpack before analysis')
        if not has_symtab:
            report.add('binary', 'Binary is stripped (no symbol table)', severity='medium')
        if has_debug:
            report.add('binary', 'Debug symbols present', severity='info',
                       hint='Contains .debug_* sections — great for reverse engineering')

        # Extract .rodata / .data strings
        strings_found = self._extract_section_strings(data, sections)
        if strings_found:
            report.add('strings', 'Strings from ELF sections', count=len(strings_found),
                       sample=strings_found[:15], severity='info')

        # Check for CTF flag patterns
        flags = []
        for pat in CTF_PATTERNS:
            for m in re.finditer(pat, data):
                flags.append(m.group().decode('utf-8', errors='replace'))
        if flags:
            report.add('strings', 'Potential flag/credential strings', severity='high',
                       matches=list(set(flags))[:10])

        # Check for suspicious function imports
        suspicious = [s.decode('utf-8', errors='replace') for s in SUSPICIOUS_STRINGS
                      if s in data]
        if suspicious:
            report.add('binary', 'Suspicious library calls detected', severity='medium',
                       functions=suspicious[:20])

        # Check for interesting sections
        interesting_sections = [s for s in sections
                                 if s['name'] not in ('', '.text', '.data', '.bss', '.rodata',
                                                       '.plt', '.got', '.got.plt', '.dynamic',
                                                       '.dynsym', '.dynstr', '.rela.plt', '.rela.dyn',
                                                       '.eh_frame', '.eh_frame_hdr', '.shstrtab',
                                                       '.symtab', '.strtab', '.note.ABI-tag',
                                                       '.note.gnu.build-id', '.gnu.hash',
                                                       '.gnu.version', '.gnu.version_r', '.interp',
                                                       '.init', '.fini', '.init_array', '.fini_array')]
        if interesting_sections:
            report.add('binary', 'Unusual ELF sections detected', severity='medium',
                       sections=[{'name': s['name'], 'size': s['size']} for s in interesting_sections[:10]])

        # Notes section
        notes = self._parse_notes(data, sections)
        if notes:
            report.add('binary', 'ELF notes found', notes=notes[:5])

    def _parse_sections(self, data: bytes, ei_class: int, ei_data: int) -> list[dict[str, Any]]:
        sections: list[dict[str, Any]] = []
        try:
            fmt = '<' if ei_data == 1 else '>'
            if ei_class == 2:  # 64-bit
                e_shoff = struct.unpack_from(f'{fmt}Q', data, 40)[0]
                e_shentsize = struct.unpack_from(f'{fmt}H', data, 58)[0]
                e_shnum = struct.unpack_from(f'{fmt}H', data, 60)[0]
                e_shstrndx = struct.unpack_from(f'{fmt}H', data, 62)[0]
                sh_fmt = f'{fmt}IIQQQQIIQQ'
                sh_size = 64
            else:  # 32-bit
                e_shoff = struct.unpack_from(f'{fmt}I', data, 32)[0]
                e_shentsize = struct.unpack_from(f'{fmt}H', data, 46)[0]
                e_shnum = struct.unpack_from(f'{fmt}H', data, 48)[0]
                e_shstrndx = struct.unpack_from(f'{fmt}H', data, 50)[0]
                sh_fmt = f'{fmt}IIIIIIIIII'
                sh_size = 40

            if e_shoff == 0 or e_shnum == 0 or e_shoff + e_shnum * sh_size > len(data):
                return sections

            # Get section name string table
            shstr_entry_offset = e_shoff + e_shstrndx * sh_size
            if ei_class == 2:
                shstr_offset = struct.unpack_from(f'{fmt}Q', data, shstr_entry_offset + 24)[0]
            else:
                shstr_offset = struct.unpack_from(f'{fmt}I', data, shstr_entry_offset + 16)[0]

            for i in range(min(e_shnum, 256)):
                entry_off = e_shoff + i * sh_size
                if entry_off + sh_size > len(data):
                    break
                vals = struct.unpack_from(sh_fmt, data, entry_off)
                sh_name_idx = vals[0]
                sh_type = vals[1]
                if ei_class == 2:
                    sh_offset = vals[4]
                    sh_size_val = vals[5]
                else:
                    sh_offset = vals[4]
                    sh_size_val = vals[5]

                name = _read_str(data, shstr_offset + sh_name_idx) if shstr_offset else f'[{i}]'
                sections.append({
                    'name': name,
                    'type': sh_type,
                    'type_name': SHT.get(sh_type, f'SHT_{sh_type}'),
                    'offset': sh_offset,
                    'size': sh_size_val,
                })
        except Exception:
            pass
        return sections

    def _extract_section_strings(self, data: bytes, sections: list[dict[str, Any]]) -> list[str]:
        strings: list[str] = []
        target_sections = ['.rodata', '.data', '.comment', '.note', '.dynstr', '.strtab']
        pat = re.compile(rb'[\x20-\x7e]{5,}')
        for s in sections:
            if s['name'] not in target_sections:
                continue
            off, size = s['offset'], s['size']
            if off == 0 or size == 0 or off + size > len(data):
                continue
            chunk = data[off:off + min(size, 65536)]
            for m in pat.finditer(chunk):
                val = m.group().decode('utf-8', errors='replace')
                if val not in strings:
                    strings.append(val)
                if len(strings) >= 100:
                    return strings
        return strings

    def _parse_notes(self, data: bytes, sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
        notes: list[dict[str, Any]] = []
        for s in sections:
            if s['type_name'] != 'NOTE':
                continue
            off, size = s['offset'], s['size']
            if off == 0 or size < 12 or off + size > len(data):
                continue
            pos = off
            while pos + 12 <= off + size:
                namesz, descsz, ntype = struct.unpack_from('<III', data, pos)
                pos += 12
                name = data[pos:pos + namesz].rstrip(b'\x00').decode('utf-8', errors='replace')
                pos += (namesz + 3) & ~3
                desc_hex = data[pos:pos + descsz].hex()
                pos += (descsz + 3) & ~3
                notes.append({'name': name, 'type': ntype, 'desc_hex': desc_hex[:40]})
        return notes
