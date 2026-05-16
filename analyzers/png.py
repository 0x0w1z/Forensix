"""PNG chunk analyzer — all chunk types, hidden data, appended bytes, CRC check."""
from __future__ import annotations

import hashlib
import re
import struct
import zlib
from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport

PNG_MAGIC = b'\x89PNG\r\n\x1a\n'
IEND_MAGIC = b'IEND\xaeB`\x82'

# Standard chunks — anything else is suspicious
STANDARD_CHUNKS = {
    'IHDR', 'PLTE', 'IDAT', 'IEND',         # Critical
    'tEXt', 'zTXt', 'iTXt',                  # Text
    'cHRM', 'gAMA', 'iCCP', 'sBIT', 'sRGB',  # Color
    'bKGD', 'hIST', 'pHYs', 'sPLT',          # Misc
    'tIME', 'tRNS',                           # Time & transparency
    'acTL', 'fcTL', 'fdAT',                   # APNG animation
    'oFFs', 'pCAL', 'sCAL', 'gIFg', 'gIFx',  # Extensions
    'sTER', 'dSIG',                           # 3D / signatures
    'vpAg', 'caNv', 'msOG', 'mkBT', 'mkBS',  # Private/vendor
}

CTF_PATTERNS = [
    re.compile(rb'flag\{[^}]{1,100}\}', re.IGNORECASE),
    re.compile(rb'[A-Z]{2,8}\{[^}]{1,60}\}'),
    re.compile(rb'password\s*[=:]\s*\S+', re.IGNORECASE),
]


class PngChunkAnalyzer(Analyzer):
    name = 'png-chunks'

    def supports(self, target: Path, file_type: str) -> bool:
        return file_type == 'png'

    def run(self, target: Path, report: ScanReport) -> None:
        data = target.read_bytes()
        if data[:8] != PNG_MAGIC:
            return

        chunks = self._parse_chunks(data)
        chunk_types = [c['type'] for c in chunks]

        report.add('png', 'PNG chunks parsed',
                   count=len(chunks),
                   types=list(dict.fromkeys(chunk_types))[:20])

        # Check IHDR
        ihdr = next((c for c in chunks if c['type'] == 'IHDR'), None)
        if ihdr and len(ihdr['payload']) >= 13:
            pl = ihdr['payload']
            width = struct.unpack_from('>I', pl, 0)[0]
            height = struct.unpack_from('>I', pl, 4)[0]
            bit_depth = pl[8]
            color_type = pl[9]
            interlace = pl[12]
            color_type_name = {
                0: 'Grayscale', 2: 'RGB', 3: 'Indexed', 4: 'Grayscale+Alpha', 6: 'RGBA'
            }.get(color_type, f'Unknown({color_type})')
            report.add('png', 'IHDR parsed',
                       width=width, height=height, bit_depth=bit_depth,
                       color_type=color_type_name, interlace=bool(interlace))
            if interlace:
                report.add('png', 'Interlaced PNG detected', severity='info',
                           hint='Interlace can sometimes hide data in ordering')

        # Suspicious / non-standard chunks
        suspicious = [c for c in chunks if c['type'] not in STANDARD_CHUNKS]
        if suspicious:
            report.add('png', 'Non-standard PNG chunks detected', severity='high',
                       chunks=[{'type': c['type'], 'size': c['length']} for c in suspicious[:10]])

        # Text chunks — common CTF hiding spot
        text_chunks: list[str] = []
        for chunk in chunks:
            ctype = chunk['type']
            payload = chunk['payload']
            if ctype == 'tEXt' and payload:
                text_chunks.append(payload.decode('utf-8', errors='replace'))
            elif ctype == 'zTXt' and b'\x00' in payload:
                try:
                    _, rest = payload.split(b'\x00', 1)
                    text_chunks.append(zlib.decompress(rest[1:]).decode('utf-8', errors='replace'))
                except Exception:
                    pass
            elif ctype == 'iTXt' and payload:
                # International text: keyword + compression + lang + translated + text
                text_chunks.append(payload.decode('utf-8', errors='replace')[:200])

        if text_chunks:
            report.add('png', 'PNG text chunks decoded', severity='high', text=text_chunks[:10])
            # Hunt for flags in text chunks
            combined = '\n'.join(text_chunks).encode()
            for pat in CTF_PATTERNS:
                for m in pat.finditer(combined):
                    report.add('png', 'Flag in PNG text chunk!', severity='high',
                               match=m.group().decode('utf-8', errors='replace'))

        # CRC validation
        bad_crcs = []
        for chunk in chunks:
            if chunk['type'] == 'IDAT':
                continue  # Skip for performance
            expected_crc = struct.unpack('>I', chunk['crc'])[0]
            actual_crc = zlib.crc32(chunk['type'].encode('ascii') + chunk['payload']) & 0xffffffff
            if expected_crc != actual_crc:
                bad_crcs.append({'type': chunk['type'], 'expected': hex(expected_crc), 'actual': hex(actual_crc)})
        if bad_crcs:
            report.add('png', 'PNG chunks with invalid CRC detected', severity='high',
                       chunks=bad_crcs[:10],
                       hint='Bad CRC may indicate modified chunk data or hidden content')

        # Check for data after IEND
        iend_pos = data.rfind(IEND_MAGIC)
        if iend_pos != -1:
            after_iend = data[iend_pos + len(IEND_MAGIC):]
            if after_iend.strip(b'\x00'):
                report.add('steg', 'Data appended after PNG IEND', severity='high',
                           size=len(after_iend),
                           preview_hex=after_iend[:32].hex(),
                           preview_ascii=after_iend[:32].decode('utf-8', errors='replace'))
                # Hunt flags in appended data
                for pat in CTF_PATTERNS:
                    for m in pat.finditer(after_iend):
                        report.add('steg', 'Flag in post-IEND data!', severity='high',
                                   match=m.group().decode('utf-8', errors='replace'))

        # APNG detection (animated PNG)
        if 'acTL' in chunk_types:
            actl = next(c for c in chunks if c['type'] == 'acTL')
            num_frames = struct.unpack_from('>I', actl['payload'], 0)[0] if len(actl['payload']) >= 4 else 0
            report.add('png', 'Animated PNG (APNG) detected', severity='medium',
                       frames=num_frames,
                       hint='Extract individual frames — some may contain hidden data')

        # Multiple IDAT chunks (unusual structure)
        idat_chunks = [c for c in chunks if c['type'] == 'IDAT']
        if len(idat_chunks) > 10:
            report.add('png', f'Unusual number of IDAT chunks ({len(idat_chunks)})', severity='medium')

        # PLTE chunk analysis for indexed PNGs
        plte = next((c for c in chunks if c['type'] == 'PLTE'), None)
        if plte:
            palette_colors = len(plte['payload']) // 3
            report.add('png', 'Palette (PLTE) found', colors=palette_colors)
            # Check for hidden channel — colors with same RGB triplets
            triples = list(zip(*(iter(plte['payload']),) * 3))
            from collections import Counter
            dupes = {t: c for t, c in Counter(triples).items() if c > 1}
            if dupes:
                report.add('steg', 'Duplicate palette entries — possible hidden channel', severity='medium',
                           duplicates=len(dupes))

        # Hunt flags in raw IDAT (decompressed)
        try:
            idat_data = b''.join(c['payload'] for c in idat_chunks)
            decompressed = zlib.decompress(idat_data)
            for pat in CTF_PATTERNS:
                for m in pat.finditer(decompressed):
                    report.add('png', 'Flag pattern in decompressed pixel data!', severity='high',
                               match=m.group().decode('utf-8', errors='replace'))
        except Exception:
            pass

    def _parse_chunks(self, data: bytes) -> list[dict]:
        chunks = []
        offset = 8  # Skip PNG magic
        while offset + 12 <= len(data):
            if offset + 4 > len(data):
                break
            length = struct.unpack_from('>I', data, offset)[0]
            if offset + 12 + length > len(data):
                break
            chunk_type_bytes = data[offset + 4:offset + 8]
            chunk_type = chunk_type_bytes.decode('ascii', errors='replace')
            payload = data[offset + 8:offset + 8 + length]
            crc = data[offset + 8 + length:offset + 12 + length]
            chunks.append({
                'type': chunk_type,
                'length': length,
                'payload': payload,
                'crc': crc,
            })
            offset += 12 + length
            if chunk_type == 'IEND':
                break
        return chunks
