"""General-purpose analyzer — fingerprinting, strings, encodings, XOR, patterns."""
from __future__ import annotations

import re
from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport
from specter.utils.files import (
    detect_encoded_blobs, extract_strings, file_entropy,
    read_head, sha256_file, size_bytes, xor_single_byte_best,
)

# Flag formats seen across major CTF platforms
FLAG_PATTERNS = [
    re.compile(rb'flag\{[^}]{1,120}\}', re.IGNORECASE),
    re.compile(rb'CTF\{[^}]{1,120}\}', re.IGNORECASE),
    re.compile(rb'picoCTF\{[^}]{1,120}\}', re.IGNORECASE),
    re.compile(rb'DUCTF\{[^}]{1,120}\}', re.IGNORECASE),
    re.compile(rb'HTB\{[^}]{1,120}\}', re.IGNORECASE),
    re.compile(rb'THM\{[^}]{1,120}\}', re.IGNORECASE),
    re.compile(rb'CSAW\{[^}]{1,120}\}', re.IGNORECASE),
    re.compile(rb'TMCTF\{[^}]{1,120}\}', re.IGNORECASE),
    re.compile(rb'inctf\{[^}]{1,120}\}', re.IGNORECASE),
    re.compile(rb'[A-Z]{2,8}\{[^}\x00]{3,80}\}'),
]

# URL-like and embedded secrets
SECRET_PATTERNS = [
    re.compile(rb'(?:password|passwd|pwd)\s*[=:]\s*([^\r\n\x00]{1,60})', re.IGNORECASE),
    re.compile(rb'(?:api[_\-]?key|apikey)\s*[=:]\s*([^\r\n\x00]{1,60})', re.IGNORECASE),
    re.compile(rb'(?:secret|token)\s*[=:]\s*([^\r\n\x00]{1,60})', re.IGNORECASE),
    re.compile(rb'https?://[^\s\x00]{8,200}'),
    re.compile(rb'-----BEGIN (?:RSA |EC )?(?:PRIVATE|PUBLIC) KEY-----'),
    re.compile(rb'[0-9a-fA-F]{40}'),  # SHA1 / git hash
    re.compile(rb'[0-9a-fA-F]{64}'),  # SHA256
]

# Common encodings to check
BASE64_RE = re.compile(rb'(?:[A-Za-z0-9+/]{4}){3,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?')
BASE32_RE = re.compile(rb'[A-Z2-7]{8,}={0,6}')
HEX_RE = re.compile(rb'\b(?:[0-9a-fA-F]{2}){8,}\b')
BINARY_RE = re.compile(rb'(?:[01]{8}\s?){4,}')
MORSE_RE = re.compile(rb'(?:[-. ]+[/ ]+){2,}')
JWT_RE = re.compile(rb'eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+')


class GeneralAnalyzer(Analyzer):
    name = 'general'

    def supports(self, target: Path, file_type: str) -> bool:
        return target.is_file()

    def run(self, target: Path, report: ScanReport) -> None:
        data = read_head(target)
        entropy = round(file_entropy(data), 4)

        report.add('general', 'File fingerprinted',
                   sha256=sha256_file(target),
                   size=size_bytes(target),
                   entropy=entropy)

        # Entropy classification
        if entropy > 7.9:
            report.add('general', 'Very high entropy — likely compressed or encrypted', severity='high',
                       entropy=entropy, hint='Try: file, binwalk, or check if password-protected')
        elif entropy > 7.0:
            report.add('general', 'High entropy section detected', severity='medium', entropy=entropy)

        # Strings
        strings = extract_strings(data, limit=200)
        if strings:
            report.add('strings', 'Printable strings discovered', count=len(strings), sample=strings[:15])

        # Flag hunting
        flags = []
        for pat in FLAG_PATTERNS:
            for m in pat.finditer(data):
                val = m.group().decode('utf-8', errors='replace')
                if val not in flags:
                    flags.append(val)
        if flags:
            report.add('strings', 'FLAG FORMAT STRINGS DETECTED', severity='high',
                       flags=flags[:20])

        # Secrets / credentials
        secrets = []
        for pat in SECRET_PATTERNS:
            for m in pat.finditer(data):
                val = m.group().decode('utf-8', errors='replace')[:80]
                if val not in secrets:
                    secrets.append(val)
        if secrets:
            report.add('strings', 'Potential secrets/credentials found', severity='high',
                       matches=secrets[:10])

        # Standard encodings
        encoded = detect_encoded_blobs(data)
        enc_report = {}
        if encoded['base64']:
            enc_report['base64'] = encoded['base64'][:5]
        if encoded['hex']:
            enc_report['hex'] = encoded['hex'][:5]

        # Additional encoding detections
        b32_hits = [m.group().decode('ascii', errors='ignore') for m in BASE32_RE.finditer(data)]
        if b32_hits:
            enc_report['base32'] = b32_hits[:3]

        bin_hits = [m.group().decode('ascii', errors='ignore') for m in BINARY_RE.finditer(data)]
        if bin_hits:
            enc_report['binary'] = bin_hits[:3]

        morse_hits = [m.group().decode('ascii', errors='ignore') for m in MORSE_RE.finditer(data)]
        if morse_hits:
            enc_report['morse'] = morse_hits[:3]

        jwt_hits = [m.group().decode('ascii', errors='ignore') for m in JWT_RE.finditer(data)]
        if jwt_hits:
            enc_report['jwt'] = jwt_hits[:3]

        if enc_report:
            report.add('encoding', 'Encoded blob candidates detected', severity='medium', **enc_report)

        # XOR single-byte bruteforce — flag-aware
        xor_rows = xor_single_byte_best(data[:1024], top=5)
        suspicious_xor = [
            row for row in xor_rows
            if any(kw in str(row.get('preview', '')).lower() for kw in ('flag', 'ctf', 'htb', 'thm', '{'))
        ]
        if suspicious_xor:
            report.add('crypto', 'Single-byte XOR produced flag-like plaintext', severity='high',
                       candidates=suspicious_xor)
        elif xor_rows and xor_rows[0].get('score', 0) > 50:
            report.add('crypto', 'XOR analysis — top candidates', candidates=xor_rows[:3])

        # Null-byte padding (common in steganography)
        null_ratio = data.count(b'\x00') / max(1, len(data))
        if null_ratio > 0.3:
            report.add('steg', 'High null-byte ratio detected', severity='medium',
                       null_ratio=round(null_ratio, 4),
                       hint='May indicate padding or zero-filled steganography channel')

        # Repeated pattern detection (possible encoding artifact)
        if len(data) > 16:
            pattern_hit = self._check_repeating(data[:512])
            if pattern_hit:
                report.add('crypto', 'Repeating byte pattern detected', severity='medium',
                           pattern=pattern_hit.hex(), hint='May be repeating-key XOR')

    def _check_repeating(self, data: bytes) -> bytes | None:
        """Detect short repeating byte patterns (key hint for XOR)."""
        for key_len in range(2, 32):
            if len(data) < key_len * 4:
                break
            key = data[:key_len]
            matches = sum(
                1 for i in range(0, min(len(data) - key_len, 256), key_len)
                if data[i:i + key_len] == key
            )
            if matches >= 4:
                return key
        return None
