"""Comprehensive encoding detection and decoding for CTF forensics."""
from __future__ import annotations

import base64
import binascii
import re
import string
import urllib.parse
from typing import Any

# ---------------------------------------------------------------------------
# Morse code
# ---------------------------------------------------------------------------

MORSE_MAP: dict[str, str] = {
    '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E',
    '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J',
    '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O',
    '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T',
    '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y',
    '--..': 'Z', '-----': '0', '.----': '1', '..---': '2', '...--': '3',
    '....-': '4', '.....': '5', '-....': '6', '--...': '7', '---..': '8',
    '----.': '9', '.-.-.-': '.', '--..--': ',', '..--..': '?',
    '.----.': "'", '-.-.--': '!', '-..-.': '/', '-.--.': '(',
    '-.--.-': ')', '.-...': '&', '---...': ':', '-.-.-.': ';',
    '-...-': '=', '.-.-.': '+', '-....-': '-', '..--.-': '_',
    '.-..-.': '"', '...-..-': '$', '.--.-.': '@', '...---...': 'SOS',
}

MORSE_MAP_REV = {v: k for k, v in MORSE_MAP.items()}


def morse_decode(text: str) -> str:
    """Decode Morse code. Words separated by '/' or double space."""
    text = text.strip()
    # Normalize: replace '/' with word boundary
    words = re.split(r'\s*/\s*|\s{2,}', text)
    decoded_words = []
    for word in words:
        chars = word.split()
        decoded_words.append(''.join(MORSE_MAP.get(c, '?') for c in chars))
    return ' '.join(decoded_words)


def morse_encode(text: str) -> str:
    """Encode text to Morse code."""
    words = text.upper().split()
    return ' / '.join(
        ' '.join(MORSE_MAP_REV.get(ch, '?') for ch in word)
        for word in words
    )


# ---------------------------------------------------------------------------
# Base encodings
# ---------------------------------------------------------------------------

def try_base64(data: str | bytes) -> dict[str, Any]:
    if isinstance(data, str):
        data = data.encode()
    data = data.strip()
    result: dict[str, Any] = {'ok': False}
    # Pad if needed
    padded = data + b'=' * (-len(data) % 4)
    try:
        decoded = base64.b64decode(padded)
        result.update({'ok': True, 'decoded_bytes': decoded, 'preview': decoded[:80].decode('utf-8', errors='replace')})
    except Exception:
        pass
    return result


def try_base64_urlsafe(data: str | bytes) -> dict[str, Any]:
    if isinstance(data, str):
        data = data.encode()
    data = data.strip()
    result: dict[str, Any] = {'ok': False}
    padded = data + b'=' * (-len(data) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
        result.update({'ok': True, 'decoded_bytes': decoded, 'preview': decoded[:80].decode('utf-8', errors='replace')})
    except Exception:
        pass
    return result


def try_base32(data: str | bytes) -> dict[str, Any]:
    if isinstance(data, str):
        data = data.encode()
    data = data.strip().upper()
    padded = data + b'=' * (-len(data) % 8)
    result: dict[str, Any] = {'ok': False}
    try:
        decoded = base64.b32decode(padded)
        result.update({'ok': True, 'decoded_bytes': decoded, 'preview': decoded[:80].decode('utf-8', errors='replace')})
    except Exception:
        pass
    return result


def try_base16(data: str | bytes) -> dict[str, Any]:
    if isinstance(data, str):
        data = data.encode()
    data = data.strip()
    result: dict[str, Any] = {'ok': False}
    try:
        decoded = base64.b16decode(data.upper())
        result.update({'ok': True, 'decoded_bytes': decoded, 'preview': decoded[:80].decode('utf-8', errors='replace')})
    except Exception:
        pass
    return result


def try_base85(data: str | bytes) -> dict[str, Any]:
    if isinstance(data, str):
        data = data.encode()
    result: dict[str, Any] = {'ok': False}
    try:
        decoded = base64.b85decode(data.strip())
        result.update({'ok': True, 'decoded_bytes': decoded, 'preview': decoded[:80].decode('utf-8', errors='replace')})
    except Exception:
        pass
    # Also try ASCII85
    try:
        decoded = base64.a85decode(data.strip(), adobe=False)
        result.update({'ok': True, 'ascii85_decoded': decoded[:80].decode('utf-8', errors='replace')})
    except Exception:
        pass
    return result


BASE58_CHARS = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def try_base58(data: str) -> dict[str, Any]:
    """Decode Base58 (Bitcoin-style)."""
    result: dict[str, Any] = {'ok': False}
    try:
        data = data.strip()
        if not all(c in BASE58_CHARS for c in data):
            return result
        value = 0
        for char in data:
            value = value * 58 + BASE58_CHARS.index(char)
        decoded = value.to_bytes((value.bit_length() + 7) // 8, 'big')
        result.update({'ok': True, 'decoded_bytes': decoded, 'preview': decoded.decode('utf-8', errors='replace')[:80]})
    except Exception:
        pass
    return result


def try_hex(data: str | bytes) -> dict[str, Any]:
    if isinstance(data, bytes):
        data = data.decode('ascii', errors='ignore')
    data = data.strip().replace(' ', '').replace('0x', '').replace('\\x', '')
    result: dict[str, Any] = {'ok': False}
    if not re.match(r'^[0-9a-fA-F]+$', data):
        return result
    try:
        decoded = bytes.fromhex(data)
        result.update({'ok': True, 'decoded_bytes': decoded, 'preview': decoded.decode('utf-8', errors='replace')[:80]})
    except Exception:
        pass
    return result


def try_binary(data: str) -> dict[str, Any]:
    """Decode space-separated or grouped binary string."""
    result: dict[str, Any] = {'ok': False}
    bits = re.sub(r'\s+', '', data)
    if not re.match(r'^[01]+$', bits):
        return result
    try:
        chars = []
        for i in range(0, len(bits) - 7, 8):
            val = int(bits[i:i + 8], 2)
            chars.append(chr(val) if 32 <= val < 127 else '.')
        decoded = ''.join(chars)
        result.update({'ok': True, 'decoded': decoded[:80]})
    except Exception:
        pass
    return result


def try_octal(data: str) -> dict[str, Any]:
    """Decode octal-encoded string."""
    result: dict[str, Any] = {'ok': False}
    tokens = data.strip().split()
    if not tokens or not all(re.match(r'^[0-7]+$', t) for t in tokens):
        return result
    try:
        chars = [chr(int(t, 8)) for t in tokens if 0 < int(t, 8) < 256]
        decoded = ''.join(chars)
        result.update({'ok': True, 'decoded': decoded[:80]})
    except Exception:
        pass
    return result


def try_url_decode(data: str) -> dict[str, Any]:
    """URL-decode a string."""
    try:
        decoded = urllib.parse.unquote(data)
        doubled = urllib.parse.unquote(decoded)
        return {'ok': True, 'decoded': decoded[:200], 'double_decoded': doubled[:200]}
    except Exception as exc:
        return {'ok': False, 'error': str(exc)}


def try_html_entities(data: str) -> dict[str, Any]:
    """Decode HTML entities."""
    import html
    try:
        decoded = html.unescape(data)
        return {'ok': True, 'decoded': decoded[:200]}
    except Exception as exc:
        return {'ok': False, 'error': str(exc)}


# ---------------------------------------------------------------------------
# JWT decoding
# ---------------------------------------------------------------------------

def decode_jwt(token: str) -> dict[str, Any]:
    """Decode a JWT token (no signature verification)."""
    import json
    result: dict[str, Any] = {'ok': False}
    parts = token.strip().split('.')
    if len(parts) != 3:
        return result
    try:
        def decode_part(part: str) -> Any:
            padded = part + '=' * (-len(part) % 4)
            return json.loads(base64.urlsafe_b64decode(padded))
        header = decode_part(parts[0])
        payload = decode_part(parts[1])
        result.update({
            'ok': True,
            'header': header,
            'payload': payload,
            'signature': parts[2][:40] + '...' if len(parts[2]) > 40 else parts[2],
            'algorithm': header.get('alg', 'unknown'),
        })
    except Exception as exc:
        result['error'] = str(exc)
    return result


# ---------------------------------------------------------------------------
# Unicode / steganography text
# ---------------------------------------------------------------------------

ZERO_WIDTH_CHARS = {
    '\u200b': 'ZWSP', '\u200c': 'ZWNJ', '\u200d': 'ZWJ',
    '\u200e': 'LRM', '\u200f': 'RLM', '\u2060': 'WJ',
    '\ufeff': 'BOM', '\u00ad': 'SHY', '\u034f': 'CGJ',
    '\u1160': 'JAMO-FILLER',
}

HOMOGLYPH_MAP = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
    'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
    'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'Ι': 'I', 'ο': 'o', 'ρ': 'p',
}


def detect_unicode_steg(text: str) -> dict[str, Any]:
    """Detect zero-width characters, homoglyphs, and other Unicode tricks."""
    zw_found = {name: text.count(char) for char, name in ZERO_WIDTH_CHARS.items() if char in text}
    homoglyphs = [(i, ch, HOMOGLYPH_MAP[ch]) for i, ch in enumerate(text) if ch in HOMOGLYPH_MAP]

    # Try to decode zero-width binary: ZWSP=0, ZWJ=1
    binary = ''
    for ch in text:
        if ch == '\u200b':
            binary += '0'
        elif ch == '\u200d':
            binary += '1'
    zwsp_decoded = ''
    if len(binary) >= 8:
        for i in range(0, len(binary) - 7, 8):
            val = int(binary[i:i + 8], 2)
            if 32 <= val < 127:
                zwsp_decoded += chr(val)

    # Whitespace steg: trailing spaces on lines = binary
    lines = text.split('\n')
    ws_bits = ''
    for line in lines:
        trailing = len(line) - len(line.rstrip(' \t'))
        ws_bits += str(min(trailing, 1))
    ws_decoded = ''
    if len(ws_bits) >= 8:
        for i in range(0, len(ws_bits) - 7, 8):
            val = int(ws_bits[i:i + 8], 2)
            if 32 <= val < 127:
                ws_decoded += chr(val)

    return {
        'zero_width_chars': zw_found,
        'homoglyphs': homoglyphs[:20],
        'zwsp_binary_decoded': zwsp_decoded[:120],
        'whitespace_binary_decoded': ws_decoded[:120],
        'suspicious': bool(zw_found or homoglyphs),
    }


# ---------------------------------------------------------------------------
# Braille
# ---------------------------------------------------------------------------

BRAILLE_MAP = {
    '⠁': 'a', '⠃': 'b', '⠉': 'c', '⠙': 'd', '⠑': 'e', '⠋': 'f', '⠛': 'g',
    '⠓': 'h', '⠊': 'i', '⠚': 'j', '⠅': 'k', '⠇': 'l', '⠍': 'm', '⠝': 'n',
    '⠕': 'o', '⠏': 'p', '⠟': 'q', '⠗': 'r', '⠎': 's', '⠞': 't', '⠥': 'u',
    '⠧': 'v', '⠺': 'w', '⠭': 'x', '⠽': 'y', '⠵': 'z', '⠀': ' ',
}


def braille_decode(text: str) -> str:
    """Decode Unicode Braille characters."""
    return ''.join(BRAILLE_MAP.get(ch, ch) for ch in text)


# ---------------------------------------------------------------------------
# T9 / phone keypad
# ---------------------------------------------------------------------------

T9_MAP = {
    '2': 'abc', '3': 'def', '4': 'ghi', '5': 'jkl',
    '6': 'mno', '7': 'pqrs', '8': 'tuv', '9': 'wxyz',
}


def t9_decode(text: str) -> list[str]:
    """
    Decode T9 phone keypad input.
    Format: digits grouped by space, presses count selects letter.
    E.g. '2' = a, '22' = b, '222' = c, '2 3' = ad
    """
    tokens = text.strip().split()
    result = []
    for token in tokens:
        if not token or token[0] not in T9_MAP:
            result.append('?')
            continue
        key = token[0]
        presses = len(token) if all(c == key for c in token) else 1
        chars = T9_MAP[key]
        result.append(chars[(presses - 1) % len(chars)])
    return result


# ---------------------------------------------------------------------------
# Try all decodings at once
# ---------------------------------------------------------------------------

def try_all_decodings(data: str | bytes) -> dict[str, Any]:
    """Attempt all common CTF encodings and return results."""
    if isinstance(data, bytes):
        text = data.decode('utf-8', errors='replace')
    else:
        text = data
    raw = text.strip()

    results: dict[str, Any] = {}

    r = try_base64(raw)
    if r['ok']:
        results['base64'] = r['preview']

    r = try_base64_urlsafe(raw)
    if r['ok']:
        results['base64_urlsafe'] = r['preview']

    r = try_base32(raw)
    if r['ok']:
        results['base32'] = r['preview']

    r = try_base16(raw)
    if r['ok']:
        results['base16_hex'] = r['preview']

    r = try_base85(raw)
    if r['ok']:
        results['base85'] = r.get('preview') or r.get('ascii85_decoded')

    r = try_base58(raw)
    if r['ok']:
        results['base58'] = r['preview']

    r = try_hex(raw)
    if r['ok']:
        results['hex'] = r['preview']

    r = try_binary(raw)
    if r['ok']:
        results['binary'] = r['decoded']

    r = try_octal(raw)
    if r['ok']:
        results['octal'] = r['decoded']

    results['url_decoded'] = try_url_decode(raw)['decoded']
    results['html_entities'] = try_html_entities(raw)['decoded']

    if re.match(r'^[a-zA-Z0-9._-]+\.[a-zA-Z0-9._-]+\.[a-zA-Z0-9._-]+$', raw):
        results['jwt'] = decode_jwt(raw)

    if re.match(r'^[-. /]+$', raw):
        results['morse'] = morse_decode(raw)

    if re.match(r'^[01\s]+$', raw):
        results['binary'] = try_binary(raw).get('decoded', '')

    if re.match(r'^[⠀-⣿]+$', raw):
        results['braille'] = braille_decode(raw)

    if re.match(r'^[ACGT\s]+$', raw, re.IGNORECASE) and len(raw) >= 8:
        from specter.utils.crypto import dna_decode
        results['dna'] = dna_decode(raw)

    return {k: v for k, v in results.items() if v}


# ---------------------------------------------------------------------------
# Hex dump / xxd helpers
# ---------------------------------------------------------------------------

def from_xxd(text: str) -> bytes:
    """Parse xxd/hexdump output back to bytes."""
    data = bytearray()
    for line in text.splitlines():
        # Match hex portion of xxd output
        m = re.match(r'^[0-9a-fA-F]+:\s+([0-9a-fA-F ]+)', line)
        if m:
            hex_part = m.group(1).replace(' ', '')
            try:
                data.extend(bytes.fromhex(hex_part))
            except Exception:
                pass
    return bytes(data)


def to_xxd(data: bytes, width: int = 16) -> str:
    """Format bytes as xxd-style hex dump."""
    lines = []
    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]
        hex_part = ' '.join(f'{b:02x}' for b in chunk)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'{offset:08x}: {hex_part:<{width * 3}}  {ascii_part}')
    return '\n'.join(lines)


# ---------------------------------------------------------------------------
# QR code reading (requires pyzbar)
# ---------------------------------------------------------------------------

def read_qr_from_image(path: str) -> dict[str, Any]:
    """Attempt to decode QR codes from an image file."""
    result: dict[str, Any] = {'ok': False}
    try:
        from PIL import Image as PILImage
        import importlib
        pyzbar = importlib.import_module('pyzbar.pyzbar')
        img = PILImage.open(path)
        codes = pyzbar.decode(img)
        if codes:
            result.update({
                'ok': True,
                'codes': [
                    {
                        'type': code.type,
                        'data': code.data.decode('utf-8', errors='replace'),
                        'rect': code.rect,
                    }
                    for code in codes
                ],
            })
        else:
            result['message'] = 'No QR/barcode found'
    except ImportError:
        result['error'] = 'pyzbar not installed (pip install pyzbar)'
    except Exception as exc:
        result['error'] = str(exc)
    return result
