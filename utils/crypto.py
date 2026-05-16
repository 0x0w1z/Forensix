"""Cryptographic utilities for CTF forensics — XOR, Vigenere, frequency analysis, hash ID, cipher detection."""
from __future__ import annotations

import base64
import hashlib
import itertools
import math
import re
import string
from collections import Counter
from typing import Any

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

ENGLISH_FREQ = {
    'e': 12.7, 't': 9.1, 'a': 8.2, 'o': 7.5, 'i': 7.0, 'n': 6.7, 's': 6.3,
    'h': 6.1, 'r': 6.0, 'd': 4.3, 'l': 4.0, 'c': 2.8, 'u': 2.8, 'm': 2.4,
    'w': 2.4, 'f': 2.2, 'g': 2.0, 'y': 2.0, 'p': 1.9, 'b': 1.5, 'v': 1.0,
    'k': 0.77, 'j': 0.15, 'x': 0.15, 'q': 0.10, 'z': 0.07,
}

# ---------------------------------------------------------------------------
# XOR — multi-byte key brute-force
# ---------------------------------------------------------------------------

def _score_plaintext(data: bytes) -> float:
    """Score bytes as English text (higher = more English-like)."""
    text = data.lower()
    freq_score = sum(ENGLISH_FREQ.get(chr(b), 0) for b in text if 32 <= b < 127)
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in data)
    flag_bonus = 20 if b'flag' in data.lower() or b'ctf' in data.lower() else 0
    return freq_score + printable * 0.5 + flag_bonus


def xor_multi_byte(data: bytes, key: bytes) -> bytes:
    """XOR data with a repeating key."""
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def xor_bruteforce(data: bytes, max_key_len: int = 8, top: int = 10) -> list[dict[str, Any]]:
    """Try all single-byte keys and multi-byte keys up to max_key_len."""
    chunk = data[:512]
    results: list[dict[str, Any]] = []

    # Single byte
    for key in range(256):
        candidate = bytes(b ^ key for b in chunk)
        results.append({
            'key': f'0x{key:02x}',
            'key_len': 1,
            'score': _score_plaintext(candidate),
            'preview': candidate[:80].decode('utf-8', errors='replace'),
        })

    results.sort(key=lambda r: float(r['score']), reverse=True)
    return results[:top]


def find_xor_key_length(data: bytes, max_len: int = 32) -> list[dict[str, Any]]:
    """Use Hamming distance analysis (like Kasiski) to detect repeating XOR key length."""
    results = []
    for kl in range(2, min(max_len + 1, len(data) // 4)):
        blocks = [data[i * kl:(i + 1) * kl] for i in range(4)]
        if any(len(b) < kl for b in blocks):
            break
        distances = []
        for b1, b2 in itertools.combinations(blocks, 2):
            ham = sum(bin(a ^ b).count('1') for a, b in zip(b1, b2))
            distances.append(ham / kl)
        avg = sum(distances) / len(distances)
        results.append({'key_len': kl, 'normalized_distance': round(avg, 4)})
    results.sort(key=lambda r: float(r['normalized_distance']))
    return results[:10]


def recover_xor_key(data: bytes, key_len: int) -> bytes:
    """Recover repeating-key XOR key by treating each column independently."""
    key = []
    for i in range(key_len):
        column = bytes(data[j] for j in range(i, len(data), key_len))
        best_key = max(range(256), key=lambda k: _score_plaintext(bytes(b ^ k for b in column)))
        key.append(best_key)
    return bytes(key)


# ---------------------------------------------------------------------------
# Caesar / ROT ciphers
# ---------------------------------------------------------------------------

def caesar_brute(text: str) -> list[dict[str, Any]]:
    """Try all 25 ROT shifts on ASCII text."""
    results = []
    alpha = string.ascii_lowercase
    ALPHA = string.ascii_uppercase
    for shift in range(1, 26):
        decoded = []
        for ch in text:
            if ch in alpha:
                decoded.append(alpha[(alpha.index(ch) + shift) % 26])
            elif ch in ALPHA:
                decoded.append(ALPHA[(ALPHA.index(ch) + shift) % 26])
            else:
                decoded.append(ch)
        candidate = ''.join(decoded)
        score = _score_plaintext(candidate.encode())
        results.append({'shift': shift, 'score': round(float(score), 2), 'text': candidate[:120]})
    results.sort(key=lambda r: float(r['score']), reverse=True)
    return results[:5]


def rot13(text: str) -> str:
    return caesar_brute(text)[12]['text'] if len(text) > 0 else text


def atbash(text: str) -> str:
    """Atbash cipher — A↔Z, B↔Y, etc."""
    result = []
    for ch in text:
        if ch.islower():
            result.append(chr(ord('z') - (ord(ch) - ord('a'))))
        elif ch.isupper():
            result.append(chr(ord('Z') - (ord(ch) - ord('A'))))
        else:
            result.append(ch)
    return ''.join(result)


# ---------------------------------------------------------------------------
# Vigenere analysis
# ---------------------------------------------------------------------------

def index_of_coincidence(text: str) -> float:
    """Compute Index of Coincidence for key-length detection."""
    text = text.lower()
    letters = [c for c in text if c.isalpha()]
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))


def vigenere_key_length(ciphertext: str, max_len: int = 20) -> list[dict[str, Any]]:
    """Estimate Vigenere key length using IoC."""
    letters = [c.lower() for c in ciphertext if c.isalpha()]
    results = []
    for kl in range(2, min(max_len + 1, len(letters) // 3)):
        columns = [''.join(letters[i::kl]) for i in range(kl)]
        avg_ioc = sum(index_of_coincidence(col) for col in columns) / kl
        results.append({'key_len': kl, 'avg_ioc': round(avg_ioc, 5)})
    results.sort(key=lambda r: float(r['avg_ioc']), reverse=True)
    return results[:8]


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Decrypt Vigenere cipher with known key."""
    key = key.lower()
    result = []
    ki = 0
    for ch in ciphertext:
        if ch.isalpha():
            shift = ord(key[ki % len(key)]) - ord('a')
            if ch.islower():
                result.append(chr((ord(ch) - ord('a') - shift) % 26 + ord('a')))
            else:
                result.append(chr((ord(ch) - ord('A') - shift) % 26 + ord('A')))
            ki += 1
        else:
            result.append(ch)
    return ''.join(result)


# ---------------------------------------------------------------------------
# Frequency analysis
# ---------------------------------------------------------------------------

def frequency_analysis(text: str) -> dict[str, Any]:
    """Detailed frequency analysis of a text."""
    letters = [c.lower() for c in text if c.isalpha()]
    if not letters:
        return {'error': 'no alphabetic characters'}
    total = len(letters)
    counts = Counter(letters)
    freq = {ch: round(count / total * 100, 2) for ch, count in sorted(counts.items(), key=lambda x: -x[1])}
    ioc = index_of_coincidence(''.join(letters))
    # Estimate if it looks like English vs random
    english_like = abs(ioc - 0.0665) < 0.015
    return {
        'total_letters': total,
        'frequency': freq,
        'ioc': round(ioc, 5),
        'english_like': english_like,
        'most_common': letters and counts.most_common(3),
    }


# ---------------------------------------------------------------------------
# Hash identification
# ---------------------------------------------------------------------------

HASH_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r'^[0-9a-fA-F]{32}$'), 'MD5'),
    (re.compile(r'^[0-9a-fA-F]{40}$'), 'SHA-1'),
    (re.compile(r'^[0-9a-fA-F]{56}$'), 'SHA-224'),
    (re.compile(r'^[0-9a-fA-F]{64}$'), 'SHA-256'),
    (re.compile(r'^[0-9a-fA-F]{96}$'), 'SHA-384'),
    (re.compile(r'^[0-9a-fA-F]{128}$'), 'SHA-512'),
    (re.compile(r'^\$2[aby]\$\d{2}\$.{53}$'), 'bcrypt'),
    (re.compile(r'^\$1\$[./0-9A-Za-z]{0,8}\$[./0-9A-Za-z]{22}$'), 'MD5-crypt'),
    (re.compile(r'^\$5\$'), 'SHA-256-crypt'),
    (re.compile(r'^\$6\$'), 'SHA-512-crypt'),
    (re.compile(r'^[0-9a-fA-F]{8}$'), 'CRC32 / Adler-32'),
    (re.compile(r'^[0-9a-fA-F]{16}$'), 'MySQL 3.x / Half-MD5'),
    (re.compile(r'^[A-Za-z0-9./]{13}$'), 'DES-crypt'),
    (re.compile(r'^[0-9a-fA-F]{48}$'), 'Tiger-192'),
    (re.compile(r'^\*[0-9A-F]{40}$'), 'MySQL5 password hash'),
    (re.compile(r'^[0-9a-fA-F]{32}:[0-9a-fA-F]{32}$'), 'MD5 with salt'),
]


def identify_hash(value: str) -> list[str]:
    """Return list of possible hash algorithm names for a given value."""
    value = value.strip()
    matches = [name for pattern, name in HASH_PATTERNS if pattern.match(value)]
    return matches if matches else ['Unknown / not a standard hash']


def hash_bytes(data: bytes) -> dict[str, str]:
    """Return common hash digests for given bytes."""
    return {
        'md5': hashlib.md5(data).hexdigest(),
        'sha1': hashlib.sha1(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'sha512': hashlib.sha512(data).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Cipher detection heuristics
# ---------------------------------------------------------------------------

def detect_cipher_type(text: str) -> list[str]:
    """Heuristic guess at what cipher/encoding scheme might have been used."""
    candidates = []
    stripped = text.strip()
    letters = [c for c in stripped if c.isalpha()]
    ioc = index_of_coincidence(''.join(letters)) if letters else 0

    # Check for common markers
    if re.match(r'^[A-Z0-9+/=]+$', stripped) and len(stripped) % 4 in (0, 2, 3):
        candidates.append('Base64 (uppercase variant or standard)')
    if re.match(r'^[01\s]+$', stripped):
        candidates.append('Binary encoding')
    if re.match(r'^[0-7\s]+$', stripped) and ' ' in stripped:
        candidates.append('Octal encoding')
    if re.match(r'^[-. /]+$', stripped):
        candidates.append('Morse code')
    if re.match(r'^[A-Z\s]{10,}$', stripped) and ioc > 0.060:
        candidates.append('Caesar / simple substitution')
    if ioc > 0.060 and 0.04 < ioc < 0.075:
        candidates.append('Monoalphabetic substitution (high IoC)')
    if 0.035 < ioc < 0.050:
        candidates.append('Vigenere or polyalphabetic (medium IoC)')
    if ioc < 0.035:
        candidates.append('Strong encryption or high randomness')
    if re.match(r'^[ACGT\s]+$', stripped, re.IGNORECASE):
        candidates.append('DNA encoding (ACGT)')
    if re.match(r'^[.+\-|]+$', stripped):
        candidates.append('Tap code / Polybius variant')
    if re.match(r'^[\u2800-\u28FF]+$', stripped):
        candidates.append('Braille Unicode')

    return candidates if candidates else ['No clear cipher pattern detected']


# ---------------------------------------------------------------------------
# RSA / number theory helpers
# ---------------------------------------------------------------------------

def is_probable_prime(n: int, k: int = 5) -> bool:
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    witnesses = [2, 3, 5, 7, 11] if n < 3_215_031_751 else [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    for a in witnesses[:k]:
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def detect_rsa_params(text: str) -> dict[str, Any]:
    """Extract potential RSA parameters (large integers) from text."""
    # Look for large decimal integers
    big_ints = re.findall(r'\b\d{20,}\b', text)
    result: dict[str, Any] = {'candidates': []}
    for val in big_ints[:5]:
        n = int(val)
        bits = n.bit_length()
        likely_prime = is_probable_prime(n) if bits < 1024 else None
        result['candidates'].append({
            'value_prefix': val[:20] + '...',
            'bit_length': bits,
            'is_likely_prime': likely_prime,
        })
    return result


# ---------------------------------------------------------------------------
# Bacon cipher
# ---------------------------------------------------------------------------

BACON_MAP = {
    'AAAAA': 'A', 'AAAAB': 'B', 'AAABA': 'C', 'AAABB': 'D', 'AABAA': 'E',
    'AABAB': 'F', 'AABBA': 'G', 'AABBB': 'H', 'ABAAA': 'I', 'ABAAB': 'K',
    'ABABA': 'L', 'ABABB': 'M', 'ABBAA': 'N', 'ABBAB': 'O', 'ABBBA': 'P',
    'ABBBB': 'Q', 'BAAAA': 'R', 'BAAAB': 'S', 'BAABA': 'T', 'BAABB': 'U',
    'BABAA': 'W', 'BABAB': 'X', 'BABBA': 'Y', 'BABBB': 'Z', 'BBAAA': 'J',
    'BBAAB': 'V',
}
BACON_MAP_REV = {v: k for k, v in BACON_MAP.items()}


def bacon_decode(text: str) -> str:
    """Decode Bacon's cipher. A/a/0 → A, B/b/1 → B."""
    normalized = ''
    for ch in text.upper():
        if ch in ('A', '0'):
            normalized += 'A'
        elif ch in ('B', '1'):
            normalized += 'B'
    result = []
    for i in range(0, len(normalized) - 4, 5):
        group = normalized[i:i + 5]
        result.append(BACON_MAP.get(group, '?'))
    return ''.join(result)


# ---------------------------------------------------------------------------
# Polybius square
# ---------------------------------------------------------------------------

def polybius_decode(digits: str) -> str:
    """Decode a Polybius square ciphertext (pairs of digits 1-5)."""
    grid = 'ABCDEFGHIKLMNOPQRSTUVWXYZ'  # I/J share position
    digits_clean = re.sub(r'\D', '', digits)
    result = []
    for i in range(0, len(digits_clean) - 1, 2):
        row, col = int(digits_clean[i]) - 1, int(digits_clean[i + 1]) - 1
        idx = row * 5 + col
        if 0 <= idx < len(grid):
            result.append(grid[idx])
    return ''.join(result)


# ---------------------------------------------------------------------------
# Tap code
# ---------------------------------------------------------------------------

def tap_code_decode(text: str) -> str:
    """Decode tap code (pairs of numbers, Polybius-based, C/K merged)."""
    grid = 'ABCDEFGHIJLMNOPQRSTUVWXYZ'
    pairs = re.findall(r'(\d+)\s*(\d+)', text)
    result = []
    for row_s, col_s in pairs:
        row, col = int(row_s) - 1, int(col_s) - 1
        idx = row * 5 + col
        if 0 <= idx < len(grid):
            result.append(grid[idx])
    return ''.join(result)


# ---------------------------------------------------------------------------
# DNA encoding
# ---------------------------------------------------------------------------

DNA_TO_BITS = {'A': '00', 'T': '11', 'C': '01', 'G': '10'}
BITS_TO_DNA = {v: k for k, v in DNA_TO_BITS.items()}


def dna_decode(sequence: str) -> str:
    """Decode DNA encoding (ACGT pairs to bits → ASCII)."""
    bits = ''
    for ch in sequence.upper():
        if ch in DNA_TO_BITS:
            bits += DNA_TO_BITS[ch]
    result = []
    for i in range(0, len(bits) - 7, 8):
        val = int(bits[i:i + 8], 2)
        if 32 <= val < 127:
            result.append(chr(val))
    return ''.join(result)


# ---------------------------------------------------------------------------
# Railfence cipher
# ---------------------------------------------------------------------------

def railfence_decrypt(ciphertext: str, rails: int) -> str:
    """Decrypt Rail Fence cipher."""
    n = len(ciphertext)
    pattern = list(range(rails)) + list(range(rails - 2, 0, -1))
    cycle = len(pattern)
    rail_indices: list[list[int]] = [[] for _ in range(rails)]
    for i in range(n):
        rail_indices[pattern[i % cycle]].append(i)

    result = [''] * n
    pos = 0
    for rail in range(rails):
        for idx in rail_indices[rail]:
            result[idx] = ciphertext[pos]
            pos += 1
    return ''.join(result)


def railfence_brute(ciphertext: str, max_rails: int = 10) -> list[dict[str, Any]]:
    """Try all rail counts and score output."""
    results = []
    for rails in range(2, min(max_rails + 1, len(ciphertext))):
        decoded = railfence_decrypt(ciphertext, rails)
        score = _score_plaintext(decoded.encode())
        results.append({'rails': rails, 'score': round(float(score), 2), 'text': decoded[:80]})
    results.sort(key=lambda r: float(r['score']), reverse=True)
    return results[:5]
