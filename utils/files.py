from __future__ import annotations

import hashlib
import math
import os
import re
import string
from pathlib import Path


PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")
HEX_RE = re.compile(rb"\b(?:[0-9a-fA-F]{2}){8,}\b")


def sha256_file(path: str | Path) -> str:
    hasher = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def file_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def read_head(path: str | Path, limit: int = 1024 * 1024) -> bytes:
    return Path(path).read_bytes()[:limit]


def extract_strings(data: bytes, limit: int = 200) -> list[str]:
    return [match.group().decode("utf-8", errors="replace") for match in PRINTABLE_RE.finditer(data)][:limit]


def detect_encoded_blobs(data: bytes, limit: int = 50) -> dict[str, list[str]]:
    base64_hits: list[str] = []
    for token in data.replace(b"\n", b" ").split():
        if len(token) < 12:
            continue
        if all(chr(byte) in (string.ascii_letters + string.digits + "+/=") for byte in token):
            padding = token.count(b"=")
            if padding <= 2 and len(token.rstrip(b"=")) % 4 in {0, 2, 3}:
                base64_hits.append(token.decode("ascii", errors="ignore"))
        if len(base64_hits) >= limit:
            break
    hex_hits = [match.group().decode("ascii", errors="ignore") for match in HEX_RE.finditer(data)][:limit]
    return {"base64": base64_hits, "hex": hex_hits}


def xor_single_byte_best(data: bytes, top: int = 5) -> list[dict[str, str | int | float]]:
    if not data:
        return []

    def score(candidate: bytes) -> float:
        textish = sum(byte in b" etaoinshrdluETAOINSHRDLU0123456789_{}:-/" for byte in candidate)
        printable = sum(32 <= byte < 127 or byte in (9, 10, 13) for byte in candidate)
        return textish * 2 + printable

    rows: list[dict[str, str | int | float]] = []
    for key in range(256):
        candidate = bytes(byte ^ key for byte in data[:512])
        rows.append(
            {
                "key": key,
                "score": score(candidate),
                "preview": candidate[:96].decode("utf-8", errors="replace"),
            }
        )
    rows.sort(key=lambda row: float(row["score"]), reverse=True)
    return rows[:top]


def ensure_dir(path: str | Path) -> Path:
    target = Path(path)
    target.mkdir(parents=True, exist_ok=True)
    return target


def size_bytes(path: str | Path) -> int:
    return os.stat(path).st_size
