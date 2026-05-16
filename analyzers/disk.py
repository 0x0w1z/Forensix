from __future__ import annotations

import struct
from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport
from specter.utils.files import extract_strings, read_head


def parse_mbr(data: bytes) -> list[dict[str, int]]:
    if len(data) < 512 or data[510:512] != b"\x55\xaa":
        return []
    parts = []
    for index in range(4):
        offset = 446 + index * 16
        entry = data[offset:offset + 16]
        part_type = entry[4]
        lba_start = struct.unpack("<I", entry[8:12])[0]
        sectors = struct.unpack("<I", entry[12:16])[0]
        if part_type and sectors:
            parts.append(
                {
                    "index": index,
                    "type": part_type,
                    "lba_start": lba_start,
                    "sectors": sectors,
                }
            )
    return parts


class DiskAnalyzer(Analyzer):
    name = "disk"

    def supports(self, target: Path, file_type: str) -> bool:
        suffix = target.suffix.lower()
        return suffix in {".dd", ".img", ".raw", ".bin", ".001", ".e01"} or file_type in {"bin"}

    def run(self, target: Path, report: ScanReport) -> None:
        data = read_head(target, limit=2 * 1024 * 1024)
        markers = {
            "ntfs": b"NTFS    ",
            "fat32": b"FAT32   ",
            "ext": b"ext",
            "mft": b"FILE0",
            "sqlite": b"SQLite format 3",
            "elf": b"\x7fELF",
        }
        hits = [name for name, marker in markers.items() if marker in data]
        if hits:
            report.add("disk", "Filesystem or embedded structure markers found", severity="medium", hits=hits)

        partitions = parse_mbr(data[:512])
        if partitions:
            report.add("disk", "MBR partition table parsed", severity="high", partitions=partitions)

        strings = extract_strings(data, limit=100)
        suspicious = [row for row in strings if any(token in row.lower() for token in ("flag{", "$mft", "password", "ctf", "key"))]
        if suspicious:
            report.add("disk", "Suspicious disk strings found", severity="high", sample=suspicious[:20])

