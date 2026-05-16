from __future__ import annotations

from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport
from specter.utils.files import detect_encoded_blobs, extract_strings, read_head


def parse_jpeg_segments(data: bytes) -> list[dict[str, object]]:
    if not data.startswith(b"\xff\xd8"):
        return []
    segments: list[dict[str, object]] = []
    offset = 2
    while offset + 4 <= len(data):
        if data[offset] != 0xFF:
            offset += 1
            continue
        marker = data[offset + 1]
        if marker in {0xD9, 0xDA}:
            segments.append({"marker": f"FF{marker:02X}", "length": 0})
            if marker == 0xDA:
                break
            offset += 2
            continue
        length = int.from_bytes(data[offset + 2:offset + 4], "big")
        payload = data[offset + 4:offset + 2 + length]
        segments.append({"marker": f"FF{marker:02X}", "length": length, "payload": payload})
        offset += 2 + length
    return segments


class JpegAnalyzer(Analyzer):
    name = "jpeg"

    def supports(self, target: Path, file_type: str) -> bool:
        return file_type in {"jpg", "jpeg"} or target.suffix.lower() in {".jpg", ".jpeg"}

    def run(self, target: Path, report: ScanReport) -> None:
        data = read_head(target, limit=4 * 1024 * 1024)
        segments = parse_jpeg_segments(data)
        if not segments:
            return

        report.add("jpeg", "JPEG markers parsed", count=len(segments), markers=[row["marker"] for row in segments[:25]])

        comments = []
        app_segments = []
        for row in segments:
            marker = str(row["marker"])
            payload = bytes(row.get("payload", b""))
            if marker == "FFFE" and payload:
                comments.append(payload.decode("utf-8", errors="replace"))
            if marker.startswith("FFE") and marker != "FFFE" and payload:
                app_segments.append({"marker": marker, "preview": payload[:64].decode("utf-8", errors="replace")})

        if comments:
            report.add("jpeg", "JPEG comments found", severity="high", comments=comments[:10])
        if app_segments:
            report.add("jpeg", "JPEG APP segments collected", severity="medium", apps=app_segments[:10])

        strings = extract_strings(data, limit=80)
        suspicious = [row for row in strings if any(token in row.lower() for token in ("flag{", "ctf", "password", "jfif", "comment"))]
        if suspicious:
            report.add("jpeg", "Interesting JPEG strings found", severity="medium", sample=suspicious[:20])

        encoded = detect_encoded_blobs(data, limit=10)
        if encoded["base64"] or encoded["hex"]:
            report.add("jpeg", "Encoded blobs found in JPEG bytes", severity="medium", encoded=encoded)

