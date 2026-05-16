from __future__ import annotations

import json
from pathlib import Path

from specter.analyzers.network import parse_pcap
from specter.extractors.carver import carve_known_blobs
from specter.utils.files import ensure_dir


def extract_http_objects(path: str | Path, out_dir: str | Path) -> list[str]:
    parsed = parse_pcap(Path(path), collect_http_objects=True)
    out = ensure_dir(out_dir)
    artefacts: list[str] = []
    for index, obj in enumerate(parsed.get("http_objects", [])):
        body = obj.get("body", b"")
        if not body:
            continue
        extension = str(obj.get("extension", "bin"))
        target = out / f"http_object_{index}.{extension}"
        target.write_bytes(body)
        artefacts.append(str(target))
    return artefacts


def extract_pcap_artifacts(path: str | Path, out_dir: str | Path) -> dict[str, object]:
    parsed = parse_pcap(Path(path), collect_http_objects=True, collect_payloads=True)
    out = ensure_dir(out_dir)
    artefacts: list[str] = []

    summary = {
        "packets": parsed.get("packets", 0),
        "endpoints": parsed.get("endpoints", []),
        "dns": parsed.get("dns", []),
        "http": parsed.get("http", []),
    }
    summary_path = out / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    artefacts.append(str(summary_path))

    dns_path = out / "dns_queries.txt"
    dns_path.write_text("\n".join(str(row) for row in parsed.get("dns", [])), encoding="utf-8")
    artefacts.append(str(dns_path))

    http_path = out / "http_lines.txt"
    http_path.write_text("\n".join(str(row) for row in parsed.get("http", [])), encoding="utf-8")
    artefacts.append(str(http_path))

    payload_dir = ensure_dir(out / "payloads")
    combined = bytearray()
    for index, payload in enumerate(parsed.get("payload_bytes", [])):
        if not payload:
            continue
        payload_path = payload_dir / f"payload_{index}.bin"
        payload_path.write_bytes(payload)
        artefacts.append(str(payload_path))
        combined.extend(payload)

    http_objects = extract_http_objects(path, out / "http_objects")
    artefacts.extend(http_objects)

    if combined:
        combined_path = out / "combined_payloads.bin"
        combined_path.write_bytes(bytes(combined))
        artefacts.append(str(combined_path))
        carved = carve_known_blobs(combined_path, out / "carved")
        artefacts.extend(carved)

    return {
        "target": str(path),
        "out_dir": str(out),
        "artefacts": artefacts,
        "summary": summary,
    }
