from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


OPTIONAL_TOOLS = {
    # Core forensics
    "binwalk": "blob carving / firmware extraction",
    "foremost": "file carving (alternative to binwalk)",
    "exiftool": "metadata expansion (images, audio, video, docs)",
    "file": "POSIX file type detection",
    "strings": "raw string extraction",
    # Steganography
    "steghide": "JPEG/BMP/WAV/AU steg extraction",
    "zsteg": "PNG/BMP channel bruteforce",
    "stegseek": "fast steghide wordlist bruteforce",
    "outguess": "JPEG steganography (outguess format)",
    "stegdetect": "JPEG steg detection",
    "jsteg": "JPEG LSB steganography",
    "openstego": "OpenStego PNG steganography",
    "wavsteg": "WAV LSB steganography",
    "steghide": "JPEG/BMP/WAV steganography",
    # Network
    "tshark": "deep packet dissection",
    "tcpdump": "packet capture / filter",
    "ngrep": "network grep",
    "networkx": "Python network analysis",
    # Crypto / hash
    "hashcat": "GPU hash cracking",
    "john": "John the Ripper password cracker",
    "openssl": "TLS/crypto operations",
    "gpg": "PGP/GPG operations",
    # Disk / filesystem
    "autopsy": "GUI digital forensics platform",
    "mmls": "Sleuthkit partition layout",
    "fls": "Sleuthkit file listing",
    "icat": "Sleuthkit file extraction",
    "photorec": "file carving from disk images",
    "testdisk": "partition recovery",
    # Memory
    "volatility": "memory forensics framework (vol.py)",
    "bulk_extractor": "bulk data extraction from memory/disk",
    # Audio / radio
    "multimon-ng": "POCSAG/APRS/audio digital decoding",
    "sox": "audio format conversion and analysis",
    "ffmpeg": "audio/video conversion",
    "rx_tools": "SDR signal decoding",
    # Reverse engineering
    "upx": "UPX packer/unpacker",
    "objdump": "ELF/binary disassembly",
    "readelf": "ELF header analysis",
    "nm": "symbol listing from binaries",
    "gdb": "debugger",
    "r2": "radare2 reverse engineering framework",
    "ghidra": "NSA reverse engineering tool (CLI: analyzeHeadless)",
    # Document / image tools
    "pdftotext": "PDF text extraction",
    "pdfimages": "extract images from PDF",
    "identify": "ImageMagick image info",
    "convert": "ImageMagick image conversion",
    "gifsicle": "GIF frame manipulation",
    "ffprobe": "media file metadata",
    # QR / barcodes
    "zbarimg": "QR code / barcode reading",
    "qrencode": "QR code generation",
    # Encoding tools
    "base64": "base64 encode/decode",
    "xxd": "hex dump",
    "od": "octal dump",
    # OLE / Office
    "olevba": "VBA macro extraction from Office files (oletools)",
    "oleobj": "OLE object extraction (oletools)",
}


def tool_status() -> list[dict[str, str | bool]]:
    rows = []
    for name, purpose in OPTIONAL_TOOLS.items():
        rows.append({"tool": name, "available": shutil.which(name) is not None, "purpose": purpose})
    return rows


def run_tool(args: list[str], cwd: str | Path | None = None, timeout: int = 30) -> dict[str, str | int | bool]:
    executable = shutil.which(args[0])
    if executable is None:
        return {"ok": False, "code": -1, "stdout": "", "stderr": f"{args[0]} not installed"}
    completed = subprocess.run(
        [executable, *args[1:]],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return {
        "ok": completed.returncode == 0,
        "code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }

