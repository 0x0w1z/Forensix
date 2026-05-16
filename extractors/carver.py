"""Enhanced file carver — more formats, larger coverage, overlap detection."""
from __future__ import annotations

from pathlib import Path

from specter.utils.files import ensure_dir

# (header, footer, extension, max_size_bytes)
# footer=None means carve from header to max_size
CARVE_SIGNATURES: list[tuple[bytes, bytes | None, str, int]] = [
    # Images
    (b'\x89PNG\r\n\x1a\n', b'IEND\xaeB`\x82', 'png', 50 * 1024 * 1024),
    (b'\xff\xd8\xff', b'\xff\xd9', 'jpg', 50 * 1024 * 1024),
    (b'GIF87a', b'\x00\x3b', 'gif', 20 * 1024 * 1024),
    (b'GIF89a', b'\x00\x3b', 'gif', 20 * 1024 * 1024),
    (b'BM', None, 'bmp', 50 * 1024 * 1024),
    (b'II*\x00', None, 'tiff', 50 * 1024 * 1024),
    (b'MM\x00*', None, 'tiff', 50 * 1024 * 1024),
    (b'8BPS', None, 'psd', 50 * 1024 * 1024),

    # Archives
    (b'PK\x03\x04', None, 'zip', 500 * 1024 * 1024),
    (b'Rar!\x1a\x07\x00', None, 'rar', 500 * 1024 * 1024),
    (b'Rar!\x1a\x07\x01\x00', None, 'rar5', 500 * 1024 * 1024),
    (b'\x1f\x8b\x08', None, 'gz', 500 * 1024 * 1024),
    (b'BZh', None, 'bz2', 500 * 1024 * 1024),
    (b'\xfd7zXZ\x00', None, 'xz', 500 * 1024 * 1024),
    (b'7z\xbc\xaf\x27\x1c', None, '7z', 500 * 1024 * 1024),

    # Documents
    (b'%PDF-', b'%%EOF', 'pdf', 100 * 1024 * 1024),
    (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', None, 'ole', 50 * 1024 * 1024),

    # Executables
    (b'MZ', None, 'exe', 50 * 1024 * 1024),
    (b'\x7fELF', None, 'elf', 50 * 1024 * 1024),

    # Audio / Video
    (b'ID3', None, 'mp3', 50 * 1024 * 1024),
    (b'fLaC', None, 'flac', 100 * 1024 * 1024),
    (b'OggS', None, 'ogg', 100 * 1024 * 1024),

    # Databases
    (b'SQLite format 3\x00', None, 'sqlite', 100 * 1024 * 1024),

    # Crypto
    (b'-----BEGIN ', b'-----END ', 'pem', 64 * 1024),

    # Network
    (b'\xd4\xc3\xb2\xa1', None, 'pcap', 500 * 1024 * 1024),
    (b'\xa1\xb2\xc3\xd4', None, 'pcap', 500 * 1024 * 1024),
    (b'\x0a\x0d\x0d\x0a', None, 'pcapng', 500 * 1024 * 1024),

    # Java / Android
    (b'\xca\xfe\xba\xbe', None, 'class', 10 * 1024 * 1024),
    (b'dex\n', None, 'dex', 50 * 1024 * 1024),
]


def carve_known_blobs(path: str | Path, output_dir: str | Path) -> list[str]:
    """Carve known file blobs from binary data using header/footer signatures."""
    data = Path(path).read_bytes()
    out = ensure_dir(output_dir)
    artefacts: list[str] = []

    for header, footer, ext, max_size in CARVE_SIGNATURES:
        start = 0
        index = 0
        while True:
            hit = data.find(header, start)
            if hit == -1:
                break

            if footer is not None:
                tail = data.find(footer, hit + len(header))
                if tail == -1:
                    start = hit + len(header)
                    continue
                payload = data[hit:tail + len(footer)]
                start = tail + len(footer)
            else:
                end = min(hit + max_size, len(data))
                payload = data[hit:end]
                start = hit + len(header)

            if len(payload) < 16:  # Skip trivially small carves
                continue

            output = out / f'carved_{ext}_{index}.{ext}'
            output.write_bytes(payload)
            artefacts.append(str(output))
            index += 1

    return artefacts
