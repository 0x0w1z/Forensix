"""Comprehensive signature-based file type detection using magic bytes."""
from __future__ import annotations

import zipfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Signature database: (magic_bytes, offset, file_type, description)
# ---------------------------------------------------------------------------

SIGNATURES: list[tuple[bytes, int, str, str]] = [
    # Images
    (b'\x89PNG\r\n\x1a\n', 0, 'png', 'PNG image'),
    (b'\xff\xd8\xff', 0, 'jpg', 'JPEG image'),
    (b'GIF87a', 0, 'gif', 'GIF87a image'),
    (b'GIF89a', 0, 'gif', 'GIF89a image'),
    (b'BM', 0, 'bmp', 'BMP image'),
    (b'RIFF', 0, 'riff', 'RIFF container'),
    (b'WEBP', 8, 'webp', 'WebP image'),
    (b'\x00\x00\x01\x00', 0, 'ico', 'ICO icon'),
    (b'II*\x00', 0, 'tiff', 'TIFF image (LE)'),
    (b'MM\x00*', 0, 'tiff', 'TIFF image (BE)'),
    (b'8BPS', 0, 'psd', 'Adobe Photoshop'),
    (b'\x00\x00\x00\x0cjP  \r\n\x87\n', 0, 'jp2', 'JPEG 2000'),

    # Audio / Video
    (b'ID3', 0, 'mp3', 'MP3 audio'),
    (b'\xff\xfb', 0, 'mp3', 'MP3 audio (no ID3)'),
    (b'fLaC', 0, 'flac', 'FLAC audio'),
    (b'OggS', 0, 'ogg', 'Ogg container'),
    (b'MAC ', 0, 'ape', 'Monkey Audio'),
    (b'wvpk', 0, 'wv', 'WavPack audio'),
    (b'\x1aE\xdf\xa3', 0, 'mkv', 'Matroska/MKV/WebM'),
    (b'FLV\x01', 0, 'flv', 'Flash Video'),
    (b'\x30\x26\xb2\x75', 0, 'wmv', 'WMV/WMA video'),
    (b'%!PS', 0, 'ps', 'PostScript'),

    # Archives
    (b'PK\x03\x04', 0, 'zip', 'ZIP archive'),
    (b'PK\x05\x06', 0, 'zip', 'ZIP archive (empty)'),
    (b'Rar!\x1a\x07\x00', 0, 'rar', 'RAR archive v4'),
    (b'Rar!\x1a\x07\x01\x00', 0, 'rar', 'RAR archive v5'),
    (b'\x1f\x8b\x08', 0, 'gz', 'Gzip compressed'),
    (b'BZh', 0, 'bz2', 'Bzip2 compressed'),
    (b'\xfd7zXZ\x00', 0, 'xz', 'XZ compressed'),
    (b'7z\xbc\xaf\x27\x1c', 0, '7z', '7-Zip archive'),
    (b'MSCF', 0, 'cab', 'Microsoft Cabinet'),
    (b'\x04\x22\x4d\x18', 0, 'lz4', 'LZ4 compressed'),
    (b'\x28\xb5\x2f\xfd', 0, 'zst', 'Zstandard compressed'),
    (b'LZIP', 0, 'lz', 'Lzip compressed'),

    # Documents
    (b'%PDF-', 0, 'pdf', 'PDF document'),
    (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 0, 'ole', 'OLE2 compound (DOC/XLS/PPT)'),
    (b'{\\rtf', 0, 'rtf', 'Rich Text Format'),

    # Executables
    (b'MZ', 0, 'exe', 'Windows PE executable'),
    (b'\x7fELF', 0, 'elf', 'ELF binary'),
    (b'\xce\xfa\xed\xfe', 0, 'macho', 'Mach-O 32-bit LE'),
    (b'\xcf\xfa\xed\xfe', 0, 'macho', 'Mach-O 64-bit LE'),
    (b'\xfe\xed\xfa\xce', 0, 'macho', 'Mach-O 32-bit BE'),
    (b'\xfe\xed\xfa\xcf', 0, 'macho', 'Mach-O 64-bit BE'),
    (b'\xca\xfe\xba\xbe', 0, 'macho', 'Mach-O fat binary'),
    (b'\xca\xfe\xba\xbe', 0, 'java-class', 'Java class file'),  # overridden by context
    (b'dex\n', 0, 'dex', 'Android DEX file'),

    # Network
    (b'\xd4\xc3\xb2\xa1', 0, 'pcap', 'PCAP capture (LE)'),
    (b'\xa1\xb2\xc3\xd4', 0, 'pcap', 'PCAP capture (BE)'),
    (b'\x0a\x0d\x0d\x0a', 0, 'pcapng', 'PCAP-NG capture'),

    # Databases
    (b'SQLite format 3\x00', 0, 'sqlite', 'SQLite database'),

    # Crypto / keys
    (b'-----BEGIN ', 0, 'pem', 'PEM encoded key/cert'),

    # Memory dumps
    (b'PAGEDU64', 0, 'dmp', 'Windows memory dump x64'),
    (b'PAGEDUMP', 0, 'dmp', 'Windows memory dump x32'),
    (b'MDMP', 0, 'mdmp', 'Windows mini dump'),

    # VM / Disk images
    (b'\x4f\x51\x46\xfb', 0, 'qcow2', 'QEMU QCOW2 image'),

    # Other
    (b'\x1f\x9d', 0, 'z', 'compress(.Z)'),
    (b'FORM', 0, 'iff', 'IFF format'),
    (b'\xef\xbb\xbf', 0, 'utf8bom', 'UTF-8 BOM text'),
]

# Additional RIFF sub-type detection
RIFF_SUBTYPES: dict[bytes, str] = {
    b'WAVE': 'wav',
    b'AVI ': 'avi',
    b'WEBP': 'webp',
    b'ACON': 'ani',
}


def magic_guess(path: str | Path) -> str:
    """Detect file type from magic bytes with comprehensive signature database."""
    path = Path(path)
    try:
        with open(path, 'rb') as f:
            head = f.read(512)
    except Exception:
        return 'unknown'

    if not head:
        return 'empty'

    best_match = 'unknown'
    best_priority = -1

    for magic, offset, ftype, _ in SIGNATURES:
        if offset + len(magic) > len(head):
            continue
        if head[offset:offset + len(magic)] == magic:
            priority = len(magic) * 10 - offset
            if priority > best_priority:
                best_priority = priority
                best_match = ftype

    # Refine RIFF sub-types
    if best_match == 'riff' and len(head) >= 12:
        sub = head[8:12]
        best_match = RIFF_SUBTYPES.get(sub, 'riff')

    # Refine ZIP sub-types (Office OOXML, APK, JAR)
    if best_match == 'zip':
        best_match = _refine_zip(path)

    # Extension fallback
    if best_match == 'unknown':
        best_match = _extension_guess(path)

    return best_match


def _refine_zip(path: Path) -> str:
    """Distinguish DOCX/XLSX/PPTX/APK/JAR/ODF from generic ZIP."""
    try:
        with zipfile.ZipFile(path, 'r') as zf:
            names = set(zf.namelist())
    except Exception:
        return 'zip'

    if any(n.startswith('word/') for n in names):
        return 'docx'
    if any(n.startswith('xl/') for n in names):
        return 'xlsx'
    if any(n.startswith('ppt/') for n in names):
        return 'pptx'
    if 'AndroidManifest.xml' in names and 'classes.dex' in names:
        return 'apk'
    if any(n.endswith('.class') for n in names) and 'META-INF/MANIFEST.MF' in names:
        return 'jar'
    if 'mimetype' in names:
        try:
            with zipfile.ZipFile(path) as zf:
                mime = zf.read('mimetype').decode('utf-8', errors='replace').strip()
            if 'opendocument.text' in mime:
                return 'odt'
            if 'opendocument.spreadsheet' in mime:
                return 'ods'
            if 'opendocument.presentation' in mime:
                return 'odp'
        except Exception:
            pass
    return 'zip'


def _extension_guess(path: Path) -> str:
    """Fall back to file extension for type detection."""
    ext_map = {
        '.txt': 'text', '.log': 'text', '.md': 'text', '.csv': 'text',
        '.json': 'json', '.xml': 'xml', '.yaml': 'yaml', '.yml': 'yaml',
        '.py': 'python', '.js': 'javascript', '.php': 'php', '.rb': 'ruby',
        '.sh': 'shell', '.bat': 'batch', '.ps1': 'powershell',
        '.pcap': 'pcap', '.pcapng': 'pcapng', '.cap': 'pcap',
        '.mem': 'memory', '.raw': 'raw', '.bin': 'binary',
        '.vmem': 'memory', '.dmp': 'memory', '.dump': 'memory', '.lime': 'memory',
        '.img': 'disk-image', '.iso': 'iso', '.dd': 'disk-image',
        '.wav': 'wav', '.mp3': 'mp3', '.flac': 'flac', '.ogg': 'ogg',
        '.png': 'png', '.jpg': 'jpg', '.jpeg': 'jpg', '.gif': 'gif',
        '.bmp': 'bmp', '.tiff': 'tiff', '.tif': 'tiff', '.webp': 'webp',
        '.pdf': 'pdf', '.docx': 'docx', '.xlsx': 'xlsx', '.pptx': 'pptx',
        '.doc': 'ole', '.xls': 'ole', '.ppt': 'ole',
        '.zip': 'zip', '.rar': 'rar', '.7z': '7z', '.tar': 'tar',
        '.gz': 'gz', '.bz2': 'bz2', '.xz': 'xz',
        '.exe': 'exe', '.dll': 'exe', '.elf': 'elf', '.so': 'elf',
        '.db': 'sqlite', '.sqlite': 'sqlite', '.sqlite3': 'sqlite',
        '.pem': 'pem', '.key': 'pem', '.crt': 'certificate', '.cer': 'certificate',
        '.apk': 'apk', '.jar': 'jar', '.class': 'java-class', '.dex': 'dex',
        '.mp4': 'mp4', '.mkv': 'mkv', '.avi': 'avi', '.mov': 'mov',
        '.flv': 'flv', '.wmv': 'wmv',
        '.psd': 'psd', '.ico': 'ico', '.icns': 'icns',
        '.ttf': 'ttf', '.otf': 'otf', '.woff': 'woff',
        '.htm': 'html', '.html': 'html', '.rtf': 'rtf',
        '.e01': 'ewf', '.vmdk': 'vmdk', '.vhd': 'vhd',
        '.qcow2': 'qcow2', '.qcow': 'qcow',
    }
    return ext_map.get(path.suffix.lower(), path.suffix.lower().removeprefix('.') or 'bin')


def describe(path: Path) -> str:
    """Return a human-readable description of the file type."""
    try:
        with open(path, 'rb') as f:
            head = f.read(512)
    except Exception:
        return 'Unknown'
    for magic, offset, ftype, description in SIGNATURES:
        if offset + len(magic) <= len(head):
            if head[offset:offset + len(magic)] == magic:
                return description
    return f'Unknown ({path.suffix})'
