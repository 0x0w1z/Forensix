"""SPECTER CLI — comprehensive forensics CTF framework command-line interface."""
from __future__ import annotations

import sys
from pathlib import Path

import click

from specter import __version__
from specter.core.autosolve import AutoSolver
from specter.core.engine import SpecterEngine
from specter.core.tooling import run_tool, tool_status
from specter.extractors.archives import extract_archive
from specter.extractors.carver import carve_known_blobs
from specter.extractors.pcap_http import extract_http_objects, extract_pcap_artifacts
from specter.radio.external import decode_multimode, decode_pocsag, decode_sstv
from specter.utils.audio import decode_morse_from_wav, render_spectrogram
from specter.utils.console import banner, print_payload
from specter.utils.files import detect_encoded_blobs, xor_single_byte_best
from specter.utils.images import export_bit_planes
from specter.utils.signatures import describe, magic_guess


def _fmt(report) -> dict:
    return report.to_dict()


# ---------------------------------------------------------------------------
# Root group
# ---------------------------------------------------------------------------

@click.group()
@click.version_option(__version__, prog_name='specter')
def cli() -> None:
    """SPECTER: extreme forensics CTF framework.

    \b
    Quick start:
      specter scan <file>           — full file analysis
      specter autosolve <file>      — recursive extraction + steg
      specter steg lsb <image>      — LSB steganography extraction
      specter decode all <file>     — try every encoding/cipher
      specter hash identify <hash>  — identify hash type
      specter pcap creds <file>     — extract credentials from PCAP
    """


# ---------------------------------------------------------------------------
# Core commands
# ---------------------------------------------------------------------------

@cli.command('toolcheck')
@click.option('--json', 'as_json', is_flag=True, help='Output as JSON')
def toolcheck(as_json: bool) -> None:
    """Check availability of external forensics tools."""
    rows = tool_status()
    print_payload(rows, as_json=as_json)


@cli.command('scan')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
@click.option('--no-external', is_flag=True, default=False, help='Skip external tools')
@click.option('--verbose', '-v', is_flag=True, help='Show all findings including info severity')
def scan_cmd(target: str, as_json: bool, no_external: bool, verbose: bool) -> None:
    """Full file analysis — runs all matching analyzers."""
    banner('SPECTER Scan', target)
    report = SpecterEngine().scan(target, with_external=not no_external)
    data = _fmt(report)
    if not verbose:
        data['findings'] = [f for f in data['findings'] if f['severity'] != 'info']
    print_payload(data, as_json=as_json)


@cli.command('solve')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), default='specter_solve_out')
@click.option('--max-depth', type=int, default=2)
@click.option('--json', 'as_json', is_flag=True)
@click.option('--no-external', is_flag=True, default=False)
def solve_cmd(target: str, out_dir: str, max_depth: int, as_json: bool, no_external: bool) -> None:
    """Archive extraction + blob carving — recursive."""
    banner('SPECTER Solve', target)
    result = AutoSolver().run(target, out_dir=out_dir, max_depth=max_depth,
                               with_external=not no_external)
    print_payload(result.to_dict(), as_json=as_json)


@cli.command('autosolve')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), default='specter_autosolve_out')
@click.option('--max-depth', type=int, default=3)
@click.option('--json', 'as_json', is_flag=True)
@click.option('--no-external', is_flag=True, default=False)
def autosolve_cmd(target: str, out_dir: str, max_depth: int, as_json: bool, no_external: bool) -> None:
    """Full recursive autosolve: scan → extract → carve → steghide bruteforce."""
    banner('SPECTER AutoSolve', target)
    result = AutoSolver().run(target, out_dir=out_dir, max_depth=max_depth,
                               with_external=not no_external)
    print_payload(result.to_dict(), as_json=as_json)


@cli.command('identify')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def identify_cmd(target: str, as_json: bool) -> None:
    """Identify file type using comprehensive magic byte database."""
    path = Path(target)
    ftype = magic_guess(path)
    description = describe(path)
    size = path.stat().st_size
    print_payload({'file': target, 'type': ftype, 'description': description,
                   'size_bytes': size, 'size_kb': round(size / 1024, 2)},
                  as_json=as_json)


# ---------------------------------------------------------------------------
# PCAP group
# ---------------------------------------------------------------------------

@cli.group('pcap')
def pcap_group() -> None:
    """PCAP / network capture analysis commands."""


@pcap_group.command('summary')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def pcap_summary(target: str, as_json: bool) -> None:
    """Network capture summary — endpoints, protocols, DNS, HTTP."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'network']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@pcap_group.command('creds')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def pcap_creds(target: str, as_json: bool) -> None:
    """Extract credentials and auth tokens from cleartext PCAP traffic."""
    from specter.analyzers.network import parse_pcap
    banner('PCAP Credential Extraction', target)
    parsed = parse_pcap(Path(target))
    result = {
        'credentials': parsed.get('credentials', []),
        'http_auth': [h for h in parsed.get('http', []) if 'Authorization' in h or 'Cookie' in h],
    }
    print_payload(result, as_json=as_json)


@pcap_group.command('dns')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def pcap_dns(target: str, as_json: bool) -> None:
    """Extract DNS queries and detect DNS tunneling."""
    from specter.analyzers.network import parse_pcap
    parsed = parse_pcap(Path(target))
    print_payload({
        'dns_queries': parsed.get('dns', []),
        'suspicious_dns': parsed.get('suspicious_dns', []),
        'total': len(parsed.get('dns', [])),
    }, as_json=as_json)


@pcap_group.command('flags')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def pcap_flags(target: str, as_json: bool) -> None:
    """Hunt for flag strings in raw packet payloads."""
    from specter.analyzers.network import parse_pcap
    parsed = parse_pcap(Path(target))
    print_payload({'flags': parsed.get('flags', [])}, as_json=as_json)


@pcap_group.command('http-extract')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def pcap_http_extract(target: str, out_dir: str, as_json: bool) -> None:
    """Extract all HTTP objects from PCAP."""
    artefacts = extract_http_objects(target, out_dir)
    print_payload({'target': target, 'out_dir': out_dir, 'artefacts': artefacts}, as_json=as_json)


@pcap_group.command('all-extract')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def pcap_all_extract(target: str, out_dir: str, as_json: bool) -> None:
    """Extract all PCAP artifacts — HTTP objects, payloads, DNS."""
    result = extract_pcap_artifacts(target, out_dir)
    print_payload(result, as_json=as_json)


# ---------------------------------------------------------------------------
# Steg group
# ---------------------------------------------------------------------------

@cli.group('steg')
def steg_group() -> None:
    """Steganography detection and extraction commands."""


@steg_group.command('image')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def steg_image(target: str, as_json: bool) -> None:
    """Full image steganography analysis."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings']
                if r['category'] in {'image', 'steg', 'png', 'metadata'}]
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@steg_group.command('text')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def steg_text(target: str, as_json: bool) -> None:
    """Text steganography — zero-width chars, whitespace, homoglyphs."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings']
                if r['category'] in {'text-steg', 'encoding', 'strings'}]
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@steg_group.command('lsb')
@click.argument('target', type=click.Path(exists=True))
@click.option('--channel', type=click.Choice(['R', 'G', 'B', 'A', 'all']), default='all')
@click.option('--plane', type=int, default=0, help='Bit plane (0=LSB, 1, 2, ...)')
@click.option('--max-chars', type=int, default=512)
@click.option('--json', 'as_json', is_flag=True)
def steg_lsb(target: str, channel: str, plane: int, max_chars: int, as_json: bool) -> None:
    """Extract LSB data from image channels."""
    from specter.analyzers.image import extract_lsb_bits, extract_lsb_rgb_interleaved
    from PIL import Image
    banner('LSB Extraction', target)
    image = Image.open(target)
    channel_map = {'R': 0, 'G': 1, 'B': 2, 'A': 3}
    results = {}

    if channel == 'all':
        # RGB interleaved (most common steg tool format)
        rgb = extract_lsb_rgb_interleaved(image, max_chars=max_chars)
        results['rgb_interleaved'] = rgb

        for ch_name, ch_idx in channel_map.items():
            if ch_name == 'A' and image.mode not in ('RGBA', 'LA'):
                continue
            text, ratio = extract_lsb_bits(image, ch_idx, plane, max_chars)
            results[f'{ch_name}_bit{plane}'] = {'text': text[:120], 'printable_ratio': round(ratio, 3)}
    else:
        ch_idx = channel_map[channel]
        text, ratio = extract_lsb_bits(image, ch_idx, plane, max_chars)
        results[f'{channel}_bit{plane}'] = {'text': text, 'printable_ratio': round(ratio, 3)}

    print_payload(results, as_json=as_json)


@steg_group.command('ela')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--output', type=click.Path(), required=True, help='Output ELA image path')
@click.option('--quality', type=int, default=95)
@click.option('--json', 'as_json', is_flag=True)
def steg_ela(target: str, output: str, quality: int, as_json: bool) -> None:
    """Error Level Analysis — detect JPEG manipulation or hidden data."""
    from PIL import Image
    import numpy as np
    from specter.analyzers.image import error_level_analysis
    banner('Error Level Analysis', target)
    image = Image.open(target)
    ela = error_level_analysis(image, quality=quality)
    # Scale for visibility
    ela_scaled = (ela / ela.max() * 255).astype(np.uint8) if ela.max() > 0 else ela.astype(np.uint8)
    Image.fromarray(ela_scaled).save(output)
    result = {
        'output': output,
        'ela_max': round(float(ela.max()), 2),
        'ela_mean': round(float(ela.mean()), 4),
        'ela_std': round(float(ela.std()), 4),
        'suspicious': float(ela.max()) > 30 or float(ela.std()) > 10,
    }
    print_payload(result, as_json=as_json)


@steg_group.command('alpha')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path())
@click.option('--json', 'as_json', is_flag=True)
def steg_alpha(target: str, out_dir: str | None, as_json: bool) -> None:
    """Analyze alpha channel for hidden data."""
    from PIL import Image
    import numpy as np
    banner('Alpha Channel Analysis', target)
    image = Image.open(target)
    if image.mode not in ('RGBA', 'LA', 'PA'):
        print_payload({'error': f'Image mode {image.mode} has no alpha channel'}, as_json=as_json)
        return
    rgba = np.array(image.convert('RGBA'))
    alpha = rgba[:, :, 3]
    unique_vals = sorted(set(alpha.flatten().tolist()))
    non_opaque = int((alpha < 255).sum())

    result = {
        'unique_alpha_values': len(unique_vals),
        'sample_values': unique_vals[:20],
        'non_opaque_pixels': non_opaque,
        'total_pixels': alpha.size,
    }

    if out_dir:
        from specter.utils.files import ensure_dir
        out_path = ensure_dir(out_dir) / 'alpha_channel.png'
        Image.fromarray(alpha, mode='L').save(out_path)
        result['saved_to'] = str(out_path)

    # Try to decode LSB of alpha
    from specter.analyzers.image import extract_lsb_bits
    text, ratio = extract_lsb_bits(image, channel=3, plane=0, max_chars=256)
    result['alpha_lsb_preview'] = text[:120]
    result['alpha_lsb_printable_ratio'] = round(ratio, 3)

    print_payload(result, as_json=as_json)


@steg_group.command('bruteforce')
@click.argument('target', type=click.Path(exists=True))
@click.option('--wordlist', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def steg_bruteforce(target: str, wordlist: str | None, as_json: bool) -> None:
    """Bruteforce steghide password with wordlist (uses stegseek if available)."""
    if wordlist:
        result = run_tool(['stegseek', str(target), str(wordlist), '-xf', f'{target}.out'], timeout=120)
        if not result['ok']:
            result = run_tool(['steghide', 'extract', '-sf', str(target),
                               '-p', '', '-xf', f'{target}.empty.out'], timeout=20)
    else:
        result = run_tool(['steghide', 'info', str(target)], timeout=30)
    print_payload(result, as_json=as_json)


@steg_group.command('unicode')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def steg_unicode(target: str, as_json: bool) -> None:
    """Detect zero-width characters, homoglyphs, and Unicode steganography."""
    from specter.utils.encoding import detect_unicode_steg
    banner('Unicode Steganography Detection', target)
    text = Path(target).read_text(encoding='utf-8', errors='replace')
    result = detect_unicode_steg(text)
    print_payload(result, as_json=as_json)


@steg_group.command('gif')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path())
@click.option('--json', 'as_json', is_flag=True)
def steg_gif(target: str, out_dir: str | None, as_json: bool) -> None:
    """Analyze GIF frames for hidden data — zero-delay frames, comments."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings']
                if r['category'] in {'image', 'steg'}]
    if out_dir:
        # Extract frames
        try:
            from PIL import Image
            from specter.utils.files import ensure_dir
            out_path = ensure_dir(out_dir)
            img = Image.open(target)
            frame_num = 0
            while True:
                img.save(out_path / f'frame_{frame_num:04d}.png')
                frame_num += 1
                img.seek(img.tell() + 1)
        except EOFError:
            pass
        except Exception as exc:
            findings.append({'category': 'error', 'title': str(exc)})

    print_payload({'target': target, 'findings': findings}, as_json=as_json)


# ---------------------------------------------------------------------------
# Extract group
# ---------------------------------------------------------------------------

@cli.group('extract')
def extract_group() -> None:
    """File extraction commands."""


@extract_group.command('archive')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def extract_archive_cmd(target: str, out_dir: str, as_json: bool) -> None:
    """Extract ZIP, TAR, GZ, BZ2, XZ, RAR archives."""
    artefacts = extract_archive(target, out_dir)
    print_payload({'target': target, 'out_dir': out_dir, 'artefacts': artefacts}, as_json=as_json)


@extract_group.command('carve')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def extract_carve_cmd(target: str, out_dir: str, as_json: bool) -> None:
    """Carve known file blobs (PNG, JPEG, PDF, ZIP) from binary data."""
    artefacts = carve_known_blobs(target, out_dir)
    print_payload({'target': target, 'out_dir': out_dir, 'artefacts': artefacts}, as_json=as_json)


@extract_group.command('planes')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def extract_planes_cmd(target: str, out_dir: str, as_json: bool) -> None:
    """Export all RGBA bit planes as separate images (32 images per channel)."""
    artefacts = export_bit_planes(target, out_dir)
    print_payload({'target': target, 'out_dir': out_dir, 'artefacts': artefacts}, as_json=as_json)


@extract_group.command('strings')
@click.argument('target', type=click.Path(exists=True))
@click.option('--min-len', type=int, default=4, help='Minimum string length')
@click.option('--pattern', '-p', type=str, help='Filter strings by regex pattern')
@click.option('--json', 'as_json', is_flag=True)
def extract_strings_cmd(target: str, min_len: int, pattern: str | None, as_json: bool) -> None:
    """Extract printable strings from any file, optionally filtered."""
    import re
    data = Path(target).read_bytes()
    pat = re.compile(rb'[\x20-\x7e]{' + str(min_len).encode() + rb',}')
    strings = [m.group().decode('utf-8', errors='replace') for m in pat.finditer(data)]
    if pattern:
        filt = re.compile(pattern, re.IGNORECASE)
        strings = [s for s in strings if filt.search(s)]
    # Flag highlighting
    flag_pat = re.compile(r'(?:flag|ctf|htb|thm)\{[^}]{1,100}\}', re.IGNORECASE)
    flags = [s for s in strings if flag_pat.search(s)]
    print_payload({
        'total_strings': len(strings),
        'flags': flags[:20],
        'sample': strings[:50],
    }, as_json=as_json)


@extract_group.command('metadata')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def extract_metadata_cmd(target: str, as_json: bool) -> None:
    """Extract all metadata using exiftool."""
    result = run_tool(['exiftool', '-j', str(target)], timeout=30)
    if result['ok'] and result['stdout']:
        import json as _json
        try:
            data = _json.loads(result['stdout'])
            print_payload(data, as_json=as_json)
        except Exception:
            print_payload({'raw': result['stdout']}, as_json=as_json)
    else:
        print_payload({'error': result.get('stderr', 'exiftool not available')}, as_json=as_json)


@extract_group.command('xor')
@click.argument('target', type=click.Path(exists=True))
@click.option('--key', '-k', type=str, required=True, help='Key as hex (e.g. 0x41 or 4142ab)')
@click.option('-o', '--output', type=click.Path(), help='Output file path')
@click.option('--json', 'as_json', is_flag=True)
def extract_xor_cmd(target: str, key: str, output: str | None, as_json: bool) -> None:
    """XOR file with a given key (repeating)."""
    from specter.utils.crypto import xor_multi_byte
    data = Path(target).read_bytes()
    key_bytes = bytes.fromhex(key.replace('0x', '').replace(' ', ''))
    result_bytes = xor_multi_byte(data, key_bytes)
    if output:
        Path(output).write_bytes(result_bytes)
    print_payload({
        'key_hex': key_bytes.hex(),
        'input_size': len(data),
        'output': output,
        'preview': result_bytes[:200].decode('utf-8', errors='replace'),
    }, as_json=as_json)


@extract_group.command('pcap-http')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def extract_pcap_http_cmd(target: str, out_dir: str, as_json: bool) -> None:
    """Extract HTTP objects from PCAP."""
    artefacts = extract_http_objects(target, out_dir)
    print_payload({'target': target, 'out_dir': out_dir, 'artefacts': artefacts}, as_json=as_json)


@extract_group.command('pcap-all')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def extract_pcap_all_cmd(target: str, out_dir: str, as_json: bool) -> None:
    """Extract all artifacts from PCAP — HTTP, DNS, payloads."""
    result = extract_pcap_artifacts(target, out_dir)
    print_payload(result, as_json=as_json)


@extract_group.command('frames')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--out-dir', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def extract_frames_cmd(target: str, out_dir: str, as_json: bool) -> None:
    """Extract all frames from GIF/video as separate images."""
    from PIL import Image
    from specter.utils.files import ensure_dir
    out_path = ensure_dir(out_dir)
    frames = []
    try:
        img = Image.open(target)
        frame_num = 0
        while True:
            out_file = out_path / f'frame_{frame_num:04d}.png'
            img.save(str(out_file))
            frames.append(str(out_file))
            frame_num += 1
            img.seek(img.tell() + 1)
    except EOFError:
        pass
    except Exception as exc:
        print_payload({'error': str(exc)}, as_json=as_json)
        return
    print_payload({'frames': len(frames), 'out_dir': out_dir, 'files': frames[:20]}, as_json=as_json)


# ---------------------------------------------------------------------------
# Decode group
# ---------------------------------------------------------------------------

@cli.group('decode')
def decode_group() -> None:
    """Decoding, cipher analysis, and encoding detection commands."""


@decode_group.command('all')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_all_cmd(target: str, as_json: bool) -> None:
    """Try every common CTF encoding on the file content."""
    from specter.utils.encoding import try_all_decodings
    banner('Try All Encodings', target)
    data = Path(target).read_bytes()
    text = data.decode('utf-8', errors='replace').strip()
    result = try_all_decodings(text)
    print_payload(result, as_json=as_json)


@decode_group.command('blobs')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_blobs(target: str, as_json: bool) -> None:
    """Detect and attempt to decode Base64/Hex blobs in file."""
    data = Path(target).read_bytes()
    result = {
        'encoded': detect_encoded_blobs(data),
        'xor_single_byte': xor_single_byte_best(data[:512], top=5),
    }
    print_payload(result, as_json=as_json)


@decode_group.command('base64')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_base64_cmd(text: str, as_json: bool) -> None:
    """Decode Base64 (standard and URL-safe variants)."""
    from specter.utils.encoding import try_base64, try_base64_urlsafe
    result = {'standard': try_base64(text), 'urlsafe': try_base64_urlsafe(text)}
    print_payload(result, as_json=as_json)


@decode_group.command('base32')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_base32_cmd(text: str, as_json: bool) -> None:
    """Decode Base32 encoded text."""
    from specter.utils.encoding import try_base32
    print_payload(try_base32(text), as_json=as_json)


@decode_group.command('base58')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_base58_cmd(text: str, as_json: bool) -> None:
    """Decode Base58 (Bitcoin-style) encoded text."""
    from specter.utils.encoding import try_base58
    print_payload(try_base58(text), as_json=as_json)


@decode_group.command('base85')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_base85_cmd(text: str, as_json: bool) -> None:
    """Decode Base85 / Ascii85 encoded text."""
    from specter.utils.encoding import try_base85
    print_payload(try_base85(text), as_json=as_json)


@decode_group.command('hex')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_hex_cmd(text: str, as_json: bool) -> None:
    """Decode hex-encoded string."""
    from specter.utils.encoding import try_hex
    print_payload(try_hex(text), as_json=as_json)


@decode_group.command('binary')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_binary_cmd(text: str, as_json: bool) -> None:
    """Decode binary-encoded string (space-separated bytes)."""
    from specter.utils.encoding import try_binary
    print_payload(try_binary(text), as_json=as_json)


@decode_group.command('morse')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_morse_cmd(target: str, as_json: bool) -> None:
    """Decode Morse code from WAV file or text file."""
    suffix = Path(target).suffix.lower()
    if suffix == '.wav':
        print_payload(decode_morse_from_wav(target), as_json=as_json)
    else:
        from specter.utils.encoding import morse_decode
        text = Path(target).read_text(errors='replace').strip()
        result = {'decoded': morse_decode(text), 'input': text[:100]}
        print_payload(result, as_json=as_json)


@decode_group.command('morse-text')
@click.argument('morse')
@click.option('--json', 'as_json', is_flag=True)
def decode_morse_text_cmd(morse: str, as_json: bool) -> None:
    """Decode a Morse code string directly (e.g. '.-. ..')."""
    from specter.utils.encoding import morse_decode
    print_payload({'input': morse, 'decoded': morse_decode(morse)}, as_json=as_json)


@decode_group.command('caesar')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_caesar_cmd(text: str, as_json: bool) -> None:
    """Bruteforce all Caesar/ROT shifts and rank by English score."""
    from specter.utils.crypto import caesar_brute
    results = caesar_brute(text)
    print_payload({'best_5': results, 'rot13': results[12] if len(results) > 12 else None},
                  as_json=as_json)


@decode_group.command('atbash')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_atbash_cmd(text: str, as_json: bool) -> None:
    """Decode Atbash cipher (A↔Z, B↔Y, ...)."""
    from specter.utils.crypto import atbash
    print_payload({'decoded': atbash(text)}, as_json=as_json)


@decode_group.command('vigenere')
@click.argument('text')
@click.option('--key', '-k', type=str, help='Known key (skip key-length analysis)')
@click.option('--json', 'as_json', is_flag=True)
def decode_vigenere_cmd(text: str, key: str | None, as_json: bool) -> None:
    """Vigenere cipher analysis: key length estimation (IoC) and decryption."""
    from specter.utils.crypto import vigenere_key_length, vigenere_decrypt
    result: dict = {}
    if key:
        result['decrypted'] = vigenere_decrypt(text, key)
        result['key_used'] = key
    else:
        key_lengths = vigenere_key_length(text)
        result['key_length_candidates'] = key_lengths[:5]
        result['hint'] = 'Use --key <KEY> once you know the key'
    print_payload(result, as_json=as_json)


@decode_group.command('xor-brute')
@click.argument('target', type=click.Path(exists=True))
@click.option('--top', type=int, default=10)
@click.option('--json', 'as_json', is_flag=True)
def decode_xor_brute_cmd(target: str, top: int, as_json: bool) -> None:
    """Bruteforce single-byte XOR and rank by English text score."""
    from specter.utils.crypto import xor_bruteforce
    banner('XOR Single-Byte Bruteforce', target)
    data = Path(target).read_bytes()
    results = xor_bruteforce(data, top=top)
    print_payload({'results': results}, as_json=as_json)


@decode_group.command('xor-key-len')
@click.argument('target', type=click.Path(exists=True))
@click.option('--max-len', type=int, default=32)
@click.option('--json', 'as_json', is_flag=True)
def decode_xor_key_len_cmd(target: str, max_len: int, as_json: bool) -> None:
    """Estimate repeating-key XOR key length using Hamming distance."""
    from specter.utils.crypto import find_xor_key_length, recover_xor_key, xor_multi_byte
    data = Path(target).read_bytes()
    key_lengths = find_xor_key_length(data, max_len=max_len)
    result = {'key_length_candidates': key_lengths[:5]}
    if key_lengths:
        best_len = key_lengths[0]['key_len']
        key = recover_xor_key(data, best_len)
        plaintext = xor_multi_byte(data[:256], key)
        result['best_guess'] = {
            'key_len': best_len,
            'key_hex': key.hex(),
            'key_ascii': key.decode('utf-8', errors='replace'),
            'plaintext_preview': plaintext.decode('utf-8', errors='replace'),
        }
    print_payload(result, as_json=as_json)


@decode_group.command('frequency')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_frequency_cmd(target: str, as_json: bool) -> None:
    """Letter frequency analysis — IoC, cipher type hints."""
    from specter.utils.crypto import frequency_analysis, detect_cipher_type
    text = Path(target).read_text(errors='replace')
    freq = frequency_analysis(text)
    cipher_hints = detect_cipher_type(text)
    print_payload({'frequency': freq, 'cipher_hints': cipher_hints}, as_json=as_json)


@decode_group.command('jwt')
@click.argument('token')
@click.option('--json', 'as_json', is_flag=True)
def decode_jwt_cmd(token: str, as_json: bool) -> None:
    """Decode JWT token (no signature verification)."""
    from specter.utils.encoding import decode_jwt
    print_payload(decode_jwt(token), as_json=as_json)


@decode_group.command('url')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_url_cmd(text: str, as_json: bool) -> None:
    """URL-decode a string (handles double encoding too)."""
    from specter.utils.encoding import try_url_decode
    print_payload(try_url_decode(text), as_json=as_json)


@decode_group.command('html')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_html_cmd(text: str, as_json: bool) -> None:
    """Decode HTML entities."""
    from specter.utils.encoding import try_html_entities
    print_payload(try_html_entities(text), as_json=as_json)


@decode_group.command('bacon')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_bacon_cmd(text: str, as_json: bool) -> None:
    """Decode Bacon's cipher (A/B groups of 5)."""
    from specter.utils.crypto import bacon_decode
    print_payload({'decoded': bacon_decode(text)}, as_json=as_json)


@decode_group.command('railfence')
@click.argument('text')
@click.option('--rails', type=int, help='Number of rails (or brute all if not given)')
@click.option('--json', 'as_json', is_flag=True)
def decode_railfence_cmd(text: str, rails: int | None, as_json: bool) -> None:
    """Rail Fence cipher — decrypt or bruteforce rail count."""
    from specter.utils.crypto import railfence_decrypt, railfence_brute
    if rails:
        print_payload({'rails': rails, 'decoded': railfence_decrypt(text, rails)}, as_json=as_json)
    else:
        print_payload({'brute_results': railfence_brute(text)}, as_json=as_json)


@decode_group.command('polybius')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_polybius_cmd(text: str, as_json: bool) -> None:
    """Decode Polybius square cipher (pairs of digits 1-5)."""
    from specter.utils.crypto import polybius_decode
    print_payload({'decoded': polybius_decode(text)}, as_json=as_json)


@decode_group.command('tap')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_tap_cmd(text: str, as_json: bool) -> None:
    """Decode tap code (prison tap code, Polybius variant)."""
    from specter.utils.crypto import tap_code_decode
    print_payload({'decoded': tap_code_decode(text)}, as_json=as_json)


@decode_group.command('dna')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_dna_cmd(text: str, as_json: bool) -> None:
    """Decode DNA encoding (ACGT → binary → ASCII)."""
    from specter.utils.crypto import dna_decode
    print_payload({'decoded': dna_decode(text)}, as_json=as_json)


@decode_group.command('braille')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_braille_cmd(text: str, as_json: bool) -> None:
    """Decode Unicode Braille characters."""
    from specter.utils.encoding import braille_decode
    print_payload({'decoded': braille_decode(text)}, as_json=as_json)


@decode_group.command('pdf')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_pdf(target: str, as_json: bool) -> None:
    """PDF structure analysis."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'pdf']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@decode_group.command('disk')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_disk(target: str, as_json: bool) -> None:
    """Disk image / MBR analysis."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'disk']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@decode_group.command('audio')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_audio(target: str, as_json: bool) -> None:
    """Audio steganography analysis."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] in {'audio', 'steg'}]
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@decode_group.command('spectrogram')
@click.argument('target', type=click.Path(exists=True))
@click.option('-o', '--output', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def decode_spectrogram_cmd(target: str, output: str, as_json: bool) -> None:
    """Render audio spectrogram — reveals hidden visual messages."""
    artefact = render_spectrogram(target, output)
    print_payload({'target': target, 'output': artefact}, as_json=as_json)


@decode_group.command('dtmf')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_dtmf_cmd(target: str, as_json: bool) -> None:
    """Detect and decode DTMF (phone keypad) tones from WAV file."""
    from specter.analyzers.audio import decode_dtmf
    banner('DTMF Tone Detection', target)
    result = decode_dtmf(target)
    print_payload(result, as_json=as_json)


@decode_group.command('qr')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_qr_cmd(target: str, as_json: bool) -> None:
    """Decode QR codes / barcodes from an image."""
    from specter.utils.encoding import read_qr_from_image
    banner('QR/Barcode Detection', target)
    print_payload(read_qr_from_image(target), as_json=as_json)


@decode_group.command('xxd')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def decode_xxd_cmd(target: str, as_json: bool) -> None:
    """Parse xxd/hexdump output back to binary and preview."""
    from specter.utils.encoding import from_xxd, to_xxd
    text = Path(target).read_text(errors='replace')
    binary = from_xxd(text)
    result = {
        'recovered_bytes': len(binary),
        'preview_hex': binary[:32].hex(),
        'preview_ascii': binary[:32].decode('utf-8', errors='replace'),
        'xxd_back': to_xxd(binary[:64]),
    }
    print_payload(result, as_json=as_json)


@decode_group.command('t9')
@click.argument('text')
@click.option('--json', 'as_json', is_flag=True)
def decode_t9_cmd(text: str, as_json: bool) -> None:
    """Decode T9 phone keypad encoding (e.g. 2=a, 22=b, 222=c)."""
    from specter.utils.encoding import t9_decode
    result = t9_decode(text)
    print_payload({'decoded_chars': result, 'word': ''.join(result)}, as_json=as_json)


# ---------------------------------------------------------------------------
# Hash group
# ---------------------------------------------------------------------------

@cli.group('hash')
def hash_group() -> None:
    """Hash identification and analysis commands."""


@hash_group.command('identify')
@click.argument('value')
@click.option('--json', 'as_json', is_flag=True)
def hash_identify_cmd(value: str, as_json: bool) -> None:
    """Identify the type of a hash value."""
    from specter.utils.crypto import identify_hash
    matches = identify_hash(value)
    print_payload({'hash': value, 'length': len(value), 'possible_types': matches}, as_json=as_json)


@hash_group.command('compute')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def hash_compute_cmd(target: str, as_json: bool) -> None:
    """Compute MD5, SHA1, SHA256, SHA512 hashes of a file."""
    from specter.utils.crypto import hash_bytes
    data = Path(target).read_bytes()
    print_payload(hash_bytes(data), as_json=as_json)


# ---------------------------------------------------------------------------
# Analyze group (format-specific deep dive)
# ---------------------------------------------------------------------------

@cli.group('analyze')
def analyze_group() -> None:
    """Deep format-specific analysis commands."""


@analyze_group.command('elf')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def analyze_elf_cmd(target: str, as_json: bool) -> None:
    """Deep ELF binary analysis — sections, imports, packers, strings."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'binary']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@analyze_group.command('pe')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def analyze_pe_cmd(target: str, as_json: bool) -> None:
    """Deep PE (Windows) binary analysis — sections, imports, overlay, packers."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'binary']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@analyze_group.command('office')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def analyze_office_cmd(target: str, as_json: bool) -> None:
    """Analyze DOCX/XLSX/PPTX/ODF for hidden data, macros, metadata."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'office']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@analyze_group.command('gif')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def analyze_gif_cmd(target: str, as_json: bool) -> None:
    """Analyze GIF frames, comments, zero-delay frames."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings']
                if r['category'] in {'image', 'steg'}]
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@analyze_group.command('memory')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def analyze_memory_cmd(target: str, as_json: bool) -> None:
    """Memory dump analysis — flags, credentials, process artifacts."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'memory']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@analyze_group.command('sqlite')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def analyze_sqlite_cmd(target: str, as_json: bool) -> None:
    """SQLite database analysis — tables, records, deleted data."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'database']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@analyze_group.command('pdf')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def analyze_pdf_cmd(target: str, as_json: bool) -> None:
    """PDF analysis — embedded objects, JavaScript, streams."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'pdf']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@analyze_group.command('rsa')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def analyze_rsa_cmd(target: str, as_json: bool) -> None:
    """Detect RSA parameters (large integers) in a file."""
    from specter.utils.crypto import detect_rsa_params
    text = Path(target).read_text(errors='replace')
    print_payload(detect_rsa_params(text), as_json=as_json)


# ---------------------------------------------------------------------------
# Radio group
# ---------------------------------------------------------------------------

@cli.group('radio')
def radio_group() -> None:
    """Radio signal decoding commands."""


@radio_group.command('pocsag')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def radio_pocsag(target: str, as_json: bool) -> None:
    """Decode POCSAG pager messages."""
    result = decode_pocsag(target)
    print_payload(result, as_json=as_json)


@radio_group.command('multimode')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def radio_multimode(target: str, as_json: bool) -> None:
    """Decode multimode radio signals."""
    result = decode_multimode(target)
    print_payload(result, as_json=as_json)


@radio_group.command('sstv')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def radio_sstv(target: str, as_json: bool) -> None:
    """Decode Slow-Scan TV (SSTV) from audio file."""
    result = decode_sstv(target)
    print_payload(result, as_json=as_json)


# ---------------------------------------------------------------------------
# PNG specific (keep backward compat)
# ---------------------------------------------------------------------------

@cli.group('png')
def png_group() -> None:
    """PNG-specific forensics commands."""


@png_group.command('chunks')
@click.argument('target', type=click.Path(exists=True))
@click.option('--json', 'as_json', is_flag=True)
def png_chunks_cmd(target: str, as_json: bool) -> None:
    """Parse all PNG chunks and show unusual/suspicious ones."""
    report = SpecterEngine().scan(target)
    findings = [r for r in _fmt(report)['findings'] if r['category'] == 'png']
    print_payload({'target': target, 'findings': findings}, as_json=as_json)


@png_group.command('inject')
@click.argument('target', type=click.Path(exists=True))
@click.option('--chunk-name', type=str, required=True, help='4-char chunk type (e.g. tEXt)')
@click.option('--data', type=str, required=True, help='Data to inject')
@click.option('-o', '--output', type=click.Path(), required=True)
@click.option('--json', 'as_json', is_flag=True)
def png_inject_cmd(target: str, chunk_name: str, data: str, output: str, as_json: bool) -> None:
    """Inject a custom chunk into a PNG file (useful for CTF challenges)."""
    import struct, zlib
    raw = Path(target).read_bytes()
    if raw[:8] != b'\x89PNG\r\n\x1a\n':
        print_payload({'error': 'Not a PNG file'}, as_json=as_json)
        return
    # Insert before IEND
    iend_pos = raw.rfind(b'IEND')
    if iend_pos == -1:
        print_payload({'error': 'IEND chunk not found'}, as_json=as_json)
        return
    chunk_type = chunk_name.encode('ascii')[:4]
    chunk_data = data.encode('utf-8')
    crc = zlib.crc32(chunk_type + chunk_data) & 0xffffffff
    new_chunk = struct.pack('>I', len(chunk_data)) + chunk_type + chunk_data + struct.pack('>I', crc)
    new_png = raw[:iend_pos - 4] + new_chunk + raw[iend_pos - 4:]
    Path(output).write_bytes(new_png)
    print_payload({'output': output, 'chunk': chunk_name, 'data_size': len(chunk_data)},
                  as_json=as_json)


# ---------------------------------------------------------------------------
# Tips / cheatsheet
# ---------------------------------------------------------------------------

@cli.command('cheatsheet')
@click.option('--topic', type=click.Choice([
    'steg', 'encoding', 'network', 'memory', 'disk', 'audio', 'crypto', 'all'
]), default='all')
def cheatsheet_cmd(topic: str) -> None:
    """Display forensics CTF cheatsheet and common techniques."""
    tips = {
        'steg': [
            'Image LSB:        specter steg lsb <img> --channel all',
            'Bit planes:       specter extract planes <img> -o ./planes',
            'ELA:              specter steg ela <img.jpg> -o ela.png',
            'Alpha channel:    specter steg alpha <img.png>',
            'zsteg:            zsteg -a <img.png>',
            'steghide info:    steghide info <img.jpg>',
            'stegseek:         stegseek <img.jpg> rockyou.txt',
            'outguess:         outguess -r <img.jpg> out.txt',
            'openstego:        openstego extract -mf <img.png> -op ./out',
            'GIF frames:       specter steg gif <img.gif> -o ./frames',
            'Unicode steg:     specter steg unicode <file.txt>',
            'EXIF hidden:      exiftool <file> | grep -i comment',
            'Strings:          strings <file> | grep -i flag',
        ],
        'encoding': [
            'Try all:          specter decode all <file>',
            'Base64:           specter decode base64 "<text>"',
            'Base32:           specter decode base32 "<text>"',
            'Base58:           specter decode base58 "<text>"',
            'Base85:           specter decode base85 "<text>"',
            'Hex:              specter decode hex "<text>"',
            'Binary:           specter decode binary "01100110..."',
            'Caesar brute:     specter decode caesar "<text>"',
            'Vigenere:         specter decode vigenere "<text>" --key KEY',
            'XOR brute:        specter decode xor-brute <file>',
            'XOR key length:   specter decode xor-key-len <file>',
            'Morse (audio):    specter decode morse <file.wav>',
            'Morse (text):     specter decode morse-text ".- .-. ."',
            'Rail fence:       specter decode railfence "<text>"',
            'Polybius:         specter decode polybius "11 52 ..."',
            'Bacon cipher:     specter decode bacon "AABBA..."',
            'DNA encoding:     specter decode dna "ACGTACGT..."',
            'Braille:          specter decode braille "⠓⠑⠇⠇⠕"',
            'JWT decode:       specter decode jwt "eyJ..."',
            'Hash identify:    specter hash identify "<hash>"',
            'Frequency:        specter decode frequency <file>',
        ],
        'network': [
            'Full PCAP scan:   specter scan <file.pcap>',
            'Credentials:      specter pcap creds <file.pcap>',
            'DNS queries:      specter pcap dns <file.pcap>',
            'Flags in traffic: specter pcap flags <file.pcap>',
            'Extract HTTP:     specter pcap http-extract <file.pcap> -o ./out',
            'tshark HTTP:      tshark -r <file> -Y "http" -T fields -e http.file_data',
            'tshark follow:    tshark -r <file> -z follow,tcp,ascii,0',
            'Wireshark filter: frame contains "flag{"',
            'FTP creds:        tshark -r <file> -Y "ftp" -T fields -e ftp.request.arg',
            'Export objects:   tshark -r <file> --export-objects http,./http',
            'SMTP email:       tshark -r <file> -Y "smtp" -T fields -e smtp.req.parameter',
        ],
        'memory': [
            'Full dump scan:   specter analyze memory <dump.mem>',
            'Image info:       volatility -f <dump> imageinfo',
            'Profile detect:   vol3 -f <dump> windows.info',
            'Process list:     vol.py -f <dump> --profile=WIN7 pslist',
            'Process tree:     vol.py -f <dump> --profile=WIN7 pstree',
            'Cmdline:          vol.py -f <dump> --profile=WIN7 cmdline',
            'Network:          vol.py -f <dump> --profile=WIN7 netscan',
            'Files:            vol.py -f <dump> --profile=WIN7 filescan',
            'Dump files:       vol.py -f <dump> --profile=WIN7 dumpfiles -D ./out',
            'Registry:         vol.py -f <dump> --profile=WIN7 printkey',
            'Clipboard:        vol.py -f <dump> --profile=WIN7 clipboard',
            'Hashes:           vol.py -f <dump> --profile=WIN7 hashdump',
            'Strings hunt:     strings -e l <dump.mem> | grep -i flag',
            'Bulk extractor:   bulk_extractor -o ./out <dump.mem>',
        ],
        'disk': [
            'Disk scan:        specter decode disk <image.dd>',
            'Mount image:      sudo mount -o loop,ro <image.dd> /mnt/img',
            'Autopsy/Sleuth:   autopsy or fsstat / fls / icat',
            'ADS (NTFS):       streams -s <dir> or dir /R (Windows)',
            'Deleted files:    photorec <image.dd>',
            'File system:      sleuthkit: mmls / fsstat / fls',
            'Timeline:         log2timeline / plaso',
            'FTK Imager:       GUI tool for Windows forensics',
            'Carving:          foremost -t all -i <image.dd> -o ./out',
            'MFT parsing:      analyzeMFT / MFTECmd',
            'Recycle bin:      $Recycle.Bin / $I*$R* files',
        ],
        'audio': [
            'Full audio scan:  specter analyze audio <file.wav>',
            'Spectrogram:      specter decode spectrogram <file.wav> -o spec.png',
            'DTMF decode:      specter decode dtmf <file.wav>',
            'Morse (WAV):      specter decode morse <file.wav>',
            'Audacity:         View > Spectrogram, Edit > Find Zeros',
            'SoX:              sox <in.wav> -n spectrogram -o spec.png',
            'SSTV decode:      specter radio sstv <file.wav>',
            'LSB audio:        wav-steg, mp3stego, steganalysis tools',
            'ID3 tags:         specter scan <file.mp3> (check metadata)',
            'Phase coding:     scipy.signal for phase analysis',
            'Steghide WAV:     steghide extract -sf <file.wav>',
        ],
        'crypto': [
            'XOR brute:        specter decode xor-brute <file>',
            'XOR key length:   specter decode xor-key-len <file>',
            'Caesar brute:     specter decode caesar "<text>"',
            'Vigenere IoC:     specter decode vigenere "<text>"',
            'Frequency:        specter decode frequency <file>',
            'RSA detect:       specter analyze rsa <file>',
            'Hash identify:    specter hash identify "<hash>"',
            'CyberChef:        https://gchq.github.io/CyberChef/',
            'dcode.fr:         https://www.dcode.fr/en (100+ ciphers)',
            'Atbash:           specter decode atbash "<text>"',
            'Rail fence:       specter decode railfence "<text>"',
            'Polybius:         specter decode polybius "<text>"',
            'Bacon cipher:     specter decode bacon "<text>"',
            'DNA encoding:     specter decode dna "ACGT..."',
        ],
    }

    if topic == 'all':
        for section, lines in tips.items():
            click.echo(f'\n{"=" * 60}')
            click.echo(f'  {section.upper()} FORENSICS')
            click.echo('=' * 60)
            for line in lines:
                click.echo(f'  {line}')
    else:
        click.echo(f'\n{"=" * 60}')
        click.echo(f'  {topic.upper()} FORENSICS CHEATSHEET')
        click.echo('=' * 60)
        for line in tips.get(topic, ['No tips for this topic.']):
            click.echo(f'  {line}')
