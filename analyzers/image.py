"""Image steganography analyzer — LSB all channels, bit planes, alpha, ELA, palette."""
from __future__ import annotations

import io
import math
from collections import Counter
from pathlib import Path

import numpy as np
from PIL import Image

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport


def extract_lsb_bits(image: Image.Image, channel: int = 0, plane: int = 0,
                      max_chars: int = 512) -> tuple[str, float]:
    """Extract LSB from a specific channel and bit plane, return text + printable ratio."""
    arr = np.array(image.convert('RGBA'))
    flat = arr[:, :, channel].flatten()
    bits = [(int(px) >> plane) & 1 for px in flat[:max_chars * 8]]
    chars = []
    for i in range(0, len(bits) - 7, 8):
        val = int(''.join(str(b) for b in bits[i:i + 8]), 2)
        chars.append(chr(val) if 32 <= val < 127 else '.')
    text = ''.join(chars)
    ratio = sum(1 for c in text if c != '.') / max(1, len(text))
    return text, ratio


def extract_lsb_rgb_interleaved(image: Image.Image, max_chars: int = 512) -> str:
    """Extract LSBs from R, G, B interleaved (common steg tool output)."""
    arr = np.array(image.convert('RGB')).reshape(-1, 3)
    bits: list[str] = []
    for pixel in arr[:max_chars * 8 // 3 + 1]:
        for ch in pixel:
            bits.append(str(int(ch) & 1))
    chars = []
    for i in range(0, len(bits) - 7, 8):
        val = int(''.join(bits[i:i + 8]), 2)
        chars.append(chr(val) if 32 <= val < 127 else '.')
    return ''.join(chars)


def lsb_balance(arr: np.ndarray, channel: int = 0, plane: int = 0) -> tuple[int, int, float]:
    """Compute LSB balance (zeros vs ones) for a given channel/plane."""
    flat = arr[:, :, channel].flatten()
    bits = (flat.astype(np.uint64) >> plane) & 1
    zeros = int((bits == 0).sum())
    ones = int((bits == 1).sum())
    imbalance = abs(zeros - ones) / max(1, zeros + ones)
    return zeros, ones, round(float(imbalance), 6)


def error_level_analysis(image: Image.Image, quality: int = 95) -> np.ndarray:
    """Compute Error Level Analysis (ELA) — detect JPEG re-saves at different quality."""
    buf = io.BytesIO()
    image.convert('RGB').save(buf, format='JPEG', quality=quality)
    buf.seek(0)
    recompressed = Image.open(buf)
    orig_arr = np.array(image.convert('RGB')).astype(np.float32)
    recomp_arr = np.array(recompressed).astype(np.float32)
    ela = np.abs(orig_arr - recomp_arr)
    return ela


class ImageAnalyzer(Analyzer):
    name = 'image'

    def supports(self, target: Path, file_type: str) -> bool:
        return file_type in {'png', 'jpg', 'jpeg', 'bmp', 'gif', 'tiff', 'webp', 'psd'}

    def run(self, target: Path, report: ScanReport) -> None:
        try:
            image = Image.open(target)
        except Exception as exc:
            report.add('image', 'Failed to open image', error=str(exc))
            return

        mode = image.mode
        width, height = image.size
        report.add('image', 'Image parsed',
                   width=width, height=height, mode=mode,
                   format=image.format or 'unknown')

        # Convert to RGBA for analysis
        try:
            rgba = np.array(image.convert('RGBA'))
        except Exception:
            return

        channels = {'R': 0, 'G': 1, 'B': 2, 'A': 3}

        # LSB analysis across all channels and bit planes
        suspicious_lsb: list[dict] = []
        for ch_name, ch_idx in channels.items():
            # Skip alpha if image has no alpha
            if ch_name == 'A' and mode not in ('RGBA', 'LA', 'PA'):
                continue
            for plane in range(4):  # Check bits 0–3
                text, ratio = extract_lsb_bits(image, channel=ch_idx, plane=plane, max_chars=256)
                zeros, ones, imbalance = lsb_balance(rgba, ch_idx, plane)
                if ratio > 0.35 and plane == 0:
                    suspicious_lsb.append({
                        'channel': ch_name, 'plane': plane,
                        'printable_ratio': round(ratio, 3),
                        'preview': text[:80],
                        'imbalance': imbalance,
                    })
                elif imbalance < 0.05 and plane == 0:
                    suspicious_lsb.append({
                        'channel': ch_name, 'plane': plane,
                        'note': 'Very uniform LSB (near 50/50) — possible carrier',
                        'imbalance': imbalance,
                    })

        if suspicious_lsb:
            report.add('steg', 'LSB anomalies detected across channels', severity='high',
                       findings=suspicious_lsb[:8])

        # Interleaved RGB LSB extraction (OpenStego / many tools)
        rgb_lsb = extract_lsb_rgb_interleaved(image, max_chars=256)
        rgb_ratio = sum(1 for c in rgb_lsb if c != '.') / max(1, len(rgb_lsb))
        if rgb_ratio > 0.35:
            report.add('steg', 'RGB interleaved LSB looks printable', severity='high',
                       preview=rgb_lsb[:120], printable_ratio=round(rgb_ratio, 3))

        # Alpha channel analysis (RGBA only)
        if mode in ('RGBA', 'LA'):
            alpha = rgba[:, :, 3]
            unique_alpha = len(np.unique(alpha))
            if unique_alpha < 5:
                report.add('steg', 'Very few unique alpha values — suspicious', severity='medium',
                           unique_values=unique_alpha)
            non_max_alpha = int((alpha < 255).sum())
            if non_max_alpha > 0:
                report.add('steg', 'Non-opaque pixels found in alpha channel', severity='medium',
                           count=non_max_alpha,
                           hint='Check alpha channel for hidden data')

        # Palette anomalies (P mode)
        if image.mode == 'P':
            palette = image.getpalette() or []
            triples = list(zip(*(iter(palette),) * 3))
            dupes = sum(count > 1 for count in Counter(triples).values())
            if dupes:
                report.add('steg', 'Palette duplication anomaly found', severity='medium',
                           duplicate_entries=dupes,
                           hint='Duplicate palette entries can encode 1 bit per pixel')

        # ELA for JPEG images
        if target.suffix.lower() in ('.jpg', '.jpeg'):
            try:
                ela = error_level_analysis(image)
                ela_max = float(ela.max())
                ela_mean = float(ela.mean())
                ela_std = float(ela.std())
                report.add('steg', 'Error Level Analysis (ELA) computed',
                           ela_max=round(ela_max, 2),
                           ela_mean=round(ela_mean, 4),
                           ela_std=round(ela_std, 4))
                if ela_max > 30 or ela_std > 10:
                    report.add('steg', 'ELA shows high variation — possible manipulation or steg', severity='medium',
                               hint='Visualize ELA with: specter steg ela <file> -o ela_out.png')
            except Exception:
                pass

        # Pixel distribution anomaly
        rgb = np.array(image.convert('RGB'))
        flat = rgb.reshape(-1, 3)
        # Check if LSB plane of R channel deviates significantly
        lsb_r = flat[:, 0] & 1
        lsb_ratio = float(lsb_r.mean())
        report.add('steg', 'R-channel LSB ratio', ratio=round(lsb_ratio, 5))
        if 0.35 < lsb_ratio < 0.65:
            report.add('steg', 'R-channel LSB is carrier-uniform (near 50/50)', severity='medium')

        # Unusual image dimensions (steganography capacity hint)
        total_pixels = width * height
        capacity_bits = total_pixels * 3  # RGB LSB
        capacity_bytes = capacity_bits // 8
        report.add('image', 'LSB steganography capacity estimate',
                   total_pixels=total_pixels,
                   lsb_capacity_bytes=capacity_bytes,
                   lsb_capacity_kb=round(capacity_bytes / 1024, 1))

        # Check for data after EOF marker (for JPEG)
        if target.suffix.lower() in ('.jpg', '.jpeg'):
            raw = target.read_bytes()
            eof_pos = raw.rfind(b'\xff\xd9')
            if eof_pos != -1 and eof_pos < len(raw) - 2:
                appended = raw[eof_pos + 2:]
                if appended.strip(b'\x00'):
                    report.add('steg', 'Data appended after JPEG EOF marker', severity='high',
                               size=len(appended),
                               preview=appended[:32].hex())
