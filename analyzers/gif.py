"""GIF analyzer — frame analysis, hidden frames, LSB, comment blocks."""
from __future__ import annotations

import struct
from pathlib import Path

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport

GIF_MAGIC_87 = b'GIF87a'
GIF_MAGIC_89 = b'GIF89a'


class GifAnalyzer(Analyzer):
    name = 'gif'

    def supports(self, target: Path, file_type: str) -> bool:
        try:
            head = target.read_bytes()[:6]
            return head in (GIF_MAGIC_87, GIF_MAGIC_89)
        except Exception:
            return False

    def run(self, target: Path, report: ScanReport) -> None:
        data = target.read_bytes()
        if len(data) < 13:
            return

        version = data[:6].decode('ascii', errors='replace')
        width = struct.unpack_from('<H', data, 6)[0]
        height = struct.unpack_from('<H', data, 8)[0]
        flags = data[10]
        has_gct = bool(flags & 0x80)
        gct_size = 2 ** ((flags & 0x07) + 1) if has_gct else 0
        bg_color = data[11]

        report.add('image', 'GIF header parsed', version=version, width=width, height=height,
                   has_gct=has_gct, gct_colors=gct_size, bg_color_index=bg_color)

        frames, comments, extensions, errors = self._parse_blocks(data, has_gct, gct_size)

        report.add('image', 'GIF frames found', count=len(frames),
                   frame_dims=[f'{f["w"]}x{f["h"]}' for f in frames[:10]])

        if len(frames) > 1:
            # Check for unusual frame timing (single-frame or rapid hidden frames)
            delays = [f.get('delay_cs', 0) for f in frames]
            zero_delay = sum(1 for d in delays if d == 0)
            if zero_delay > 0:
                report.add('steg', 'GIF frames with zero delay detected', severity='medium',
                           zero_delay_frames=zero_delay,
                           hint='Hidden frames may carry data — extract with gifsicle or ffmpeg')

        if comments:
            report.add('image', 'GIF comment blocks found', severity='medium',
                       comments=[c[:200] for c in comments[:10]])

        if extensions:
            report.add('image', 'GIF extension blocks found', count=len(extensions),
                       labels=[e['label'] for e in extensions[:10]])

        # Look for appended data after GIF trailer
        trailer_pos = data.rfind(b'\x3b')
        if trailer_pos != -1 and trailer_pos < len(data) - 1:
            appended = data[trailer_pos + 1:]
            if appended.strip(b'\x00'):
                report.add('steg', 'Data appended after GIF trailer', severity='high',
                           size=len(appended),
                           preview=appended[:64].decode('utf-8', errors='replace'))

        # LSB analysis on GIF pixel data using Pillow
        try:
            from PIL import Image
            import numpy as np
            img = Image.open(target)
            frames_pil = []
            try:
                while True:
                    frames_pil.append(img.copy().convert('RGB'))
                    img.seek(img.tell() + 1)
            except EOFError:
                pass

            if frames_pil:
                arr = __import__('numpy').array(frames_pil[0])
                flat = arr.reshape(-1, 3)
                lsb_ratio = float((flat[:, 0] & 1).mean())
                report.add('steg', 'GIF LSB balance (frame 0)', lsb_ratio=round(lsb_ratio, 4))
                if 0.35 < lsb_ratio < 0.65:
                    report.add('steg', 'GIF LSB plane carrier-like', severity='medium')

                # Inter-frame difference analysis
                if len(frames_pil) >= 2:
                    a0 = __import__('numpy').array(frames_pil[0]).astype(int)
                    a1 = __import__('numpy').array(frames_pil[1]).astype(int)
                    diff = abs(a0 - a1).mean()
                    report.add('image', 'Inter-frame pixel difference', mean_diff=round(float(diff), 4))
        except Exception:
            pass

    def _parse_blocks(self, data: bytes, has_gct: bool, gct_size: int):
        frames = []
        comments = []
        extensions = []
        errors = []

        # Skip header (6) + logical screen descriptor (7)
        offset = 13
        if has_gct:
            offset += gct_size * 3  # GCT: 3 bytes per color

        while offset < len(data):
            if offset >= len(data):
                break
            introducer = data[offset]
            offset += 1

            if introducer == 0x3b:  # Trailer
                break

            elif introducer == 0x2c:  # Image Descriptor
                if offset + 9 > len(data):
                    break
                left = struct.unpack_from('<H', data, offset)[0]
                top = struct.unpack_from('<H', data, offset + 2)[0]
                w = struct.unpack_from('<H', data, offset + 4)[0]
                h = struct.unpack_from('<H', data, offset + 6)[0]
                img_flags = data[offset + 8]
                has_lct = bool(img_flags & 0x80)
                lct_size = 2 ** ((img_flags & 0x07) + 1) if has_lct else 0
                offset += 9
                if has_lct:
                    offset += lct_size * 3
                # LZW min code size
                if offset < len(data):
                    offset += 1  # LZW min code size
                # Skip sub-blocks
                offset = self._skip_sub_blocks(data, offset)
                frames.append({'x': left, 'y': top, 'w': w, 'h': h, 'delay_cs': 0})

            elif introducer == 0x21:  # Extension
                if offset >= len(data):
                    break
                label = data[offset]
                offset += 1

                if label == 0xfe:  # Comment extension
                    comment_data = b''
                    while offset < len(data):
                        block_size = data[offset]
                        offset += 1
                        if block_size == 0:
                            break
                        comment_data += data[offset:offset + block_size]
                        offset += block_size
                    comments.append(comment_data.decode('utf-8', errors='replace'))

                elif label == 0xf9:  # Graphic Control Extension
                    if offset + 1 < len(data):
                        block_size = data[offset]
                        offset += 1
                        if block_size >= 4 and offset + block_size <= len(data):
                            delay = struct.unpack_from('<H', data, offset + 1)[0]
                            if frames:
                                frames[-1]['delay_cs'] = delay
                        offset += block_size
                        if offset < len(data) and data[offset] == 0:
                            offset += 1  # Block terminator

                elif label == 0xff:  # Application Extension
                    if offset < len(data):
                        block_size = data[offset]
                        offset += 1
                        app_id = data[offset:offset + min(block_size, 11)].decode('ascii', errors='replace')
                        offset += block_size
                        extensions.append({'label': f'APP:{app_id.strip()}'})
                        offset = self._skip_sub_blocks(data, offset)
                    else:
                        break
                else:
                    extensions.append({'label': f'0x{label:02x}'})
                    offset = self._skip_sub_blocks(data, offset)
            else:
                errors.append(f'Unknown block 0x{introducer:02x} at {offset - 1}')
                break

        return frames, comments, extensions, errors

    def _skip_sub_blocks(self, data: bytes, offset: int) -> int:
        while offset < len(data):
            size = data[offset]
            offset += 1
            if size == 0:
                break
            offset += size
        return offset
