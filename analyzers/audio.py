"""Advanced audio analyzer — WAV/MP3, LSB, DTMF, spectrogram, silence, echo, channels."""
from __future__ import annotations

import math
import struct
import wave
from pathlib import Path
from typing import Any

import numpy as np

from specter.analyzers.base import Analyzer
from specter.core.models import ScanReport

# DTMF frequency pairs: row_freq x col_freq
DTMF_ROWS = [697, 770, 852, 941]
DTMF_COLS = [1209, 1336, 1477, 1633]
DTMF_TABLE = {
    (0, 0): '1', (0, 1): '2', (0, 2): '3', (0, 3): 'A',
    (1, 0): '4', (1, 1): '5', (1, 2): '6', (1, 3): 'B',
    (2, 0): '7', (2, 1): '8', (2, 2): '9', (2, 3): 'C',
    (3, 0): '*', (3, 1): '0', (3, 2): '#', (3, 3): 'D',
}


def _detect_dtmf_frame(frame_data: np.ndarray, sample_rate: int, threshold: float = 0.1) -> str | None:
    """Detect DTMF tone in a short audio frame using Goertzel algorithm."""
    n = len(frame_data)
    if n == 0:
        return None

    def goertzel(samples: np.ndarray, freq: float, rate: int) -> float:
        k = int(0.5 + n * freq / rate)
        w = 2 * math.pi * k / n
        coeff = 2 * math.cos(w)
        s_prev, s_prev2 = 0.0, 0.0
        for s in samples:
            s_new = float(s) + coeff * s_prev - s_prev2
            s_prev2, s_prev = s_prev, s_new
        power = s_prev2 ** 2 + s_prev ** 2 - coeff * s_prev * s_prev2
        return power

    energy = [goertzel(frame_data.astype(float), f, sample_rate)
              for f in DTMF_ROWS + DTMF_COLS]
    total = sum(energy)
    if total < 1e-10:
        return None

    # Normalize
    norm = [e / total for e in energy]
    row_energies = norm[:4]
    col_energies = norm[4:]

    row_idx = int(np.argmax(row_energies))
    col_idx = int(np.argmax(col_energies))

    if row_energies[row_idx] > threshold and col_energies[col_idx] > threshold:
        return DTMF_TABLE.get((row_idx, col_idx))
    return None


def decode_dtmf(path: str | Path, frame_ms: int = 50) -> dict[str, Any]:
    """Decode DTMF tones from a WAV file."""
    try:
        with wave.open(str(path), 'rb') as wf:
            rate = wf.getframerate()
            channels = wf.getnchannels()
            sampwidth = wf.getsampwidth()
            nframes = wf.getnframes()
            raw = wf.readframes(nframes)
    except Exception as exc:
        return {'ok': False, 'error': str(exc)}

    dtype = np.int16 if sampwidth == 2 else np.uint8
    data = np.frombuffer(raw, dtype=dtype)
    if channels == 2:
        data = data[::2]  # Use left channel

    frame_size = int(rate * frame_ms / 1000)
    digits = []
    last = None
    for i in range(0, len(data) - frame_size, frame_size // 2):
        frame = data[i:i + frame_size].astype(float)
        # Normalize
        rms = math.sqrt(float(np.mean(frame ** 2))) if len(frame) > 0 else 0
        if rms < 100:  # Silence
            last = None
            continue
        digit = _detect_dtmf_frame(frame / (max(abs(frame.max()), 1)), rate)
        if digit and digit != last:
            digits.append(digit)
            last = digit

    return {'ok': True, 'digits': digits, 'decoded': ''.join(digits)}


def detect_silence_steg(data: np.ndarray, sample_rate: int, threshold_rms: float = 10.0) -> list[dict]:
    """Find silent regions which may carry hidden data."""
    frame_size = sample_rate // 20  # 50ms frames
    silent_regions = []
    in_silence = False
    silence_start = 0

    for i in range(0, len(data) - frame_size, frame_size):
        frame = data[i:i + frame_size]
        rms = float(np.sqrt(np.mean(frame.astype(float) ** 2)))
        if rms < threshold_rms:
            if not in_silence:
                in_silence = True
                silence_start = i
        else:
            if in_silence:
                duration_ms = (i - silence_start) * 1000 // sample_rate
                if duration_ms > 100:
                    silent_regions.append({
                        'start_sample': silence_start,
                        'end_sample': i,
                        'duration_ms': duration_ms,
                    })
                in_silence = False

    return silent_regions


def detect_echo_hiding(data: np.ndarray, sample_rate: int) -> dict[str, Any]:
    """Detect echo hiding by looking for autocorrelation peaks at unusual delays."""
    if len(data) < 8192:
        return {'ok': False}
    chunk = data[:8192].astype(float)
    autocorr = np.correlate(chunk, chunk, mode='full')
    autocorr = autocorr[len(autocorr) // 2:]
    autocorr = autocorr / (max(abs(autocorr[0]), 1))

    # Look for peaks in 1-50ms range (echo hiding typical range)
    delay_range_samples = (sample_rate // 1000, sample_rate // 20)
    region = autocorr[delay_range_samples[0]:delay_range_samples[1]]
    if len(region) == 0:
        return {'ok': False}

    peak_idx = int(np.argmax(region)) + delay_range_samples[0]
    peak_val = float(autocorr[peak_idx])
    delay_ms = peak_idx * 1000 / sample_rate

    return {
        'ok': True,
        'peak_delay_ms': round(delay_ms, 2),
        'peak_autocorr': round(peak_val, 4),
        'suspicious': peak_val > 0.3,
    }


def extract_lsb_audio(data: np.ndarray, sampwidth: int, max_bytes: int = 256) -> str:
    """Extract LSB bits from audio samples and decode as ASCII."""
    lsb_bits = (data & 1).tolist()
    chars = []
    for i in range(0, min(len(lsb_bits) - 7, max_bytes * 8), 8):
        val = int(''.join(str(b) for b in lsb_bits[i:i + 8]), 2)
        chars.append(chr(val) if 32 <= val < 127 else '.')
    return ''.join(chars)


def parse_mp3_id3(path: Path) -> dict[str, Any]:
    """Parse ID3 tags from MP3 file."""
    result: dict[str, Any] = {'ok': False, 'tags': {}}
    try:
        data = path.read_bytes()
        if data[:3] != b'ID3':
            return result
        id3_version = data[3]
        flags = data[5]
        has_ext_header = bool(flags & 0x40)

        # ID3v2 size (synchsafe)
        size = ((data[6] & 0x7f) << 21 | (data[7] & 0x7f) << 14 |
                (data[8] & 0x7f) << 7 | (data[9] & 0x7f))

        tags: dict[str, str] = {}
        offset = 10
        end = 10 + size

        while offset + 10 <= end and offset < len(data):
            frame_id = data[offset:offset + 4].decode('ascii', errors='replace')
            if frame_id == '\x00\x00\x00\x00':
                break
            frame_size = struct.unpack_from('>I', data, offset + 4)[0]
            frame_data = data[offset + 10:offset + 10 + frame_size]
            if frame_id.startswith('T'):  # Text frames
                encoding = frame_data[0] if frame_data else 0
                text = frame_data[1:].decode('utf-16' if encoding in (1, 2) else 'utf-8', errors='replace')
                tags[frame_id] = text.strip('\x00')
            elif frame_id == 'PRIV':
                tags[f'PRIV:{frame_data[:20].hex()}'] = frame_data[20:60].decode('utf-8', errors='replace')
            elif frame_id == 'COMM':
                tags['Comment'] = frame_data[4:].decode('utf-8', errors='replace')[:200]
            elif frame_id == 'APIC':
                tags['Embedded_image'] = f'{frame_size} bytes'
            offset += 10 + frame_size

        result.update({'ok': True, 'version': f'ID3v2.{id3_version}', 'tags': tags})
    except Exception as exc:
        result['error'] = str(exc)
    return result


class AudioAnalyzer(Analyzer):
    name = 'audio'

    def supports(self, target: Path, file_type: str) -> bool:
        return file_type in {'wav', 'mp3', 'flac', 'ogg', 'aiff'} or \
               target.suffix.lower() in {'.wav', '.mp3', '.flac', '.ogg', '.aif', '.aiff'}

    def run(self, target: Path, report: ScanReport) -> None:
        suffix = target.suffix.lower()

        # MP3 ID3 tag analysis
        if suffix == '.mp3' or target.read_bytes()[:3] == b'ID3':
            id3 = parse_mp3_id3(target)
            if id3['ok']:
                report.add('audio', 'MP3 ID3 tags parsed', severity='info',
                           version=id3['version'], tags=id3['tags'])
                if id3['tags'].get('Embedded_image'):
                    report.add('steg', 'Embedded image (APIC) in MP3 ID3 tags', severity='medium',
                               hint='Extract with: eyeD3 or id3v2 --list-tags')
                for tag_val in id3['tags'].values():
                    if 'flag{' in tag_val.lower() or 'ctf{' in tag_val.lower():
                        report.add('strings', 'Flag in ID3 tag', severity='high', value=tag_val)

        # WAV-specific analysis
        if suffix == '.wav' or target.read_bytes()[:4] == b'RIFF':
            self._analyze_wav(target, report)

    def _analyze_wav(self, target: Path, report: ScanReport) -> None:
        try:
            with wave.open(str(target), 'rb') as handle:
                channels = handle.getnchannels()
                rate = handle.getframerate()
                sampwidth = handle.getsampwidth()
                nframes = handle.getnframes()
                duration_s = nframes / rate

                report.add('audio', 'WAV parsed',
                            channels=channels, rate=rate,
                            sample_width=sampwidth, frames=nframes,
                            duration_sec=round(duration_s, 3))

                # Read up to 5 seconds for analysis
                max_frames = min(nframes, rate * 5)
                raw = handle.readframes(max_frames)

            dtype = np.int16 if sampwidth == 2 else np.uint8
            data = np.frombuffer(raw, dtype=dtype)

            if not data.size:
                return

            # LSB analysis
            lsb = data & 1
            ratio = float(lsb.mean())
            report.add('steg', 'Audio LSB ratio', ratio=round(ratio, 6))
            if 0.35 < ratio < 0.65:
                report.add('steg', 'Audio LSB plane carrier-like (near 50/50)', severity='medium',
                            hint='Try: steghide extract -sf <file> or wav-steg tools')

            # LSB text extraction
            lsb_text = extract_lsb_audio(data, sampwidth, max_bytes=256)
            lsb_printable = sum(1 for c in lsb_text if c != '.') / max(1, len(lsb_text))
            if lsb_printable > 0.5:
                report.add('steg', 'Audio LSB extraction has printable text', severity='high',
                            preview=lsb_text[:120], printable_ratio=round(lsb_printable, 3))

            # Stereo channel difference analysis
            if channels == 2 and sampwidth == 2:
                stereo = data.reshape(-1, 2)
                diff = np.abs(stereo[:, 0].astype(float) - stereo[:, 1].astype(float))
                mean_diff = float(diff.mean())
                max_diff = float(diff.max())
                report.add('audio', 'Stereo channel difference',
                            mean_diff=round(mean_diff, 4), max_diff=round(max_diff, 4))
                if mean_diff < 1.0:
                    report.add('steg', 'Stereo channels nearly identical', severity='medium',
                                hint='Difference channel may carry data')
                elif mean_diff > 5000:
                    report.add('steg', 'Stereo channels very different — check L/R independently', severity='medium')

            # FFT frequency analysis
            if sampwidth == 2:
                chunk = data[:min(len(data), 65536)].astype(np.float32)
                if channels == 2:
                    chunk = chunk.reshape(-1, 2)[:, 0]  # left channel
                spectrum = np.fft.rfft(chunk)
                freqs = np.fft.rfftfreq(len(chunk), d=1.0 / rate)
                magnitudes = np.abs(spectrum)
                if magnitudes.size:
                    top_idx = np.argsort(magnitudes)[-10:][::-1]
                    peaks = [{'freq': round(float(freqs[i]), 1), 'mag': round(float(magnitudes[i]), 1)}
                             for i in top_idx]
                    report.add('audio', 'Dominant frequency peaks (FFT)', peaks=peaks)

                    # Check for DTMF frequencies
                    dtmf_freqs = DTMF_ROWS + DTMF_COLS
                    dtmf_hits = []
                    for f in dtmf_freqs:
                        # Find closest FFT bin
                        idx = int(f * len(chunk) / rate)
                        if idx < len(magnitudes) and magnitudes[idx] > magnitudes.mean() * 3:
                            dtmf_hits.append(f)
                    if len(dtmf_hits) >= 2:
                        report.add('audio', 'DTMF frequencies detected in spectrum', severity='medium',
                                   frequencies=dtmf_hits,
                                   hint='Run: specter decode dtmf <file>')

            # Silence region detection
            if sampwidth == 2:
                silence_regions = detect_silence_steg(data, rate)
                if len(silence_regions) > 2:
                    report.add('steg', 'Multiple silence regions detected', severity='medium',
                                count=len(silence_regions),
                                regions=silence_regions[:5],
                                hint='Silent regions may carry encoded data')

            # Echo hiding detection
            if sampwidth == 2:
                echo = detect_echo_hiding(data, rate)
                if echo.get('suspicious'):
                    report.add('steg', 'Possible echo hiding detected', severity='medium',
                                peak_delay_ms=echo['peak_delay_ms'],
                                autocorr=echo['peak_autocorr'])

        except Exception as exc:
            report.add('audio', 'WAV analysis error', error=str(exc))
