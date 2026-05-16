from __future__ import annotations

import wave
from pathlib import Path

import numpy as np
from PIL import Image


MORSE_TABLE = {
    ".-": "A",
    "-...": "B",
    "-.-.": "C",
    "-..": "D",
    ".": "E",
    "..-.": "F",
    "--.": "G",
    "....": "H",
    "..": "I",
    ".---": "J",
    "-.-": "K",
    ".-..": "L",
    "--": "M",
    "-.": "N",
    "---": "O",
    ".--.": "P",
    "--.-": "Q",
    ".-.": "R",
    "...": "S",
    "-": "T",
    "..-": "U",
    "...-": "V",
    ".--": "W",
    "-..-": "X",
    "-.--": "Y",
    "--..": "Z",
    "-----": "0",
    ".----": "1",
    "..---": "2",
    "...--": "3",
    "....-": "4",
    ".....": "5",
    "-....": "6",
    "--...": "7",
    "---..": "8",
    "----.": "9",
}


def load_wav_mono(path: str | Path) -> tuple[np.ndarray, int]:
    with wave.open(str(path), "rb") as handle:
        frames = handle.readframes(handle.getnframes())
        rate = handle.getframerate()
        width = handle.getsampwidth()
        channels = handle.getnchannels()
        dtype = np.int16 if width == 2 else np.uint8
        data = np.frombuffer(frames, dtype=dtype).astype(np.float32)
        if channels > 1:
            data = data.reshape(-1, channels).mean(axis=1)
        return data, rate


def render_spectrogram(path: str | Path, output_path: str | Path, window: int = 512, hop: int = 128) -> str:
    samples, rate = load_wav_mono(path)
    if samples.size < window:
        raise ValueError("Audio too short for spectrogram")
    frames = []
    for start in range(0, samples.size - window, hop):
        segment = samples[start:start + window] * np.hanning(window)
        spectrum = np.abs(np.fft.rfft(segment))
        frames.append(spectrum)
    matrix = np.stack(frames, axis=1)
    matrix = np.log1p(matrix)
    matrix -= matrix.min()
    if matrix.max() > 0:
        matrix /= matrix.max()
    image = Image.fromarray(np.uint8(np.flipud(matrix) * 255), mode="L")
    image = image.resize((max(256, image.width), max(256, image.height * 2)))
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    image.save(target)
    return str(target)


def decode_morse_from_wav(path: str | Path) -> dict[str, object]:
    samples, rate = load_wav_mono(path)
    frame_len = max(1, rate // 100)
    trimmed = samples[: samples.size - (samples.size % frame_len)]
    if trimmed.size == 0:
        return {"units": [], "morse": "", "text": ""}
    frames = trimmed.reshape(-1, frame_len)
    rms = np.sqrt(np.mean(np.square(frames), axis=1))
    threshold = max(float(np.max(rms) * 0.35), 1.0)
    active = rms > threshold

    runs: list[tuple[bool, int]] = []
    current = bool(active[0])
    count = 1
    for value in active[1:]:
        flag = bool(value)
        if flag == current:
            count += 1
        else:
            runs.append((current, count))
            current = flag
            count = 1
    runs.append((current, count))

    on_lengths = [length for is_on, length in runs if is_on]
    if not on_lengths:
        return {"units": runs, "morse": "", "text": ""}
    unit = max(1, min(on_lengths))

    morse_parts: list[str] = []
    for is_on, length in runs:
        units = max(1, round(length / unit))
        if is_on:
            morse_parts.append("-" if units >= 3 else ".")
        else:
            if units >= 7:
                morse_parts.append(" / ")
            elif units >= 3:
                morse_parts.append(" ")
    morse = "".join(morse_parts).strip()
    words = []
    for word in morse.split(" / "):
        letters = "".join(MORSE_TABLE.get(symbol, "?") for symbol in word.split() if symbol)
        words.append(letters)
    return {"units": runs, "morse": morse, "text": " ".join(words).strip()}

