from __future__ import annotations

from pathlib import Path

from specter.core.tooling import run_tool


def decode_pocsag(path: str | Path) -> dict[str, str | int | bool]:
    return run_tool(["multimon-ng", "-a", "POCSAG512", "-a", "POCSAG1200", "-a", "POCSAG2400", str(path)])


def decode_sstv(path: str | Path) -> dict[str, str | int | bool]:
    return run_tool(["qsstv", str(path)])


def decode_multimode(path: str | Path) -> dict[str, str | int | bool]:
    return run_tool(["multimon-ng", "-a", "POCSAG512", "-a", "POCSAG1200", "-a", "POCSAG2400", "-a", "AFSK1200", "-a", "DTMF", str(path)])
