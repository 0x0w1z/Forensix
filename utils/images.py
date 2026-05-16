from __future__ import annotations

from pathlib import Path

import numpy as np
from PIL import Image


def export_bit_planes(path: str | Path, out_dir: str | Path) -> list[str]:
    image = np.array(Image.open(path).convert("RGBA"))
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    artefacts: list[str] = []
    channel_names = ["r", "g", "b", "a"]

    for channel_index, channel_name in enumerate(channel_names):
        channel = image[:, :, channel_index]
        channel_path = target / f"{channel_name}.png"
        Image.fromarray(channel, mode="L").save(channel_path)
        artefacts.append(str(channel_path))
        for bit in range(8):
            plane = ((channel >> bit) & 1) * 255
            output = target / f"{channel_name}_bit{bit}.png"
            Image.fromarray(plane.astype(np.uint8), mode="L").save(output)
            artefacts.append(str(output))
    return artefacts

