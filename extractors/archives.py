from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path

from specter.utils.files import ensure_dir


def extract_archive(path: str | Path, output_dir: str | Path) -> list[str]:
    target = Path(path)
    out = ensure_dir(output_dir)
    before = {row.resolve() for row in out.rglob("*")}
    if zipfile.is_zipfile(target):
        with zipfile.ZipFile(target) as handle:
            handle.extractall(out)
    elif tarfile.is_tarfile(target):
        with tarfile.open(target) as handle:
            handle.extractall(out)
    else:
        raise ValueError(f"Unsupported archive: {target}")
    after = {row.resolve() for row in out.rglob("*")}
    return sorted(str(row) for row in after - before if row.is_file())

