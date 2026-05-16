from __future__ import annotations

import json
from typing import Any

from rich.console import Console
from rich.panel import Panel

console = Console()


def print_payload(payload: Any, as_json: bool = False) -> None:
    if as_json:
        console.print_json(json.dumps(payload, default=str))
        return
    console.print(payload)


def banner(title: str, subtitle: str | None = None) -> None:
    text = title if subtitle is None else f"{title}\n[dim]{subtitle}[/dim]"
    console.print(Panel.fit(text, border_style="cyan"))

