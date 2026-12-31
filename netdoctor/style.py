"""Terminal styling for NetDoctor. True-colour gradient, graceful fallback."""
from __future__ import annotations

import os
import re
import sys

# C0/C1 controls (ESC, BEL, CR, LF, ...) plus Unicode bidi overrides. A
# checked domain controls its DNS TXT records, Server header and TLS
# names, so printing them raw would let a hostile domain inject ANSI
# escapes and fake report lines into the terminal of whoever scans it.
_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def safe_text(value) -> str:
    """Remote-derived string made safe to print: controls become spaces."""
    return _CONTROLS.sub(" ", str(value if value is not None else ""))

BANNER = r"""
 _   _      _   ____             _
| \ | | ___| |_|  _ \  ___   ___| |_ ___  _ __
|  \| |/ _ \ __| | | |/ _ \ / __| __/ _ \| '__|
| |\  |  __/ |_| |_| | (_) | (__| || (_) | |
|_| \_|\___|\__|____/ \___/ \___|\__\___/|_|
"""


def use_color(flag: bool = True) -> bool:
    return bool(flag and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
                and os.environ.get("TERM") != "dumb")


def _rgb(r, g, b, text):
    return f"\033[38;2;{r};{g};{b}m{text}\033[0m"


def banner(color: bool = True) -> str:
    lines = [line for line in BANNER.splitlines() if line.strip()]
    if not color:
        body = "\n".join(lines)
    else:
        stops = [(45, 212, 191), (56, 189, 248), (129, 140, 248), (192, 132, 252), (244, 114, 182)]
        body = "\n".join(_rgb(*stops[i % len(stops)], line) for i, line in enumerate(lines))
    return (f"{body}\n"
            "  Domain & network health doctor · DNS · Email · TLS · Headers\n"
            "  by Muhammad Naseer  |  github.com/solohackerzorg\n")


def paint(text: str, kind: str, color: bool = True) -> str:
    if not color:
        return text
    palette = {"ok": (52, 211, 153), "warn": (251, 191, 36), "bad": (248, 113, 113),
               "info": (56, 189, 248), "dim": (148, 163, 184), "accent": (45, 212, 191)}
    return _rgb(*palette.get(kind, palette["info"]), text)


def box(lines: list[str], color: bool = True) -> str:
    width = max(len(line) for line in lines) if lines else 0
    top = "╭" + "─" * (width + 2) + "╮"
    bottom = "╰" + "─" * (width + 2) + "╯"
    body = [f"│ {line.ljust(width)} │" for line in lines]
    rendered = "\n".join([top, *body, bottom])
    return paint(rendered, "accent", color) if color else rendered
