"""ANSI styling — zero dependencies.

Color communicates the confidence tier at a glance: red = confirmed,
yellow = likely, cyan = possible, dim = unknown, magenta = placeholder.

Rules:
- color only when the stream is a TTY (never pollute redirected output/CI);
- NO_COLOR env (https://no-color.org) and --no-color disable everything;
- FORCE_COLOR=1 forces on (for testing/screenshots);
- on Windows legacy consoles we enable VT processing via ctypes.
"""

from __future__ import annotations

import os
import sys

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"

_enabled = True


def enable_windows_ansi() -> None:
    """Best-effort VT enablement for legacy Windows consoles."""
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


def decide(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.environ.get("TERM") == "dumb":
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def set_enabled(value: bool) -> None:
    global _enabled
    _enabled = bool(value)


def is_enabled() -> bool:
    return _enabled


def paint(text: str, *codes: str) -> str:
    if not _enabled or not codes:
        return text
    return "".join(codes) + text + RESET


# tier -> (token color, label color)
TIER_STYLES = {
    "certain": (BOLD + RED, BOLD + RED),
    "likely": (YELLOW, YELLOW),
    "possible": (CYAN, CYAN),
    "unknown": (DIM, DIM),
    "placeholder": (DIM, MAGENTA),
}


def tier_colors(confidence: str) -> tuple[str, str]:
    return TIER_STYLES.get(confidence, (DIM, DIM))