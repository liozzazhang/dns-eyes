"""Optional ANSI colors for CLI progress (respect ``NO_COLOR``, non-TTY)."""

from __future__ import annotations

import os
import sys
from typing import TextIO


def color_enabled(stream: TextIO | None = None) -> bool:
    s = stream or sys.stdout
    return bool(s.isatty() and not os.environ.get("NO_COLOR"))


def ok_badge(stream: TextIO | None = None) -> str:
    if not color_enabled(stream):
        return "OK"
    return "\033[32mOK\033[0m"


def fail_badge(stream: TextIO | None = None) -> str:
    if not color_enabled(stream):
        return "FAIL"
    return "\033[31mFAIL\033[0m"


def short_probe_hostname(host: str, max_len: int = 22) -> str:
    """First label of FQDN or truncated host for progress lines."""
    h = (host or "").strip()
    if not h:
        return ""
    if "." in h:
        return h.split(".")[0][:max_len]
    return h[:max_len]


def dim(text: str, stream: TextIO | None = None) -> str:
    if not color_enabled(stream):
        return text
    return f"\033[2m{text}\033[0m"


def status_word(status: str, stream: TextIO | None = None) -> str:
    """Colored SUCCESS / FAILURE / SKIPPED for summaries."""
    w = (status or "?").strip().lower()
    if not color_enabled(stream):
        if w == "success":
            return "SUCCESS"
        if w in ("failure", "fail"):
            return "FAILURE"
        if w == "skipped":
            return "SKIPPED"
        return str(status).upper()
    if w == "success":
        return "\033[32mSUCCESS\033[0m"
    if w in ("failure", "fail"):
        return "\033[31mFAILURE\033[0m"
    if w == "skipped":
        return "\033[33mSKIPPED\033[0m"
    return str(status).upper()
