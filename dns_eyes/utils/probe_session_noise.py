"""Benign lines sometimes mixed into remote SSH command stderr (NSS / session hooks)."""

from __future__ import annotations

import re

_SSH_SESSION_NOISE_LINE = re.compile(
    r"^\s*.*\bid:\s*cannot find name for (?:group|user) ID\s+\d+\s*$",
    re.IGNORECASE,
)


def strip_ssh_session_stderr_noise(stderr: str | None) -> str:
    """Drop benign ssh/session lines from remote *stderr* (e.g. ``id`` NSS warnings)."""
    if not stderr:
        return ""
    lines: list[str] = []
    for line in stderr.replace("\r\n", "\n").replace("\r", "\n").splitlines():
        if _SSH_SESSION_NOISE_LINE.match(line.strip()):
            continue
        lines.append(line)
    return "\n".join(lines)
