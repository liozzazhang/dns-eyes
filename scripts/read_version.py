#!/usr/bin/env python3
"""Print dns-eyes version from dns_eyes/__init__.py (SSOT)."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def read_version(root: Path | None = None) -> str:
    base = root or Path(__file__).resolve().parents[1]
    text = (base / "dns_eyes" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r"""__version__\s*=\s*['"]([^'"]+)['"]""", text)
    if not match:
        raise SystemExit("Cannot parse __version__ from dns_eyes/__init__.py")
    return match.group(1)


if __name__ == "__main__":
    print(read_version())
