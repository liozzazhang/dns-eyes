"""Human-readable progress (default) vs debug logging (-v)."""

from __future__ import annotations

import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TextIO

from dns_eyes.utils.term_out import color_enabled, dim


@dataclass
class ProgressTracker:
    """Increments ``[current/total]`` for each remote step."""

    total: int
    current: int = 0
    stream: TextIO | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.total < 1:
            object.__setattr__(self, "total", 1)

    def tick(self, label: str) -> None:
        with self._lock:
            object.__setattr__(self, "current", self.current + 1)
            cur = self.current
            tot = self.total
            s = self.stream or sys.stdout
            print(f"[{cur}/{tot}] {label}", file=s, flush=True)

    def section(self, title: str) -> None:
        """Visual break between roles / major phases (stdout)."""
        with self._lock:
            s = self.stream or sys.stdout
            line = f"── {title} ──"
            if color_enabled(s):
                print(f"\n\033[36m{line}\033[0m", file=s, flush=True)
            else:
                print(f"\n{line}", file=s, flush=True)

    def abort(self, label: str) -> None:
        """Jump to the end (e.g. entire run cancelled)."""
        with self._lock:
            s = self.stream or sys.stdout
            if self.current < self.total:
                print(f"[{self.current}/{self.total}] {label}", file=s, flush=True)
                object.__setattr__(self, "current", self.total)

    def fast_forward(self, n: int, label: str) -> None:
        """Advance counter by ``n`` (skipped remote steps), print one line at new position."""
        if n <= 0:
            return
        with self._lock:
            new_c = min(self.total, self.current + n)
            object.__setattr__(self, "current", new_c)
            s = self.stream or sys.stdout
            print(f"[{self.current}/{self.total}] {label}", file=s, flush=True)

    def skip_steps(self, n: int) -> None:
        """Advance counter without printing (e.g. early exit with a separate summary line)."""
        if n <= 0:
            return
        with self._lock:
            new_c = min(self.total, self.current + n)
            object.__setattr__(self, "current", new_c)

    def note(self, label: str) -> None:
        """Supplementary line without incrementing ``[n/total]`` (summaries, footers)."""
        with self._lock:
            s = self.stream or sys.stdout
            print(label, file=s, flush=True)

    def note_dim(self, label: str) -> None:
        """Secondary line (e.g. result footers), dimmed when TTY."""
        with self._lock:
            s = self.stream or sys.stdout
            print(dim(label, s), file=s, flush=True)


def make_debug_logger(enabled: bool, *, stream: TextIO | None = None) -> Callable[[str], None]:
    out = stream or sys.stderr

    def _log(msg: str) -> None:
        if enabled:
            print(f"[debug] {msg}", file=out, flush=True)

    return _log
