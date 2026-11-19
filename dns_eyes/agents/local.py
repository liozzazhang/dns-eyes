"""Local execution agent — runs commands on the local machine.

Useful for development, testing, and container-based deployments
where probes run locally instead of over SSH.
"""

from __future__ import annotations

import logging
import subprocess
from collections.abc import Sequence

log = logging.getLogger(__name__)


def run_local(
    argv: Sequence[str],
    *,
    timeout: int | None = 120,
) -> subprocess.CompletedProcess[str]:
    """Execute *argv* locally and capture output."""
    log.debug("run_local: executing %s (timeout=%s)", list(argv), timeout)
    try:
        result = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        log.warning("run_local: command timed out after %ss: %s", timeout, list(argv))
        raise
    except OSError as exc:
        log.warning("run_local: failed to execute %s: %s", list(argv), exc)
        raise
    if result.returncode != 0:
        log.debug(
            "run_local: command exited rc=%d: %s",
            result.returncode,
            list(argv),
        )
    return result
