"""Parallel execution across probe hosts (thread pool, stable result order)."""

from __future__ import annotations

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TypeVar

log = logging.getLogger(__name__)
T = TypeVar("T")


def clamp_probe_workers(configured: int, num_probes: int) -> int:
    """``min(configured, num_probes)``, at least 1 when there is at least one probe."""
    if num_probes < 1:
        return 1
    return max(1, min(int(configured), num_probes))


def map_probes_ordered(
    probe_hosts: list[tuple[str, str | None]],
    fn: Callable[[str, str | None], T],
    *,
    max_workers: int,
) -> list[T]:
    """Run ``fn(host, user_override)`` per probe; return results in **same order** as ``probe_hosts``.

    ``max_workers`` 1 (or a single probe) uses a plain sequential loop (no threads).
    """
    if not probe_hosts:
        return []
    if max_workers <= 1 or len(probe_hosts) == 1:
        return [fn(h, u) for h, u in probe_hosts]

    n = len(probe_hosts)
    slots: list[T | None] = [None] * n
    workers = min(max_workers, n)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        fut_to_i = {}
        for i, (h, u) in enumerate(probe_hosts):
            fut = pool.submit(fn, h, u)
            fut_to_i[fut] = i
        for fut in as_completed(fut_to_i):
            i = fut_to_i[fut]
            host, _ = probe_hosts[i]
            try:
                slots[i] = fut.result()
            except Exception as exc:  # noqa: BLE001
                log.warning("map_probes_ordered: worker failed for host=%s: %s", host, exc)
                raise
    return [x for x in slots if x is not None]
