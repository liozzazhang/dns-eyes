"""Internal data containers for Grid synchronization."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class GridSyncPayload:
    """Normalized objects produced by a WAPI collection cycle."""

    source_version: str = ""
    source_stats: dict[str, int | str] = field(default_factory=dict)
    members: list[dict[str, Any]] = field(default_factory=list)
    nsgroups: list[dict[str, Any]] = field(default_factory=list)
    zones: list[dict[str, Any]] = field(default_factory=list)
    raw_licenses: list[dict[str, Any]] = field(default_factory=list)
