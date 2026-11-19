"""Status aggregation — roll up check results to role / DC / global level.

This module provides functions that aggregate granular check results
into higher-level status summaries for display and alerting.
"""

from __future__ import annotations

from typing import Any, Literal

Status = Literal["success", "failure", "skipped"]


def aggregate_feature_status(subchecks: list[dict[str, Any]]) -> Status:
    """Aggregate subcheck statuses into a single feature status."""
    if not subchecks:
        return "failure"
    if all(s.get("status") == "success" for s in subchecks):
        return "success"
    if all(s.get("status") == "skipped" for s in subchecks):
        return "skipped"
    return "failure"


def aggregate_role_status(features: dict[str, dict[str, Any]]) -> Status:
    """Aggregate feature statuses into a single role status."""
    if not features:
        return "failure"
    statuses = [f.get("status", "failure") for f in features.values()]
    if all(s == "success" for s in statuses):
        return "success"
    if all(s == "skipped" for s in statuses):
        return "skipped"
    return "failure"


def aggregate_dc_status(roles: dict[str, dict[str, Any]]) -> Status:
    """Aggregate role statuses into a single DC status."""
    if not roles:
        return "failure"
    statuses = [r.get("status", "failure") for r in roles.values()]
    if all(s == "success" for s in statuses):
        return "success"
    return "failure"


def aggregate_global_status(dcs: dict[str, dict[str, Any]]) -> Status:
    """Aggregate DC statuses into a single global status."""
    if not dcs:
        return "failure"
    statuses = [d.get("status", "failure") for d in dcs.values()]
    if all(s == "success" for s in statuses):
        return "success"
    return "failure"


def count_by_status(
    items: list[dict[str, Any]],
    key: str = "status",
) -> dict[str, int]:
    """Count items by status value."""
    counts: dict[str, int] = {"success": 0, "failure": 0, "skipped": 0}
    for item in items:
        s = item.get(key, "failure")
        counts[s] = counts.get(s, 0) + 1
    return counts
