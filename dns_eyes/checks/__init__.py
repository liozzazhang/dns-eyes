"""Pluggable check library (DNS, Infoblox, Network).

Each check module exposes ``FEATURE_ID``, ``TARGET``, and ``run(ctx)``.
The :mod:`dns_eyes.checks.registry` provides discovery and lookup.
"""

from dns_eyes.checks.base import (
    Check,
    CheckContext,
    CheckResult,
    Feature,
    FeatureContext,
    FeatureResult,
    Status,
    Subcheck,
)

__all__ = [
    "Check",
    "CheckContext",
    "CheckResult",
    "Feature",
    "FeatureContext",
    "FeatureResult",
    "Status",
    "Subcheck",
]
