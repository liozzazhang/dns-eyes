"""Feature id -> runner and metadata."""

from __future__ import annotations

from collections.abc import Callable

from dns_eyes.checks.base import FeatureContext, FeatureResult
from dns_eyes.checks.dns import (
    hostname_bind,
    instance_dns_service,
    instance_fqdn,
    resolver_tcp,
)
from dns_eyes.checks.infoblox import bfd, bgp, ping, recursion, status, upstream

_REGISTRY: dict[str, tuple[str, Callable[[FeatureContext], FeatureResult]]] = {
    bgp.FEATURE_ID: (bgp.TARGET, bgp.run),
    bfd.FEATURE_ID: (bfd.TARGET, bfd.run),
    ping.FEATURE_ID: (ping.TARGET, ping.run),
    recursion.FEATURE_ID: (recursion.TARGET, recursion.run),
    status.FEATURE_ID: (status.TARGET, status.run),
    upstream.FEATURE_ID: (upstream.TARGET, upstream.run),
    hostname_bind.FEATURE_ID: (hostname_bind.TARGET, hostname_bind.run),
    instance_fqdn.FEATURE_ID: (instance_fqdn.TARGET, instance_fqdn.run),
    instance_dns_service.FEATURE_ID: (
        instance_dns_service.TARGET,
        instance_dns_service.run,
    ),
    resolver_tcp.FEATURE_ID: (resolver_tcp.TARGET, resolver_tcp.run),
}


def get(feature_id: str) -> tuple[str, Callable[[FeatureContext], FeatureResult]]:
    if feature_id not in _REGISTRY:
        known = ", ".join(sorted(_REGISTRY))
        raise KeyError(f"Unknown feature {feature_id!r}. Known: {known}")
    return _REGISTRY[feature_id]


def known_features() -> list[str]:
    return sorted(_REGISTRY)


def default_feature_targets() -> dict[str, list[str]]:
    """probe vs infoblox feature ids (same as registry)."""
    probe: list[str] = []
    infoblox: list[str] = []
    for fid, (target, _) in _REGISTRY.items():
        if target == "probe":
            probe.append(fid)
        elif target == "infoblox":
            infoblox.append(fid)
    return {"probe": sorted(probe), "infoblox": sorted(infoblox)}
