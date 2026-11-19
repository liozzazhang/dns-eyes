"""Feature protocol and result types."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from dns_eyes.targets.profiles import InfobloxSSHProfile, ProbeSSHProfile
from dns_eyes.utils.progress import ProgressTracker

Status = Literal["success", "failure", "skipped"]


@dataclass
class Subcheck:
    name: str
    status: Status
    detail: str = ""
    latency_ms: float | None = None

    def as_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "status": self.status, "detail": self.detail}
        if self.latency_ms is not None:
            d["latency_ms"] = round(self.latency_ms, 1)
        return d


@dataclass
class FeatureResult:
    feature_id: str
    status: Status
    message: str = ""
    subchecks: list[Subcheck] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "feature_id": self.feature_id,
            "status": self.status,
            "message": self.message,
            "subchecks": [s.as_dict() for s in self.subchecks],
        }


@dataclass
class FeatureContext:
    dc: str
    role: str
    repo_root: Path
    compute_data: dict
    instances: list[dict]
    probe_profile: ProbeSSHProfile
    infoblox_profile: InfobloxSSHProfile
    probe_hosts: list[tuple[str, str | None]]  # host, user_override
    #: First anycast (IPv4 or IPv6); mirrors first entry of ``anycast_list`` when non-empty.
    anycast: str | None
    options: dict[str, Any]
    #: Full anycast list for probe dig features (Cartesian × resolver queries per address family).
    anycast_list: list[str] = field(default_factory=list)
    progress: ProgressTracker | None = None
    debug: Callable[[str], None] | None = None
    #: Longer per-step progress lines (same as debug SSH, or ``VERIFICATION_PROGRESS_VERBOSE=1``).
    verbose_progress: bool = False
    #: From ``datacenters.yaml`` ``output.detail_max_chars``; caps Subcheck ``detail`` text in reports.
    detail_max_chars: int = 500
    #: Effective max parallel workers for probe-class features (``min(verify, len(probe_hosts))``).
    probe_concurrency: int = 1


class Feature(Protocol):
    id: str
    target: Literal["infoblox", "probe"]

    def run(self, ctx: FeatureContext) -> FeatureResult: ...


Check = Feature
CheckContext = FeatureContext
CheckResult = FeatureResult
