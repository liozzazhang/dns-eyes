"""Pydantic models for all dns-eyes persistent data.

Domains covered:

* **Runs** — verification run results (current)
* **DC configs** — data-center instance definitions, importable from ``compute.yaml``
* **DC status** — real-time health snapshots and history
* **Probes** — registered probe endpoints
* **Check definitions** — configurable check items
* **Users / RBAC** — website portal authentication and authorization

These models are consumed by the store layer (``dns_eyes.store``).
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

Status = Literal["success", "failure", "skipped"]


# ── Leaf: subcheck ────────────────────────────────────────────────────


class SubcheckRecord(BaseModel):
    name: str
    status: Status
    detail: str = ""
    latency_ms: float | None = None


# ── Feature result ────────────────────────────────────────────────────


class FeatureRecord(BaseModel):
    feature_id: str
    status: Status
    message: str = ""
    subchecks: list[SubcheckRecord] = Field(default_factory=list)


# ── Role result ───────────────────────────────────────────────────────


class RoleRecord(BaseModel):
    role: str
    status: Status
    error: str | None = None
    features: dict[str, FeatureRecord] = Field(default_factory=dict)
    anycast_vips: list[str] = Field(default_factory=list)


# ── DC result ─────────────────────────────────────────────────────────


class DCRecord(BaseModel):
    dc: str
    status: Status
    roles: dict[str, RoleRecord] = Field(default_factory=dict)


# ── Preflight row ─────────────────────────────────────────────────────


class PreflightRecord(BaseModel):
    target: str
    kind: str
    ok: bool
    detail: str = ""


# ── Complete run ──────────────────────────────────────────────────────


class RunRecord(BaseModel):
    """A single verification run — top-level envelope stored in SQLite."""

    run_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    status: Status = "success"
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    dc_filter: str | None = None
    dcs: dict[str, DCRecord] = Field(default_factory=dict)
    preflight: dict[str, list[PreflightRecord]] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)

    # ── Factory: convert a verification report dict into RunRecord ────

    @classmethod
    def from_report(cls, report: dict[str, Any], **kwargs: Any) -> RunRecord:
        """Build a ``RunRecord`` from the dict produced by ``run_verify_file``."""
        dcs: dict[str, DCRecord] = {}
        for dc_name, dc_data in report.get("dcs", {}).items():
            roles: dict[str, RoleRecord] = {}
            for role_name, role_data in dc_data.get("roles", {}).items():
                features: dict[str, FeatureRecord] = {}
                for feat_id, feat_data in role_data.get("features", {}).items():
                    subs = [
                        SubcheckRecord(
                            name=s.get("name", ""),
                            status=s.get("status", "failure"),
                            detail=s.get("detail", ""),
                            latency_ms=s.get("latency_ms"),
                        )
                        for s in feat_data.get("subchecks", [])
                    ]
                    features[feat_id] = FeatureRecord(
                        feature_id=feat_id,
                        status=feat_data.get("status", "failure"),
                        message=feat_data.get("message", ""),
                        subchecks=subs,
                    )
                roles[role_name] = RoleRecord(
                    role=role_name,
                    status=role_data.get("status", "failure"),
                    error=role_data.get("error"),
                    features=features,
                    anycast_vips=role_data.get("anycast_vips", []),
                )
            dcs[dc_name] = DCRecord(
                dc=dc_name,
                status=dc_data.get("status", "failure"),
                roles=roles,
            )
        return cls(
            status=report.get("status", "failure"),
            dcs=dcs,
            **kwargs,
        )


# ── Diff helpers ──────────────────────────────────────────────────────


class FeatureDiff(BaseModel):
    """Comparison of a single feature between two runs."""

    feature_id: str
    dc: str
    role: str
    old_status: Status | None = None
    new_status: Status | None = None
    changed: bool = False
    subchecks_added: list[str] = Field(default_factory=list)
    subchecks_removed: list[str] = Field(default_factory=list)
    subchecks_changed: list[str] = Field(default_factory=list)


class RunDiff(BaseModel):
    """High-level diff between two runs."""

    old_run_id: str
    new_run_id: str
    old_status: Status
    new_status: Status
    features: list[FeatureDiff] = Field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return any(f.changed for f in self.features)

    @property
    def regressions(self) -> list[FeatureDiff]:
        return [f for f in self.features if f.old_status == "success" and f.new_status == "failure"]

    @property
    def fixes(self) -> list[FeatureDiff]:
        return [f for f in self.features if f.old_status == "failure" and f.new_status == "success"]


def diff_runs(old: RunRecord, new: RunRecord) -> RunDiff:
    """Compute a structured diff between two ``RunRecord`` instances."""
    diffs: list[FeatureDiff] = []

    all_dcs = sorted(set(old.dcs) | set(new.dcs))
    for dc in all_dcs:
        old_dc = old.dcs.get(dc)
        new_dc = new.dcs.get(dc)
        all_roles = sorted(set(old_dc.roles if old_dc else {}) | set(new_dc.roles if new_dc else {}))
        for role in all_roles:
            old_role = old_dc.roles.get(role) if old_dc else None
            new_role = new_dc.roles.get(role) if new_dc else None
            all_feats = sorted(set(old_role.features if old_role else {}) | set(new_role.features if new_role else {}))
            for feat_id in all_feats:
                old_feat = old_role.features.get(feat_id) if old_role else None
                new_feat = new_role.features.get(feat_id) if new_role else None

                old_status = old_feat.status if old_feat else None
                new_status = new_feat.status if new_feat else None
                changed = old_status != new_status

                old_sub_names = {s.name for s in old_feat.subchecks} if old_feat else set()
                new_sub_names = {s.name for s in new_feat.subchecks} if new_feat else set()

                subs_changed = []
                for sn in old_sub_names & new_sub_names:
                    os = next(s for s in old_feat.subchecks if s.name == sn)  # type: ignore[union-attr]
                    ns = next(s for s in new_feat.subchecks if s.name == sn)  # type: ignore[union-attr]
                    if os.status != ns.status:
                        subs_changed.append(sn)
                        changed = True

                added = sorted(new_sub_names - old_sub_names)
                removed = sorted(old_sub_names - new_sub_names)
                if added or removed:
                    changed = True

                diffs.append(
                    FeatureDiff(
                        feature_id=feat_id,
                        dc=dc,
                        role=role,
                        old_status=old_status,
                        new_status=new_status,
                        changed=changed,
                        subchecks_added=added,
                        subchecks_removed=removed,
                        subchecks_changed=subs_changed,
                    )
                )

    return RunDiff(
        old_run_id=old.run_id,
        new_run_id=new.run_id,
        old_status=old.status,
        new_status=new.status,
        features=diffs,
    )


# ═══════════════════════════════════════════════════════════════════════
# DC Configuration — imported from compute.yaml, editable via website
# ═══════════════════════════════════════════════════════════════════════


class InstanceRecord(BaseModel):
    """A single Infoblox instance within a role.

    The ``metadata`` dict carries the full compute.yaml instance data:
    hypervisor, image, flavor, license, ports, security groups, etc.
    """

    hostname: str
    management_ip: str = ""
    anycast_vips: list[str] = Field(default_factory=list)
    fqdn: str = ""
    image: str = ""
    flavor: str = ""
    license_code: str = ""
    ports: list[dict[str, Any]] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RoleConfig(BaseModel):
    """A role (NS / ENS) within a DC, listing its instances and shared config."""

    role: str
    instances: list[InstanceRecord] = Field(default_factory=list)
    anycast_vips: list[str] = Field(default_factory=list)
    checks: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)


class DCConfigRecord(BaseModel):
    """Full configuration for a data center.

    Can be imported from a file-based ``dc/<dc>/compute.yaml`` into the store,
    then managed via the website portal or CLI.
    """

    dc_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    dc_name: str
    region: str = ""
    roles: dict[str, RoleConfig] = Field(default_factory=dict)
    probes: list[str] = Field(default_factory=list)
    enabled: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def from_compute_yaml(
        cls,
        dc_name: str,
        data: dict[str, Any],
        **kwargs: Any,
    ) -> DCConfigRecord:
        """Build from the dict loaded from ``dc/<dc>/compute.yaml``."""
        roles: dict[str, RoleConfig] = {}
        for role_name, role_data in data.get("roles", {}).items():
            instances = [
                InstanceRecord(
                    hostname=inst.get("hostname", inst.get("name", "")),
                    management_ip=inst.get("management_ip", inst.get("ip", "")),
                    anycast_vips=inst.get("anycast_vips", []),
                    metadata={
                        k: v
                        for k, v in inst.items()
                        if k not in ("hostname", "name", "management_ip", "ip", "anycast_vips")
                    },
                )
                for inst in role_data.get("instances", [])
            ]
            roles[role_name] = RoleConfig(
                role=role_name,
                instances=instances,
                anycast_vips=role_data.get("anycast_vips", role_data.get("anycast", [])),
                checks=role_data.get("checks", []),
                options=role_data.get("options", {}),
            )
        return cls(
            dc_name=dc_name,
            region=data.get("region", ""),
            roles=roles,
            probes=data.get("probes", []),
            metadata={k: v for k, v in data.items() if k not in ("roles", "region", "probes")},
            **kwargs,
        )

    @classmethod
    def from_verify_yaml_dc(
        cls,
        dc_name: str,
        dc_data: dict[str, Any],
        *,
        defaults: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> DCConfigRecord:
        """Build from a single DC entry in ``datacenters.yaml``.

        Parameters
        ----------
        dc_name:
            Data-center key (e.g. ``dfw14``).
        dc_data:
            The ``dcs.<dc>`` dict from ``datacenters.yaml`` (after YAML anchor
            resolution).
        defaults:
            The ``defaults`` section from ``datacenters.yaml``.  Used for
            ``probe_region`` and fallback role features.
        """
        defaults = defaults or {}
        default_roles = defaults.get("roles", {})
        if not isinstance(default_roles, dict):
            default_roles = {}
        dc_roles_raw = dc_data.get("roles") or {}
        if not isinstance(dc_roles_raw, dict):
            dc_roles_raw = {}

        all_role_names = set(default_roles.keys()) | set(dc_roles_raw.keys())

        roles: dict[str, RoleConfig] = {}
        for role_name in all_role_names:
            role_data = dc_roles_raw.get(role_name, {})
            if not isinstance(role_data, dict):
                role_data = {}

            default_role = default_roles.get(role_name, {})
            if not isinstance(default_role, dict):
                default_role = {}

            features = role_data.get("features") or default_role.get("features", [])
            anycast = role_data.get("anycast", role_data.get("anycast_ipv4"))
            if anycast is None:
                anycast = default_role.get("anycast", default_role.get("anycast_ipv4", []))
            if isinstance(anycast, str):
                anycast = [anycast]
            options = role_data.get("options") or default_role.get("options", {})

            instances: list[InstanceRecord] = []
            for ov in role_data.get("instance_overrides", []):
                name = ov.get("instance_name", ov.get("name", ""))
                mgmt = ov.get("management_ip", ov.get("mgmt_ip", ""))
                instances.append(
                    InstanceRecord(
                        hostname=str(name),
                        management_ip=str(mgmt),
                    )
                )

            roles[role_name] = RoleConfig(
                role=role_name,
                instances=instances,
                anycast_vips=[str(a) for a in anycast] if anycast else [],
                checks=features if isinstance(features, list) else [],
                options=options if isinstance(options, dict) else {},
            )

        probe_region = defaults.get("probe_region", [])
        if isinstance(probe_region, str):
            probe_region = [probe_region]

        return cls(
            dc_name=dc_name,
            roles=roles,
            probes=probe_region if isinstance(probe_region, list) else [],
            metadata={k: v for k, v in dc_data.items() if k != "roles"},
            **kwargs,
        )


# ═══════════════════════════════════════════════════════════════════════
# Users & RBAC — website portal authentication / authorization
# ═══════════════════════════════════════════════════════════════════════


class UserRole(str, Enum):
    """Roles for the website portal."""

    ADMIN = "admin"
    OPERATOR = "operator"
    VIEWER = "viewer"


class AuthSource(str, Enum):
    """How a user account proves its identity."""

    LOCAL = "local"  # bcrypt password stored in the users table
    SSO = "sso"  # SAML assertion from the configured IdP


class UserRecord(BaseModel):
    """A portal user account.

    Passwords are stored as Argon2id / bcrypt hashes — **never** plaintext.
    The ``password_hash`` field is excluded from default JSON serialization.
    Login supports both ``username`` and ``email`` lookups.

    ``sso_groups`` mirrors the group attribute of the most recent SAML
    assertion.  Permissions are recomputed from it on every request, so an
    edit to a role in the portal takes effect without the user re-logging in.
    """

    user_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    username: str = ""
    email: str = ""
    display_name: str = ""
    role: UserRole = UserRole.VIEWER
    password_hash: str = Field(default="", exclude=True)
    active: bool = True
    auth_source: AuthSource = AuthSource.LOCAL
    sso_groups: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)


class PersonalTokenRecord(BaseModel):
    """A user-owned Bearer token for API access.

    The plaintext token is shown once at creation time.  Only a SHA-256 hash is
    persisted, so database access alone cannot recover usable credentials.
    """

    token_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    user_id: str
    name: str
    token_hash: str = Field(default="", exclude=True, repr=False)
    token_prefix: str = ""
    expires_at: datetime
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None

    def is_active(self, now: datetime | None = None) -> bool:
        ref = now or datetime.now(UTC)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=UTC)
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        return self.revoked_at is None and expires > ref


# ── Per-module access control ─────────────────────────────────────────


class Module(str, Enum):
    """Portal modules that permissions are granted against.

    One entry per sidebar section, with the paired read/manage entries
    collapsed: ``probes`` covers both ``/portal/probes`` (readonly) and
    ``/portal/admin/probes`` (admin), since the access level already
    expresses that split.
    """

    DASHBOARD = "dashboard"  # Global Insights + Overview
    RUNS = "runs"  # Runs, run detail, report viewer
    JOBS = "jobs"  # DC Jobs + Probe Jobs consoles
    DATACENTERS = "datacenters"  # Data Centers, DC Sites, Check Policy
    PROBES = "probes"
    GRID = "grid"  # Infoblox Grid
    CHECKS = "checks"  # Health Checks + Check Definitions
    SECRETS = "secrets"
    CONFIG = "config"  # Configuration
    BACKUP = "backup"
    SECURITY = "security"  # Users, roles, SSO group mapping


class AccessLevel(str, Enum):
    """Access granted to a single module.

    ``ADMIN`` on a module implies every action on it — the old
    operator-vs-admin split does not survive into this model.
    """

    NONE = "none"
    READONLY = "readonly"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return _LEVEL_RANK[self]

    def covers(self, required: AccessLevel) -> bool:
        """True when this level satisfies *required*."""
        return self.rank >= required.rank


_LEVEL_RANK: dict[AccessLevel, int] = {
    AccessLevel.NONE: 0,
    AccessLevel.READONLY: 1,
    AccessLevel.ADMIN: 2,
}


class AccessRole(BaseModel):
    """A named permission set bound to zero or more SSO groups.

    A user's effective permissions are the union — highest level wins per
    module — of every role whose ``sso_groups`` intersects their groups, plus
    every role granted to all SSO users.

    Named ``AccessRole`` rather than ``RoleRecord`` because that name is
    already taken by the verification-run model above, where "role" means a
    DNS server role (ns, dns, …) rather than a permission grant.
    """

    role_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    name: str
    description: str = ""
    permissions: dict[Module, AccessLevel] = Field(default_factory=dict)
    sso_groups: list[str] = Field(default_factory=list)
    # Granted to every SSO account whatever its groups, so anyone the IdP lets
    # in has at least this role.  The API keeps such a role at readonly.
    all_sso_users: bool = False
    # Built-in roles are seeded to carry the legacy admin/operator/viewer
    # semantics forward; their permissions stay editable but they cannot be
    # deleted, so an operator cannot remove every path back into the portal.
    builtin: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str = ""

    def level_for(self, module: Module) -> AccessLevel:
        return self.permissions.get(module, AccessLevel.NONE)


class SecretRecord(BaseModel):
    """A named password secret used by probe SSH health checks.

    The plaintext value is **never** persisted, returned, or logged.  The
    ``encrypted_blob`` field carries an AES-GCM ciphertext produced by
    :class:`dns_eyes.security.SecretBox` and is excluded from JSON
    serialization to prevent accidental exposure.
    """

    name: str
    encrypted_blob: bytes = Field(default=b"", exclude=True, repr=False)
    # ``password`` — a probe SSH password (used with sshpass), the default.
    # ``ssh_key``  — a full PEM/OpenSSH private key, materialised to an
    #                ephemeral 0600 file at connect time and passed via ``-i``.
    secret_type: Literal["password", "ssh_key"] = "password"
    # ``db`` — created/managed via the portal API.
    # ``yaml`` — imported from ssh.yaml ``secrets:`` (read-only mirror).
    source: Literal["db", "yaml"] = "db"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str = ""


# ═══════════════════════════════════════════════════════════════════════
# DC Health Status — real-time monitoring snapshots
# ═══════════════════════════════════════════════════════════════════════


class DCHealth(str, Enum):
    """Health states for a data center."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    CRITICAL = "critical"
    UNKNOWN = "unknown"
    DISABLED = "disabled"


class DCStatusRecord(BaseModel):
    """Current health snapshot for a single data center.

    Stored as an UPSERT — one row per DC in ``dc_status``.
    """

    dc_name: str
    health: DCHealth = DCHealth.UNKNOWN
    checks_total: int = 0
    checks_passed: int = 0
    checks_failed: int = 0
    last_check_at: datetime | None = None
    response_time_ms: float | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    @property
    def checks_ratio(self) -> float:
        if self.checks_total == 0:
            return 0.0
        return self.checks_passed / self.checks_total


# ═══════════════════════════════════════════════════════════════════════
# Probes — registered monitoring endpoints
# ═══════════════════════════════════════════════════════════════════════


class ProbeRecord(BaseModel):
    """A registered probe endpoint used for health checks."""

    probe_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    hostname: str
    name: str = ""  # display label; falls back to hostname when empty
    region: str = ""
    dc_name: str = ""
    probe_type: str = "ssh"
    status: str = "active"
    last_seen_at: datetime | None = None
    config: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


# ═══════════════════════════════════════════════════════════════════════
# Check Definitions — configurable check items
# ═══════════════════════════════════════════════════════════════════════


class CheckDefRecord(BaseModel):
    """A configurable check definition."""

    check_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    name: str
    category: str = "general"
    enabled: bool = True
    description: str = ""
    default_options: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


# ═══════════════════════════════════════════════════════════════════════
# Check Templates — reusable role/feature/option bundles assignable to DCs
# ═══════════════════════════════════════════════════════════════════════


class CheckTemplateRole(BaseModel):
    """Role definition within a check template."""

    features: list[str] = Field(default_factory=list)
    anycast: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)


class CheckTemplateRecord(BaseModel):
    """A reusable check template that can be assigned to DCs.

    Templates define per-role check configurations (features, anycast VIPs,
    feature options).  DCs reference a template and may override individual
    settings via their own role config.

    ``settings`` holds non-role config that applies globally when this template
    is active: probe_region, probe_concurrency, output, dc_root, etc.
    """

    template_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    name: str
    description: str = ""
    base_template_ids: list[str] = Field(default_factory=list)
    roles: dict[str, CheckTemplateRole] = Field(default_factory=dict)
    settings: dict[str, Any] = Field(default_factory=dict)
    role_overrides: dict[str, dict[str, Any]] = Field(default_factory=dict)
    settings_overrides: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def _merge_unique_str(existing: list[str], incoming: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in existing + incoming:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _deep_merge(base: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in incoming.items():
        if isinstance(merged.get(key), dict) and isinstance(val, dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


def resolve_template_inheritance(
    template: CheckTemplateRecord,
    template_map: dict[str, CheckTemplateRecord],
    *,
    _path: set[str] | None = None,
) -> CheckTemplateRecord:
    """Resolve template inheritance graph into an effective template snapshot."""
    path = _path or set()
    if template.template_id in path:
        raise ValueError(f"Cyclic template inheritance detected at {template.template_id}")
    path.add(template.template_id)
    try:
        roles: dict[str, CheckTemplateRole] = {}
        settings: dict[str, Any] = {}

        for base_id in template.base_template_ids:
            base = template_map.get(base_id)
            if base is None:
                continue
            resolved_base = resolve_template_inheritance(base, template_map, _path=path)
            for role_name, role in resolved_base.roles.items():
                if role_name not in roles:
                    roles[role_name] = role.model_copy(deep=True)
                else:
                    cur = roles[role_name]
                    cur.features = _merge_unique_str(cur.features, role.features)
                    cur.anycast = _merge_unique_str(cur.anycast, role.anycast)
                    cur.options = _deep_merge(cur.options, role.options)
            settings = _deep_merge(settings, resolved_base.settings)

        # Concrete role/settings values on this template are hard overrides.
        for role_name, role in template.roles.items():
            roles[role_name] = role.model_copy(deep=True)
        settings = _deep_merge(settings, template.settings)

        # Optional patch-style overrides for inherited templates.
        for role_name, patch in template.role_overrides.items():
            cur = roles.get(role_name, CheckTemplateRole())
            if "features" in patch:
                cur.features = list(patch.get("features") or [])
            if "anycast" in patch:
                cur.anycast = list(patch.get("anycast") or [])
            if "options" in patch:
                opts = patch.get("options") or {}
                # Deep-merge so base-template options are preserved unless explicitly overridden
                cur.options = _deep_merge(cur.options, opts) if isinstance(opts, dict) else cur.options
            roles[role_name] = cur
        settings = _deep_merge(settings, template.settings_overrides)

        resolved = template.model_copy(deep=True)
        resolved.roles = roles
        resolved.settings = settings
        return resolved
    finally:
        path.remove(template.template_id)


# ═══════════════════════════════════════════════════════════════════════
# DC ↔ Template resolution helpers
# ═══════════════════════════════════════════════════════════════════════


def _iata_prefix(dc_name: str) -> str:
    """Strip trailing digits/letters-after-digits to get the IATA prefix.

    Examples: ``dfw13`` → ``dfw``, ``dfwl2`` → ``dfwl``, ``mel11`` → ``mel``.
    """
    import re

    return re.sub(r"\d+$", "", dc_name.lower())


def resolve_dc_with_template(
    dc: DCConfigRecord,
    template: CheckTemplateRecord | None,
    *,
    auto_region_probe: bool = True,
) -> DCConfigRecord:
    """Return a **shallow copy** of *dc* with template values merged.

    Merge rules per role (uses ``metadata._role_overrides``):

    * If a role field (``checks``, ``anycast_vips``, ``options``) is marked as
      overridden in ``_role_overrides``, the DC value is kept.
    * Otherwise the template value is used as baseline.
    * ``instances`` always come from the DC.
    * Roles present only in the template are added (with empty instances).
    * Roles present only in the DC are kept as-is.

    **Probes** are merged: template ``settings.probe_region`` as base, then DC
    probes, then (optionally) the DC's own IATA prefix auto-inserted.
    """
    resolved = dc.model_copy(deep=True)
    probes_overridden = dc.metadata.get("_probes_override", False)

    if template is not None:
        overrides = dc.metadata.get("_role_overrides", {})
        all_role_names = set(template.roles.keys()) | set(dc.roles.keys())
        new_roles: dict[str, RoleConfig] = {}

        for rname in sorted(all_role_names):
            tpl_role = template.roles.get(rname)
            dc_role = dc.roles.get(rname)
            role_ovr: dict[str, bool] = overrides.get(rname, {})

            if dc_role is None and tpl_role is not None:
                new_roles[rname] = RoleConfig(
                    role=rname,
                    checks=list(tpl_role.features),
                    anycast_vips=list(tpl_role.anycast),
                    options=dict(tpl_role.options),
                )
            elif tpl_role is None:
                assert dc_role is not None
                new_roles[rname] = dc_role.model_copy(deep=True)
            else:
                assert dc_role is not None
                checks = list(dc_role.checks) if role_ovr.get("checks") else list(tpl_role.features)
                anycast = list(dc_role.anycast_vips) if role_ovr.get("anycast_vips") else list(tpl_role.anycast)
                merged_options = dict(tpl_role.options)
                if role_ovr.get("options"):
                    merged_options.update(dc_role.options)
                new_roles[rname] = RoleConfig(
                    role=dc_role.role,
                    instances=dc_role.instances,
                    checks=checks,
                    anycast_vips=anycast,
                    options=merged_options,
                )

        resolved.roles = new_roles

        if not probes_overridden:
            tpl_probes = template.settings.get("probe_region", [])
            if isinstance(tpl_probes, str):
                tpl_probes = [tpl_probes]
            seen: set[str] = set()
            merged_probes: list[str] = []
            for p in list(tpl_probes) + list(dc.probes):
                pl = p.lower()
                if pl not in seen:
                    seen.add(pl)
                    merged_probes.append(p)
            resolved.probes = merged_probes

    if auto_region_probe and not probes_overridden:
        prefix = _iata_prefix(dc.dc_name)
        probe_region = prefix[:3] if len(prefix) >= 3 else prefix
        if probe_region and not any(p.lower() == probe_region for p in resolved.probes):
            resolved.probes.insert(0, probe_region)

    return resolved


# ═══════════════════════════════════════════════════════════════════════
# DC Verification Schedules — automated periodic health checks
# ═══════════════════════════════════════════════════════════════════════


class ScheduleStatus(str, Enum):
    """Runtime state of a DC verification schedule."""

    IDLE = "idle"
    QUEUED = "queued"
    RUNNING = "running"
    ERROR = "error"


class DCScheduleRecord(BaseModel):
    """Per-DC verification schedule managed by the VerifyScheduler.

    Each enabled DC can be configured with an independent interval.
    The scheduler produces RunRecords that the HealthMonitor consumes.
    """

    dc_name: str
    schedule_enabled: bool = False
    interval_seconds: int = 300
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    last_run_id: str | None = None
    last_run_status: str | None = None
    status: ScheduleStatus = ScheduleStatus.IDLE
    target_filter: str = "all"
    run_preflight: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)


# ═══════════════════════════════════════════════════════════════════════
# Infoblox Grid snapshot models
# ═══════════════════════════════════════════════════════════════════════


class GridSnapshotRecord(BaseModel):
    """A collected snapshot from Infoblox Grid WAPI."""

    snapshot_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source_version: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class GridMemberRecord(BaseModel):
    """Normalized member attributes from Grid WAPI."""

    snapshot_id: str
    member_ref: str
    hostname: str = ""
    ipv4: str = ""  # LAN/service IPv4 (WAPI ``ipv4addr``)
    ipv6: str = ""  # LAN/service IPv6 (WAPI ``ipv6addr``)
    mgmt_ipv4: str = ""  # Management IPv4 (node_info[*].mgmt_network_setting.address)
    status: str = ""  # Worst service_status description (health summary)
    role: str = ""
    platform: str = ""  # Top-level WAPI platform (VNIOS, …)
    host_platform: str = ""  # node_info.host_platform (Openstack, VMware, …)
    hw_type: str = ""  # Hardware model: IB-V1415, IB-4030-10GE
    serial_number: str = ""  # node_info.hwid
    version: str = ""
    dc: str = ""
    services: list[str] = Field(default_factory=list)  # Enabled services: DNS, HTTP, NTP
    ha_status: str = ""  # NOT_CONFIGURED / ACTIVE / PASSIVE
    service_type_config: str = ""  # DNS service mode: ALL_V4, ALL_V6, etc.
    anycast: list[dict[str, Any]] = Field(default_factory=list)  # [{address, bgp}, …]
    payload: dict[str, Any] = Field(default_factory=dict)


class GridLicenseRecord(BaseModel):
    """Member-to-license mapping from Grid snapshot."""

    snapshot_id: str
    member_ref: str
    license_type: str
    type_detail: str = ""
    expiration: str = ""


class GridNsGroupRecord(BaseModel):
    """Nameserver group membership relation from Grid snapshot."""

    snapshot_id: str
    group_name: str
    member_ref: str
    group_type: str = "authoritative"  # authoritative / stubmember / forwardingmember / etc.
    # Per-member NS relationship fields (from WAPI nsgroup member structs)
    member_type: str = ""  # "grid_primary" | "grid_secondary" | "external_primary" | etc.
    stealth: bool = False  # Stealth flag (member is not published as NS record)
    lead: bool = False  # Lead Secondary flag
    tsig_key_name: str = ""  # TSIG key name if configured, else ""


class GridNsGroupSummaryRecord(BaseModel):
    """Aggregated nameserver group size for a snapshot."""

    snapshot_id: str
    group_name: str
    member_count: int = 0
    group_type: str = ""


class GridZoneRecord(BaseModel):
    """Zone metadata from Grid snapshot (record count excluded in phase 1)."""

    snapshot_id: str
    zone_fqdn: str
    zone_kind: str = ""
    view_name: str = ""
    # Name-server assignment mode (derived from WAPI payload at normalisation time):
    #   "none"   — no NS configuration on the zone
    #   "group"  — zone references a named NS group (ns_group field is set)
    #   "custom" — zone has an explicit per-zone NS server list
    ns_mode: str = "none"
    ns_group: str = ""  # group name when ns_mode == "group"
    ns_servers: list[str] = Field(default_factory=list)  # server names when ns_mode == "custom"
    payload: dict[str, Any] = Field(default_factory=dict)


class GridLicenseSummaryRecord(BaseModel):
    """Aggregated license count for a snapshot."""

    snapshot_id: str
    license_type: str
    member_count: int = 0


class GridZoneSummaryRecord(BaseModel):
    """Aggregated zone count for a snapshot."""

    snapshot_id: str
    zone_kind: str
    zone_count: int = 0


class GridZoneViewSummaryRecord(BaseModel):
    """Zone count grouped by DNS view name for a snapshot."""

    snapshot_id: str
    view_name: str
    zone_count: int = 0


class GridZoneViewKindSummaryRecord(BaseModel):
    """Zone count grouped by DNS view × zone_kind for a snapshot."""

    snapshot_id: str
    view_name: str
    zone_kind: str
    zone_count: int = 0
