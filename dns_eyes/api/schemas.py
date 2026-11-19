"""Pydantic request/response schemas for the REST API.

These are *API-facing* models — thin wrappers that control what is
serialised over the wire.  Internal domain models live in
``dns_eyes.config.models``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from dns_eyes.config.models import DCHealth, ScheduleStatus, UserRole

# ── Auth ──────────────────────────────────────────────────────────────


class LoginRequest(BaseModel):
    username: str = ""
    email: str = ""
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class RegisterRequest(BaseModel):
    email: str
    password: str
    display_name: str = ""


class SelfProfileUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=120)


class PersonalTokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    expires_at: datetime


class PersonalTokenResponse(BaseModel):
    token_id: str
    name: str
    token_prefix: str
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
    active: bool


class PersonalTokenCreateResponse(PersonalTokenResponse):
    access_token: str
    token_type: str = "bearer"


# ── Runs ──────────────────────────────────────────────────────────────


class RunSummary(BaseModel):
    run_id: str
    status: str
    dc_filter: str | None = None
    started_at: datetime
    finished_at: datetime | None = None
    dc_count: int
    metadata: dict[str, Any] = Field(default_factory=dict)


class PaginatedRuns(BaseModel):
    items: list[RunSummary]
    total: int
    page: int
    page_size: int


class RunDetail(BaseModel):
    """Full run payload (JSON blob from the store)."""

    run_id: str
    status: str
    dc_filter: str | None = None
    started_at: datetime
    finished_at: datetime | None = None
    dcs: dict[str, Any] = Field(default_factory=dict)
    preflight: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


# ── DCs ───────────────────────────────────────────────────────────────


class DCSummary(BaseModel):
    dc_id: str
    dc_name: str
    region: str
    enabled: bool
    role_count: int
    instance_count: int
    lat: float | None = None
    lon: float | None = None
    map_label: str = ""


class DCDetail(BaseModel):
    dc_id: str
    dc_name: str
    region: str
    roles: dict[str, Any]
    probes: list[str]
    enabled: bool
    created_at: datetime
    updated_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)


class DCUpdateRequest(BaseModel):
    region: str | None = None
    enabled: bool | None = None
    probes: list[str] | None = None
    metadata: dict[str, Any] | None = None


# ── Users ─────────────────────────────────────────────────────────────


class UserSummary(BaseModel):
    user_id: str
    username: str = ""
    email: str = ""
    display_name: str = ""
    role: UserRole
    active: bool
    #: Where the account authenticates. SSO accounts derive their permissions
    #: from ``sso_groups``; ``role`` only still matters for local accounts.
    auth_source: str = "local"
    sso_groups: list[str] = Field(default_factory=list)
    #: The roles the account's permissions come from; ``/api/users`` fills it.
    roles: list[str] = Field(default_factory=list)


class UserUpdateRequest(BaseModel):
    display_name: str | None = None
    role: UserRole | None = None
    active: bool | None = None


# ── DC Status ─────────────────────────────────────────────────────────


class DCStatusSummary(BaseModel):
    dc_name: str
    health: DCHealth
    checks_total: int = 0
    checks_passed: int = 0
    checks_failed: int = 0
    last_check_at: datetime | None = None
    response_time_ms: float | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class DCStatusDetail(BaseModel):
    dc_name: str
    health: DCHealth
    checks_total: int = 0
    checks_passed: int = 0
    checks_failed: int = 0
    last_check_at: datetime | None = None
    response_time_ms: float | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class StatusOverview(BaseModel):
    total: int = 0
    healthy: int = 0
    degraded: int = 0
    critical: int = 0
    unknown: int = 0
    disabled: int = 0
    statuses: list[DCStatusSummary] = Field(default_factory=list)


# ── Probes ────────────────────────────────────────────────────────────


class ProbeResponse(BaseModel):
    probe_id: str
    hostname: str
    name: str = ""
    region: str = ""
    dc_name: str = ""
    probe_type: str = "ssh"
    status: str = "active"
    last_seen_at: datetime | None = None
    config: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None
    updated_at: datetime | None = None


class ProbeCreateRequest(BaseModel):
    hostname: str
    name: str = ""
    region: str = ""
    dc_name: str = ""
    probe_type: str = "ssh"
    config: dict[str, Any] = Field(default_factory=dict)


class ProbeUpdateRequest(BaseModel):
    hostname: str | None = None
    name: str | None = None
    region: str | None = None
    dc_name: str | None = None
    probe_type: str | None = None
    status: str | None = None
    config: dict[str, Any] | None = None


class HealthCheckToggleRequest(BaseModel):
    """Turn periodic probe health checks on or off.

    Distinct from ``status="disabled"``: the probe stays part of verification
    runs, only the recurring SSH login stops.
    """

    enabled: bool


class ProbeImportRequest(BaseModel):
    import_type: str = Field(default="infoblox")


class ProbeImportResponse(BaseModel):
    detail: str
    import_type: str
    imported: int
    source: str


# ── Check Definitions ─────────────────────────────────────────────────


class CheckDefResponse(BaseModel):
    check_id: str
    name: str
    category: str = "general"
    enabled: bool = True
    description: str = ""
    default_options: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None
    updated_at: datetime | None = None


class CheckDefCreateRequest(BaseModel):
    name: str
    category: str = "general"
    description: str = ""
    default_options: dict[str, Any] = Field(default_factory=dict)


class CheckDefUpdateRequest(BaseModel):
    name: str | None = None
    category: str | None = None
    enabled: bool | None = None
    description: str | None = None
    default_options: dict[str, Any] | None = None


# ── Check Templates ──────────────────────────────────────────────────


class CheckTemplateRoleSchema(BaseModel):
    features: list[str] = Field(default_factory=list)
    anycast: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)


class CheckTemplateRoleOverrideSchema(BaseModel):
    features: list[str] | None = None
    anycast: list[str] | None = None
    options: dict[str, Any] | None = None


class CheckTemplateResponse(BaseModel):
    template_id: str
    name: str
    description: str = ""
    base_template_ids: list[str] = Field(default_factory=list)
    roles: dict[str, CheckTemplateRoleSchema] = Field(default_factory=dict)
    settings: dict[str, Any] = Field(default_factory=dict)
    role_overrides: dict[str, CheckTemplateRoleOverrideSchema] = Field(default_factory=dict)
    settings_overrides: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None
    updated_at: datetime | None = None


class CheckTemplateCreateRequest(BaseModel):
    name: str
    description: str = ""
    roles: dict[str, CheckTemplateRoleSchema] = Field(default_factory=dict)
    settings: dict[str, Any] = Field(default_factory=dict)
    copy_from_template_id: str | None = None
    base_template_ids: list[str] = Field(default_factory=list)
    role_overrides: dict[str, CheckTemplateRoleOverrideSchema] = Field(default_factory=dict)
    settings_overrides: dict[str, Any] = Field(default_factory=dict)


class CheckTemplateUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    base_template_ids: list[str] | None = None
    roles: dict[str, CheckTemplateRoleSchema] | None = None
    settings: dict[str, Any] | None = None
    role_overrides: dict[str, CheckTemplateRoleOverrideSchema] | None = None
    settings_overrides: dict[str, Any] | None = None


# ── Schedules ────────────────────────────────────────────────────────


class ScheduleSummary(BaseModel):
    dc_name: str
    dc_enabled: bool = True
    schedule_enabled: bool
    interval_seconds: int
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    last_run_id: str | None = None
    last_run_status: str | None = None
    status: ScheduleStatus = ScheduleStatus.IDLE


class ScheduleDetail(BaseModel):
    dc_name: str
    schedule_enabled: bool
    interval_seconds: int
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    last_run_id: str | None = None
    last_run_status: str | None = None
    status: ScheduleStatus = ScheduleStatus.IDLE
    target_filter: str = "all"
    run_preflight: bool = True
    created_at: datetime | None = None
    updated_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScheduleUpdateRequest(BaseModel):
    schedule_enabled: bool | None = None
    interval_seconds: int | None = None
    target_filter: str | None = None
    run_preflight: bool | None = None


class ScheduleOverview(BaseModel):
    total: int = 0
    enabled: int = 0
    running: int = 0
    idle: int = 0
    error: int = 0
    run_timeout: int = 1800  # seconds; from scheduler config
    probe_run_timeout: int = 900  # seconds; from scheduler config
    schedules: list[ScheduleSummary] = Field(default_factory=list)


# ── Generic ───────────────────────────────────────────────────────────


class MessageResponse(BaseModel):
    detail: str


# ── Infoblox Grid ────────────────────────────────────────────────────


class GridSnapshotSummary(BaseModel):
    snapshot_id: str
    collected_at: datetime
    source_version: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class GridLicenseSummary(BaseModel):
    license_type: str
    member_count: int


class GridZoneSummary(BaseModel):
    zone_kind: str
    zone_count: int


class GridNsGroupMemberDetail(BaseModel):
    """Rich NS group member record returned by /nsgroups/{name}/members."""

    name: str  # hostname / address
    group_type: str = ""  # group's own type: authoritative | stubmember | forwardingmember | delegation
    member_type: str = ""  # "grid_primary" | "grid_secondary" | "external_primary" | …
    stealth: bool = False  # stealth flag (not published as NS record)
    lead: bool = False  # lead secondary flag
    tsig_key_name: str = ""  # TSIG key name if configured
    # Cross-referenced from grid_members:
    ipv4: str = ""
    ipv6: str = ""
    ha_status: str = ""
    platform: str = ""
    dc: str = ""
    member_ref: str = ""  # WAPI _ref for deep-link to member detail


class GridNsGroupSummary(BaseModel):
    group_name: str
    member_count: int
    group_type: str = ""


class GridMemberLicense(BaseModel):
    type: str
    type_detail: str = ""
    expiration: str = ""


class GridMemberAnycast(BaseModel):
    address: str
    bgp: str = "Disable"


class GridMemberSummary(BaseModel):
    member_ref: str
    hostname: str = ""
    ipv4: str = ""  # LAN/service IPv4
    ipv6: str = ""  # LAN/service IPv6
    mgmt_ipv4: str = ""  # Management IPv4 (node_info.mgmt_network_setting.address)
    status: str = ""  # Worst service_status description (health)
    ha_status: str = ""  # NOT_CONFIGURED / ACTIVE / PASSIVE
    role: str = ""
    platform: str = ""  # VNIOS, etc.
    host_platform: str = ""  # Openstack, VMware, etc.
    hw_type: str = ""
    serial_number: str = ""
    version: str = ""
    dc: str = ""
    services: list[str] = Field(default_factory=list)
    service_type_config: str = ""
    licenses: list[GridMemberLicense] = Field(default_factory=list)
    anycast: list[GridMemberAnycast] = Field(default_factory=list)
    nsgroups: list[str] = Field(default_factory=list)


class GridZoneViewSummary(BaseModel):
    view_name: str
    zone_count: int


class GridZoneViewKindSummary(BaseModel):
    view_name: str
    zone_kind: str
    zone_count: int


class GridOverview(BaseModel):
    snapshot: GridSnapshotSummary
    license_types: int = 0
    total_members: int = 0
    zone_kinds: int = 0
    total_zones: int = 0
    nsgroup_count: int = 0


class GridSyncResponse(BaseModel):
    detail: str
    snapshot_id: str


class GridSyncResult(BaseModel):
    snapshot_id: str
    collected_at: datetime | None = None


class GridZoneItem(BaseModel):
    zone_fqdn: str
    zone_kind: str
    view_name: str = ""
    ns_mode: str = "none"  # "none" | "group" | "custom"
    ns_group: str = ""  # group name when ns_mode == "group"
    ns_servers: list[str] = Field(default_factory=list)  # servers when ns_mode == "custom"


class GridZoneListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[GridZoneItem]


# ── Probe password secrets (named, encrypted at rest) ──────────────────


class SecretCreateRequest(BaseModel):
    """Create a new named secret (password or SSH private key).

    The ``value`` is plaintext over the wire (HTTPS-only, never logged) and
    is immediately encrypted with the master key before being persisted.
    For ``secret_type='ssh_key'`` the value is a full PEM/OpenSSH private key
    (passphrase-protected keys are rejected).
    """

    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_\-.]+$")
    value: str = Field(min_length=1, max_length=32768)
    secret_type: Literal["password", "ssh_key"] = "password"


class SecretUpdateRequest(BaseModel):
    """Rotate the value of an existing secret. ``name`` is the URL path param."""

    value: str = Field(min_length=1, max_length=32768)


class SecretResponse(BaseModel):
    """Public view of a secret — value is never included."""

    name: str
    secret_type: str = "password"  # "password" | "ssh_key"
    source: str  # "db" | "yaml"
    created_at: datetime | None = None
    updated_at: datetime | None = None
    created_by: str = ""


class SecretUsageResponse(BaseModel):
    """Probes that currently reference a given secret name."""

    name: str
    probe_count: int
    probes: list[dict[str, str]] = Field(default_factory=list)


# ── RBAC: roles and effective permissions ─────────────────────────────


class RoleCreateRequest(BaseModel):
    """Create a role.

    ``permissions`` maps module key → ``none`` / ``readonly`` / ``admin``;
    omitted modules default to ``none``.  ``sso_groups`` lists the IdP group
    values that grant this role; ``all_sso_users`` grants it to every SSO
    account whatever its groups.
    """

    name: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=512)
    permissions: dict[str, str] = Field(default_factory=dict)
    sso_groups: list[str] = Field(default_factory=list)
    all_sso_users: bool = False


class RoleUpdateRequest(BaseModel):
    """Partial update. Omitted fields are left unchanged."""

    name: str | None = Field(default=None, min_length=1, max_length=64)
    description: str | None = Field(default=None, max_length=512)
    permissions: dict[str, str] | None = None
    sso_groups: list[str] | None = None
    all_sso_users: bool | None = None


class RoleResponse(BaseModel):
    role_id: str
    name: str
    description: str = ""
    permissions: dict[str, str] = Field(default_factory=dict)
    sso_groups: list[str] = Field(default_factory=list)
    all_sso_users: bool = False
    builtin: bool = False
    created_at: datetime | None = None
    updated_at: datetime | None = None
    created_by: str = ""


class ModuleDescriptor(BaseModel):
    """A module the UI can grant permissions on."""

    key: str
    label: str


class SsoStatusResponse(BaseModel):
    """Whether the login page should show the SSO button."""

    enabled: bool = False


class PermissionsResponse(BaseModel):
    """The caller's own effective permissions.

    Recomputed per request from the stored SSO groups and the current role
    table, so a role edit in the portal takes effect without re-login.
    """

    modules: dict[str, str] = Field(default_factory=dict)
    auth_source: str = "local"
    roles: list[str] = Field(default_factory=list)
    sso_groups: list[str] = Field(default_factory=list)
    landing_path: str | None = None
