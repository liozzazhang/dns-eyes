"""Abstract store contracts for dns-eyes persistence.

All store backends (SQLite, PostgreSQL, MongoDB, …) must implement these
base classes.  The unified :class:`StoreBase` groups domain-specific
sub-stores behind a single entry point so callers need only one handle.

Domain layout::

    StoreBase                 ← single handle opened by the config loader
    ├── runs     → RunStoreBase         verification run results
    ├── dcs      → DCStoreBase          data-center configuration
    ├── users    → UserStoreBase        portal user accounts / RBAC
    ├── status   → StatusStoreBase      DC health snapshots & history
    ├── probes   → ProbeStoreBase       registered probe endpoints
    ├── checkdefs→ CheckDefStoreBase    configurable check definitions
    ├── roles    → RoleStoreBase        per-module RBAC roles
    └── grid     → GridStoreBase        Infoblox Grid inventory snapshots
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from dns_eyes.config.models import (
    AccessRole,
    CheckDefRecord,
    CheckTemplateRecord,
    DCConfigRecord,
    DCScheduleRecord,
    DCStatusRecord,
    GridLicenseRecord,
    GridLicenseSummaryRecord,
    GridMemberRecord,
    GridNsGroupRecord,
    GridNsGroupSummaryRecord,
    GridSnapshotRecord,
    GridZoneRecord,
    GridZoneSummaryRecord,
    GridZoneViewKindSummaryRecord,
    GridZoneViewSummaryRecord,
    PersonalTokenRecord,
    ProbeRecord,
    RunDiff,
    RunRecord,
    SecretRecord,
    UserRecord,
    diff_runs,
)

# ═══════════════════════════════════════════════════════════════════════
# Run store
# ═══════════════════════════════════════════════════════════════════════


class RunStoreBase(ABC):
    """Contract for verification-run persistence."""

    # ── write ─────────────────────────────────────────────────────────

    @abstractmethod
    def save(self, record: RunRecord) -> str:
        """Persist a run record.  Returns the ``run_id``."""

    # ── read ──────────────────────────────────────────────────────────

    @abstractmethod
    def get(self, run_id: str) -> RunRecord | None:
        """Fetch a single run by exact ``run_id``."""

    def get_or_raise(self, run_id: str) -> RunRecord:
        rec = self.get(run_id)
        if rec is None:
            raise KeyError(f"Run {run_id!r} not found")
        return rec

    @abstractmethod
    def list_runs(
        self,
        *,
        dc: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[RunRecord]:
        """List runs, newest first, with optional filters."""

    @abstractmethod
    def count_runs(
        self,
        *,
        dc: str | None = None,
        status: str | None = None,
    ) -> int:
        """Return total number of runs matching filters."""

    def latest(self, dc: str | None = None) -> RunRecord | None:
        runs = self.list_runs(dc=dc, limit=1)
        return runs[0] if runs else None

    @abstractmethod
    def previous(self, run_id: str) -> RunRecord | None:
        """Return the run immediately before *run_id* (same DC filter)."""

    # ── diff ──────────────────────────────────────────────────────────

    def diff(self, old_run_id: str, new_run_id: str) -> RunDiff:
        old = self.get_or_raise(old_run_id)
        new = self.get_or_raise(new_run_id)
        return diff_runs(old, new)

    def diff_latest(self, dc: str | None = None) -> RunDiff | None:
        runs = self.list_runs(dc=dc, limit=2)
        if len(runs) < 2:
            return None
        return diff_runs(runs[1], runs[0])

    # ── delete ────────────────────────────────────────────────────────

    @abstractmethod
    def delete(self, run_id: str) -> bool: ...

    @abstractmethod
    def prune(self, *, keep: int = 100) -> int: ...

    # ── lifecycle ─────────────────────────────────────────────────────

    @abstractmethod
    def count(self) -> int: ...


# ═══════════════════════════════════════════════════════════════════════
# DC configuration store
# ═══════════════════════════════════════════════════════════════════════


class DCStoreBase(ABC):
    """Contract for data-center configuration persistence.

    DC configs can originate from file-based ``compute.yaml`` imports and
    then be edited through the website portal.
    """

    @abstractmethod
    def save_dc(self, record: DCConfigRecord) -> str:
        """Insert or update a DC config.  Returns ``dc_id``."""

    @abstractmethod
    def get_dc(self, dc_name: str) -> DCConfigRecord | None:
        """Fetch DC config by name."""

    @abstractmethod
    def get_dc_by_id(self, dc_id: str) -> DCConfigRecord | None:
        """Fetch DC config by internal id."""

    @abstractmethod
    def list_dcs(self, *, enabled_only: bool = True) -> list[DCConfigRecord]:
        """List all DC configs, optionally filtered to enabled-only."""

    @abstractmethod
    def delete_dc(self, dc_name: str) -> bool:
        """Remove a DC config.  Returns ``True`` if found and deleted."""

    @abstractmethod
    def count_dcs(self) -> int: ...


# ═══════════════════════════════════════════════════════════════════════
# User / RBAC store
# ═══════════════════════════════════════════════════════════════════════


class UserStoreBase(ABC):
    """Contract for portal user persistence and RBAC.

    Password hashing and verification live *outside* the store layer
    (in the auth service).  The store only persists the hashed value.
    """

    @abstractmethod
    def save_user(self, record: UserRecord) -> str:
        """Insert or update a user.  Returns ``user_id``."""

    @abstractmethod
    def get_user(self, user_id: str) -> UserRecord | None:
        """Fetch by user_id."""

    @abstractmethod
    def get_user_by_email(self, email: str) -> UserRecord | None:
        """Fetch by email (login lookup)."""

    @abstractmethod
    def get_user_by_username(self, username: str) -> UserRecord | None:
        """Fetch by username (login lookup)."""

    @abstractmethod
    def list_users(self, *, active_only: bool = True, limit: int = 100) -> list[UserRecord]:
        """List users."""

    @abstractmethod
    def delete_user(self, user_id: str) -> bool: ...

    @abstractmethod
    def count_users(self) -> int: ...


# ═══════════════════════════════════════════════════════════════════════
# Personal API tokens
# ═══════════════════════════════════════════════════════════════════════


class PersonalTokenStoreBase(ABC):
    """Contract for user-owned API tokens.

    Stores persist only token hashes plus metadata.  The plaintext token is
    produced by the auth layer and is never written to disk.
    """

    @abstractmethod
    def save_token(self, record: PersonalTokenRecord) -> str:
        """Insert or update a token by ``token_id``."""

    @abstractmethod
    def get_token(self, token_id: str) -> PersonalTokenRecord | None: ...

    @abstractmethod
    def list_tokens_for_user(self, user_id: str) -> list[PersonalTokenRecord]:
        """Return tokens for a single user, newest first."""

    @abstractmethod
    def revoke_token(self, token_id: str, user_id: str, *, revoked_at: datetime) -> bool:
        """Mark a token revoked if it belongs to ``user_id``."""

    @abstractmethod
    def delete_tokens_for_user(self, user_id: str) -> int:
        """Remove all tokens for a deleted user."""


# ═══════════════════════════════════════════════════════════════════════
# Probe password secrets (encrypted at rest)
# ═══════════════════════════════════════════════════════════════════════


class SecretStoreBase(ABC):
    """Contract for named-secret persistence.

    Encryption / decryption happens *outside* the store layer (in
    :class:`dns_eyes.security.SecretBox`); the store only persists the
    already-encrypted blob plus metadata.  This keeps key handling out of
    every backend implementation.
    """

    @abstractmethod
    def save_secret(self, record: SecretRecord) -> None:
        """Insert or update a secret by ``name`` (primary key)."""

    @abstractmethod
    def get_secret(self, name: str) -> SecretRecord | None: ...

    @abstractmethod
    def list_secrets(self) -> list[SecretRecord]:
        """Return all secrets ordered by ``name`` (encrypted_blob included)."""

    @abstractmethod
    def list_secret_names(self) -> list[str]:
        """Return only secret names — used by the probe form dropdown."""

    @abstractmethod
    def delete_secret(self, name: str) -> bool: ...


# ═══════════════════════════════════════════════════════════════════════
# Role store (per-module RBAC)
# ═══════════════════════════════════════════════════════════════════════


class RoleStoreBase(ABC):
    """Contract for role persistence.

    Roles are read on every authorized request, so implementations should
    keep :meth:`list_roles` cheap; the expected population is a handful of
    rows rather than a growing table.
    """

    @abstractmethod
    def save_role(self, record: AccessRole) -> str:
        """Insert or update a role by ``role_id``.  Returns the ``role_id``."""

    @abstractmethod
    def get_role(self, role_id: str) -> AccessRole | None: ...

    @abstractmethod
    def get_role_by_name(self, name: str) -> AccessRole | None: ...

    @abstractmethod
    def list_roles(self) -> list[AccessRole]:
        """Return all roles ordered by name."""

    @abstractmethod
    def delete_role(self, role_id: str) -> bool: ...


# ═══════════════════════════════════════════════════════════════════════
# DC status store (health snapshots & history)
# ═══════════════════════════════════════════════════════════════════════


class StatusStoreBase(ABC):
    """Contract for DC health status persistence."""

    @abstractmethod
    def upsert_status(self, record: DCStatusRecord) -> None:
        """Insert or update the current health snapshot for a DC."""

    @abstractmethod
    def get_status(self, dc_name: str) -> DCStatusRecord | None:
        """Fetch the current snapshot for a single DC."""

    @abstractmethod
    def list_status(self) -> list[DCStatusRecord]:
        """Return current snapshots for all DCs."""

    @abstractmethod
    def delete_status(self, dc_name: str) -> bool:
        """Remove the status record for a DC (e.g. after DC deletion)."""

    @abstractmethod
    def save_history(self, record: DCStatusRecord) -> None:
        """Append a status snapshot to the time-series history."""

    @abstractmethod
    def query_history(
        self,
        dc_name: str,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 500,
    ) -> list[DCStatusRecord]:
        """Query historical snapshots for a DC within a time range."""

    @abstractmethod
    def prune_history(self, *, retention_days: int = 90) -> int:
        """Delete history entries older than *retention_days*. Returns count deleted."""


# ═══════════════════════════════════════════════════════════════════════
# Probe store
# ═══════════════════════════════════════════════════════════════════════


class ProbeStoreBase(ABC):
    """Contract for probe endpoint persistence."""

    @abstractmethod
    def save_probe(self, record: ProbeRecord) -> str:
        """Insert or update a probe. Returns ``probe_id``."""

    @abstractmethod
    def get_probe(self, probe_id: str) -> ProbeRecord | None: ...

    @abstractmethod
    def list_probes(self, *, dc_name: str | None = None) -> list[ProbeRecord]:
        """List probes, optionally filtered by DC."""

    @abstractmethod
    def delete_probe(self, probe_id: str) -> bool: ...

    @abstractmethod
    def count_probes(self) -> int: ...

    @abstractmethod
    def get_setting(self, key: str) -> dict[str, Any] | None:
        """A setting that applies to every probe; ``None`` if never saved."""

    @abstractmethod
    def save_setting(self, key: str, value: dict[str, Any]) -> None: ...


# ═══════════════════════════════════════════════════════════════════════
# Check definition store
# ═══════════════════════════════════════════════════════════════════════


class CheckDefStoreBase(ABC):
    """Contract for check definition persistence."""

    @abstractmethod
    def save_check_def(self, record: CheckDefRecord) -> str:
        """Insert or update a check definition. Returns ``check_id``."""

    @abstractmethod
    def get_check_def(self, check_id: str) -> CheckDefRecord | None: ...

    @abstractmethod
    def list_check_defs(self, *, enabled_only: bool = False) -> list[CheckDefRecord]:
        """List check definitions."""

    @abstractmethod
    def delete_check_def(self, check_id: str) -> bool: ...

    @abstractmethod
    def count_check_defs(self) -> int: ...


# ═══════════════════════════════════════════════════════════════════════
# Check template store
# ═══════════════════════════════════════════════════════════════════════


class CheckTemplateStoreBase(ABC):
    """Contract for check template persistence."""

    @abstractmethod
    def save_template(self, record: CheckTemplateRecord) -> str:
        """Insert or update a check template. Returns ``template_id``."""

    @abstractmethod
    def get_template(self, template_id: str) -> CheckTemplateRecord | None: ...

    @abstractmethod
    def list_templates(self) -> list[CheckTemplateRecord]: ...

    @abstractmethod
    def delete_template(self, template_id: str) -> bool: ...


# ═══════════════════════════════════════════════════════════════════════
# Probe latency store
# ═══════════════════════════════════════════════════════════════════════


class LatencyStoreBase(ABC):
    """Contract for probe-to-DC latency measurement persistence."""

    @abstractmethod
    def insert(
        self,
        *,
        probe_host: str,
        dc_name: str,
        role: str,
        feature: str,
        anycast_vip: str,
        query: str,
        latency_ms: float,
        status: str,
        run_id: str | None,
        measured_at: str,
    ) -> None:
        """Append a single latency measurement."""

    @abstractmethod
    def insert_batch(self, rows: list[dict]) -> int:
        """Insert multiple measurements. Returns count inserted."""

    @abstractmethod
    def latest_per_probe_dc(
        self,
        *,
        query: str | None = None,
        feature: str | None = None,
        since: str | None = None,
        exclude_vc: bool = True,
    ) -> list[dict]:
        """Return aggregated (median) latency per (probe_host, dc_name) pair."""

    @abstractmethod
    def available_queries(self, *, feature: str | None = None) -> list[str]:
        """Return distinct query strings seen in measurements."""

    @abstractmethod
    def available_queries_for_run(self, run_id: str) -> list[str]:
        """Check if a specific run_id already has data in the store."""

    @abstractmethod
    def clear_all(self) -> int:
        """Delete all latency data. Returns count deleted."""

    @abstractmethod
    def prune(self, *, retention_days: int = 90) -> int:
        """Delete entries older than *retention_days*. Returns count deleted."""


# ═══════════════════════════════════════════════════════════════════════
# Schedule store
# ═══════════════════════════════════════════════════════════════════════


class ScheduleStoreBase(ABC):
    """Contract for DC verification schedule persistence."""

    @abstractmethod
    def save_schedule(self, record: DCScheduleRecord) -> str:
        """Insert or update a schedule. Returns ``dc_name``."""

    @abstractmethod
    def get_schedule(self, dc_name: str) -> DCScheduleRecord | None:
        """Fetch schedule for a specific DC."""

    @abstractmethod
    def list_schedules(self, *, enabled_only: bool = False) -> list[DCScheduleRecord]:
        """List all schedules, optionally only enabled ones."""

    @abstractmethod
    def delete_schedule(self, dc_name: str) -> bool:
        """Remove a schedule. Returns ``True`` if found and deleted."""

    @abstractmethod
    def list_due(self, now: datetime) -> list[DCScheduleRecord]:
        """Return schedules that are enabled and due to run (next_run_at <= now, status != running)."""

    @abstractmethod
    def count_schedules(self) -> int: ...


# ═══════════════════════════════════════════════════════════════════════
# Grid store
# ═══════════════════════════════════════════════════════════════════════


class GridStoreBase(ABC):
    """Contract for Infoblox Grid snapshot and query persistence."""

    @abstractmethod
    def save_snapshot(
        self,
        snapshot: GridSnapshotRecord,
        *,
        members: list[GridMemberRecord],
        licenses: list[GridLicenseRecord],
        nsgroups: list[GridNsGroupRecord],
        zones: list[GridZoneRecord],
        license_summary: list[GridLicenseSummaryRecord],
        zone_summary: list[GridZoneSummaryRecord],
    ) -> str:
        """Persist a full Grid snapshot atomically."""

    @abstractmethod
    def latest_snapshot(self) -> GridSnapshotRecord | None:
        """Return latest available Grid snapshot metadata."""

    @abstractmethod
    def get_snapshot(self, snapshot_id: str) -> GridSnapshotRecord | None:
        """Return a specific Grid snapshot metadata record."""

    @abstractmethod
    def list_snapshots(self, *, limit: int = 50) -> list[GridSnapshotRecord]:
        """List Grid snapshots, newest first."""

    @abstractmethod
    def license_summary(self, *, snapshot_id: str | None = None) -> list[GridLicenseSummaryRecord]:
        """Return license summary for a snapshot."""

    @abstractmethod
    def zone_summary(self, *, snapshot_id: str | None = None) -> list[GridZoneSummaryRecord]:
        """Return zone summary for a snapshot."""

    @abstractmethod
    def nsgroup_summary(self, *, snapshot_id: str | None = None) -> list[GridNsGroupSummaryRecord]:
        """Return nameserver-group summary for a snapshot."""

    @abstractmethod
    def groups_for_member(
        self,
        *,
        member_ref: str | None = None,
        hostname: str | None = None,
        snapshot_id: str | None = None,
    ) -> list[str]:
        """Return nameserver groups containing a member."""

    @abstractmethod
    def members_for_group(
        self,
        group_name: str,
        *,
        snapshot_id: str | None = None,
    ) -> list[GridNsGroupRecord]:
        """Return member records belonging to a named NS group."""

    @abstractmethod
    def list_zones(
        self,
        *,
        snapshot_id: str | None = None,
        zone_kind: str | None = None,
        view_name: str | None = None,
        search: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[GridZoneRecord]:
        """List zones from a snapshot, optionally filtered by kind, view, or search term."""

    @abstractmethod
    def count_zones(
        self,
        *,
        snapshot_id: str | None = None,
        zone_kind: str | None = None,
        view_name: str | None = None,
        search: str | None = None,
    ) -> int:
        """Return total number of zones matching filters."""

    @abstractmethod
    def zone_view_summary(self, *, snapshot_id: str | None = None) -> list[GridZoneViewSummaryRecord]:
        """Return zone count grouped by DNS view name."""

    @abstractmethod
    def zone_view_kind_summary(self, *, snapshot_id: str | None = None) -> list[GridZoneViewKindSummaryRecord]:
        """Return zone count grouped by DNS view × zone_kind."""

    @abstractmethod
    def licenses_for_member(
        self,
        *,
        member_ref: str | None = None,
        hostname: str | None = None,
        snapshot_id: str | None = None,
    ) -> list[dict[str, str]]:
        """Return license dicts [{type, type_detail, expiration}, …] for a member."""

    @abstractmethod
    def list_members(
        self,
        *,
        snapshot_id: str | None = None,
        dc: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[GridMemberRecord]:
        """List members from a snapshot."""

    # ── Scoped partial updates ────────────────────────────────────────

    @abstractmethod
    def update_members(
        self,
        snapshot_id: str,
        *,
        members: list[GridMemberRecord],
        licenses: list,
        license_summary: list,
    ) -> None:
        """Replace only member/license tables within an existing snapshot."""

    @abstractmethod
    def update_zones(
        self,
        snapshot_id: str,
        *,
        zones: list[GridZoneRecord],
        zone_summary: list,
    ) -> None:
        """Replace only zone tables within an existing snapshot."""

    @abstractmethod
    def update_nsgroups(
        self,
        snapshot_id: str,
        *,
        nsgroups: list[GridNsGroupRecord],
    ) -> None:
        """Replace only nsgroup table within an existing snapshot."""

    @abstractmethod
    def update_snapshot_metadata(self, snapshot_id: str, snapshot: GridSnapshotRecord) -> None:
        """Update only the snapshot metadata/payload row."""

    @abstractmethod
    def prune_snapshots(self, *, keep: int = 5) -> int:
        """Delete old snapshots beyond *keep*, returning the count removed."""


# ═══════════════════════════════════════════════════════════════════════
# Unified store facade
# ═══════════════════════════════════════════════════════════════════════


class StoreBase(ABC):
    """Unified handle grouping all domain sub-stores.

    Backends provide concrete implementations that share a single
    connection / database under the hood.

    Usage::

        store = open_store_from_config()
        store.runs.save(run_record)
        store.dcs.save_dc(dc_config)
        store.users.get_user_by_email("admin@example.com")
        store.status.list_status()
        store.close()
    """

    @property
    @abstractmethod
    def runs(self) -> RunStoreBase: ...

    @property
    @abstractmethod
    def dcs(self) -> DCStoreBase: ...

    @property
    @abstractmethod
    def users(self) -> UserStoreBase: ...

    @property
    @abstractmethod
    def personal_tokens(self) -> PersonalTokenStoreBase: ...

    @property
    @abstractmethod
    def status(self) -> StatusStoreBase: ...

    @property
    @abstractmethod
    def probes(self) -> ProbeStoreBase: ...

    @property
    @abstractmethod
    def checkdefs(self) -> CheckDefStoreBase: ...

    @property
    @abstractmethod
    def check_templates(self) -> CheckTemplateStoreBase: ...

    @property
    @abstractmethod
    def schedules(self) -> ScheduleStoreBase: ...

    @property
    @abstractmethod
    def latency(self) -> LatencyStoreBase: ...

    @property
    @abstractmethod
    def grid(self) -> GridStoreBase: ...

    @property
    @abstractmethod
    def secrets(self) -> SecretStoreBase: ...

    @property
    @abstractmethod
    def roles(self) -> RoleStoreBase: ...

    @abstractmethod
    def close(self) -> None:
        """Release any resources (connections, file handles)."""

    def __enter__(self) -> StoreBase:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
