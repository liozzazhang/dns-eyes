"""SQLite-backed store for dns-eyes.

Implements all store contracts (:class:`RunStoreBase`, :class:`DCStoreBase`,
:class:`UserStoreBase`) behind a single :class:`SQLiteStore` facade that
shares one ``sqlite3.Connection``.

Schema is auto-migrated on first access.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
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
    RunRecord,
    ScheduleStatus,
    SecretRecord,
    UserRecord,
)
from dns_eyes.store.base import (
    CheckDefStoreBase,
    CheckTemplateStoreBase,
    DCStoreBase,
    GridStoreBase,
    LatencyStoreBase,
    PersonalTokenStoreBase,
    ProbeStoreBase,
    RoleStoreBase,
    RunStoreBase,
    ScheduleStoreBase,
    SecretStoreBase,
    StatusStoreBase,
    StoreBase,
    UserStoreBase,
)

_DEFAULT_DB = "dns_eyes.db"

#: A checkpoint that resets the WAL cuts the file back to this size; without a
#: limit it keeps its peak size, which one long-held reader can push to gigabytes.
_WAL_SIZE_LIMIT = 64 * 1024 * 1024


def _is_busy(exc: sqlite3.OperationalError) -> bool:
    """True for "database is locked": another connection holds the lock the statement needed."""
    code = getattr(exc, "sqlite_errorcode", None)
    return code is not None and code & 0xFF == sqlite3.SQLITE_BUSY


class _Connection(sqlite3.Connection):
    """A connection that rolls back the transaction a lock timeout broke.

    ``sqlite3`` opens a transaction before a write and leaves it open when the
    write fails.  After "database is locked" that transaction keeps the snapshot
    the write started on: once another connection commits, every later write here
    fails at once with the same error, reads miss everything newer, and the WAL
    cannot be checkpointed past the snapshot, so it grows until the disk is full.
    A statement that got the error did not own the write lock, so the transaction
    held no uncommitted change and the rollback drops only the snapshot.  The
    lock keeps another thread's write on this connection from landing between
    the failed statement and the rollback.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._statement_lock = threading.RLock()

    def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:
        with self._statement_lock:
            try:
                return super().execute(sql, parameters)
            except sqlite3.OperationalError as exc:
                self._leave_if_busy(exc)
                raise

    def executemany(self, sql: str, parameters: Any, /) -> sqlite3.Cursor:
        with self._statement_lock:
            try:
                return super().executemany(sql, parameters)
            except sqlite3.OperationalError as exc:
                self._leave_if_busy(exc)
                raise

    def _leave_if_busy(self, exc: sqlite3.OperationalError) -> None:
        if self.in_transaction and _is_busy(exc):
            self.rollback()


def _safe_commit(conn: sqlite3.Connection) -> None:
    """Commit a SQLite transaction, retrying once on Python 3.13+ SystemError.

    Python ≥3.13 can raise ``SystemError`` from ``commit()`` when the
    connection is shared across threads without external locking.  A single
    retry is sufficient in practice: the first commit still applied the write,
    so the second commit is a no-op if nothing else is in flight.
    """
    try:
        conn.commit()
    except SystemError:
        try:
            conn.commit()
        except Exception:
            pass


def _scope_taken(holder: str, scope: str) -> str:
    where = f"DC {scope}" if scope else "all DCs"
    return (
        f"{holder} already holds {where} for this provider, which has one credential per DC and one for "
        "all DCs; change or delete that one first"
    )


_SCHEMA_SQL = """\
-- ── Runs ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT PRIMARY KEY,
    status      TEXT NOT NULL,
    dc_filter   TEXT,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    payload     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_dc     ON runs (dc_filter);
CREATE INDEX IF NOT EXISTS idx_runs_status ON runs (status);
CREATE INDEX IF NOT EXISTS idx_runs_ts     ON runs (started_at DESC);

-- ── DC Configs ──────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS dc_configs (
    dc_id       TEXT PRIMARY KEY,
    dc_name     TEXT NOT NULL UNIQUE,
    region      TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    payload     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dc_name    ON dc_configs (dc_name);
CREATE INDEX IF NOT EXISTS idx_dc_enabled ON dc_configs (enabled);

-- ── Users ───────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    user_id       TEXT PRIMARY KEY,
    username      TEXT NOT NULL DEFAULT '',
    email         TEXT NOT NULL DEFAULT '',
    display_name  TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'viewer',
    password_hash TEXT NOT NULL DEFAULT '',
    active        INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    payload       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_active ON users (active);

-- ── Personal API tokens ──────────────────────────────────────────────
-- Plaintext tokens are shown once and never stored; ``token_hash`` is the
-- SHA-256 hex digest used for constant-time verification.
CREATE TABLE IF NOT EXISTS personal_tokens (
    token_id      TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL,
    name          TEXT NOT NULL,
    token_hash    TEXT NOT NULL,
    token_prefix  TEXT NOT NULL DEFAULT '',
    expires_at    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    last_used_at  TEXT,
    revoked_at    TEXT,
    payload       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_personal_tokens_user ON personal_tokens (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_personal_tokens_hash ON personal_tokens (token_hash);

-- ── Roles (per-module RBAC, bound to SSO groups) ────────────────────
-- ``permissions`` is a JSON object of module → level ("none" / "readonly"
-- / "admin"); ``sso_groups`` is a JSON array of IdP group values that grant
-- this role.  Builtin roles carry the legacy admin/operator/viewer
-- semantics forward and cannot be deleted.
CREATE TABLE IF NOT EXISTS roles (
    role_id     TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    permissions TEXT NOT NULL DEFAULT '{}',
    sso_groups  TEXT NOT NULL DEFAULT '[]',
    builtin     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    created_by  TEXT NOT NULL DEFAULT '',
    payload     TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_name_uniq ON roles (name);

-- ── Probe password secrets (encrypted at rest) ──────────────────────
-- ``encrypted_blob`` carries an AES-GCM ciphertext produced by
-- :class:`dns_eyes.security.SecretBox`.  Plaintext is never stored.
CREATE TABLE IF NOT EXISTS secrets (
    name           TEXT PRIMARY KEY,
    encrypted_blob BLOB NOT NULL,
    secret_type    TEXT NOT NULL DEFAULT 'password',
    source         TEXT NOT NULL DEFAULT 'db',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    created_by     TEXT NOT NULL DEFAULT ''
);

-- ── DC Status (current snapshot) ───────────────────────────────────
CREATE TABLE IF NOT EXISTS dc_status (
    dc_name          TEXT PRIMARY KEY,
    health           TEXT NOT NULL DEFAULT 'unknown',
    checks_total     INTEGER NOT NULL DEFAULT 0,
    checks_passed    INTEGER NOT NULL DEFAULT 0,
    checks_failed    INTEGER NOT NULL DEFAULT 0,
    last_check_at    TEXT,
    response_time_ms REAL,
    payload          TEXT NOT NULL
);

-- ── DC Status History (time-series) ────────────────────────────────
CREATE TABLE IF NOT EXISTS dc_status_history (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    dc_name          TEXT NOT NULL,
    health           TEXT NOT NULL,
    checks_total     INTEGER NOT NULL DEFAULT 0,
    checks_passed    INTEGER NOT NULL DEFAULT 0,
    checks_failed    INTEGER NOT NULL DEFAULT 0,
    recorded_at      TEXT NOT NULL,
    response_time_ms REAL,
    payload          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_history_dc_ts ON dc_status_history (dc_name, recorded_at DESC);

-- ── Probes ─────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS probes (
    probe_id    TEXT PRIMARY KEY,
    hostname    TEXT NOT NULL,
    region      TEXT NOT NULL DEFAULT '',
    dc_name     TEXT NOT NULL DEFAULT '',
    probe_type  TEXT NOT NULL DEFAULT 'ssh',
    status      TEXT NOT NULL DEFAULT 'active',
    last_seen_at TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    payload     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_probes_dc ON probes (dc_name);

CREATE TABLE IF NOT EXISTS probe_settings (
    key         TEXT PRIMARY KEY,
    payload     TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

-- ── Check Definitions ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS check_defs (
    check_id    TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    category    TEXT NOT NULL DEFAULT 'general',
    enabled     INTEGER NOT NULL DEFAULT 1,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    payload     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_checkdefs_cat ON check_defs (category);

-- ── Check Templates ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS check_templates (
    template_id TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    payload     TEXT NOT NULL
);

-- ── DC Verification Schedules ───────────────────────────────────────
CREATE TABLE IF NOT EXISTS dc_schedules (
    dc_name          TEXT PRIMARY KEY,
    schedule_enabled INTEGER NOT NULL DEFAULT 0,
    interval_seconds INTEGER NOT NULL DEFAULT 300,
    next_run_at      TEXT,
    last_run_at      TEXT,
    last_run_id      TEXT,
    last_run_status  TEXT,
    status           TEXT NOT NULL DEFAULT 'idle',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    payload          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sched_enabled ON dc_schedules (schedule_enabled);
CREATE INDEX IF NOT EXISTS idx_sched_next    ON dc_schedules (next_run_at);

-- ── Probe Latency (time-series, one row per subcheck measurement) ───
CREATE TABLE IF NOT EXISTS probe_latency (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    probe_host  TEXT NOT NULL,
    dc_name     TEXT NOT NULL,
    role        TEXT NOT NULL DEFAULT '',
    feature     TEXT NOT NULL DEFAULT '',
    anycast_vip TEXT NOT NULL DEFAULT '',
    query       TEXT NOT NULL DEFAULT '',
    latency_ms  REAL NOT NULL,
    status      TEXT NOT NULL DEFAULT 'success',
    run_id      TEXT,
    measured_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pl_probe_dc ON probe_latency (probe_host, dc_name);
CREATE INDEX IF NOT EXISTS idx_pl_measured ON probe_latency (measured_at DESC);
CREATE INDEX IF NOT EXISTS idx_pl_query    ON probe_latency (query);
CREATE INDEX IF NOT EXISTS idx_pl_run      ON probe_latency (run_id);

-- ── Infoblox Grid snapshots ──────────────────────────────────────────
CREATE TABLE IF NOT EXISTS grid_snapshots (
    snapshot_id     TEXT PRIMARY KEY,
    collected_at    TEXT NOT NULL,
    source_version  TEXT NOT NULL DEFAULT '',
    payload         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grid_snapshots_ts ON grid_snapshots (collected_at DESC);

CREATE TABLE IF NOT EXISTS grid_members (
    snapshot_id  TEXT NOT NULL,
    member_ref   TEXT NOT NULL,
    hostname     TEXT NOT NULL DEFAULT '',
    ipv4         TEXT NOT NULL DEFAULT '',
    ipv6         TEXT NOT NULL DEFAULT '',
    mgmt_ipv4    TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT '',
    role         TEXT NOT NULL DEFAULT '',
    platform     TEXT NOT NULL DEFAULT '',
    version      TEXT NOT NULL DEFAULT '',
    dc           TEXT NOT NULL DEFAULT '',
    payload      TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, member_ref)
);
CREATE INDEX IF NOT EXISTS idx_grid_members_dc ON grid_members (snapshot_id, dc);
CREATE INDEX IF NOT EXISTS idx_grid_members_host ON grid_members (snapshot_id, hostname);

CREATE TABLE IF NOT EXISTS grid_licenses (
    snapshot_id   TEXT NOT NULL,
    member_ref    TEXT NOT NULL,
    license_type  TEXT NOT NULL,
    type_detail   TEXT NOT NULL DEFAULT '',
    expiration    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_grid_licenses_snap ON grid_licenses (snapshot_id, member_ref);
CREATE INDEX IF NOT EXISTS idx_grid_licenses_type ON grid_licenses (snapshot_id, license_type);

CREATE TABLE IF NOT EXISTS grid_nsgroups (
    snapshot_id    TEXT NOT NULL,
    group_name     TEXT NOT NULL,
    member_ref     TEXT NOT NULL,
    group_type     TEXT NOT NULL DEFAULT 'authoritative',
    member_type    TEXT NOT NULL DEFAULT '',
    stealth        INTEGER NOT NULL DEFAULT 0,
    lead           INTEGER NOT NULL DEFAULT 0,
    tsig_key_name  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (snapshot_id, group_name, member_ref)
);
CREATE INDEX IF NOT EXISTS idx_grid_nsgroups_member ON grid_nsgroups (snapshot_id, member_ref);

CREATE TABLE IF NOT EXISTS grid_zones (
    snapshot_id  TEXT NOT NULL,
    zone_fqdn    TEXT NOT NULL,
    zone_kind    TEXT NOT NULL DEFAULT '',
    view_name    TEXT NOT NULL DEFAULT '',
    ns_mode      TEXT NOT NULL DEFAULT 'none',
    ns_group     TEXT NOT NULL DEFAULT '',
    payload      TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, zone_fqdn, view_name)
);
CREATE INDEX IF NOT EXISTS idx_grid_zones_kind ON grid_zones (snapshot_id, zone_kind);

CREATE TABLE IF NOT EXISTS grid_license_summary (
    snapshot_id   TEXT NOT NULL,
    license_type  TEXT NOT NULL,
    member_count  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (snapshot_id, license_type)
);

CREATE TABLE IF NOT EXISTS grid_zone_summary (
    snapshot_id  TEXT NOT NULL,
    zone_kind    TEXT NOT NULL,
    zone_count   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (snapshot_id, zone_kind)
);

-- ── Site settings (admin-configurable globals) ──────────────────────
CREATE TABLE IF NOT EXISTS site_settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- ── Backup management ───────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS backup_config (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    enabled         INTEGER NOT NULL DEFAULT 1,
    interval_hours  INTEGER NOT NULL DEFAULT 24,
    -- Backups are full copies; 30 days of daily snapshots on a multi-GB
    -- database exhausts disk, so keep a week by default.
    retention_days  INTEGER NOT NULL DEFAULT 7,
    next_backup_at  TEXT
);

CREATE TABLE IF NOT EXISTS backup_records (
    backup_id   TEXT PRIMARY KEY,
    filename    TEXT NOT NULL,
    file_size   INTEGER NOT NULL DEFAULT 0,
    kind        TEXT NOT NULL DEFAULT 'scheduled',
    created_at  TEXT NOT NULL,
    notes       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_backup_records_created ON backup_records (created_at DESC);
"""


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Runs
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteRunStore(RunStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def save(self, record: RunRecord) -> str:
        payload = record.model_dump_json()
        self._conn.execute(
            "INSERT OR REPLACE INTO runs "
            "(run_id, status, dc_filter, started_at, finished_at, payload) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                record.run_id,
                record.status,
                record.dc_filter,
                record.started_at.isoformat(),
                record.finished_at.isoformat() if record.finished_at else None,
                payload,
            ),
        )
        _safe_commit(self._conn)
        return record.run_id

    def get(self, run_id: str) -> RunRecord | None:
        row = self._conn.execute("SELECT payload FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            return None
        return RunRecord.model_validate_json(row["payload"])

    def _run_where(
        self,
        dc: str | None,
        status: str | None,
    ) -> tuple[str, list[str]]:
        clauses: list[str] = []
        params: list[str] = []
        if dc:
            clauses.append("dc_filter = ?")
            params.append(dc)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where, params

    def list_runs(
        self,
        *,
        dc: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[RunRecord]:
        where, params = self._run_where(dc, status)
        rows = self._conn.execute(
            f"SELECT payload FROM runs {where} ORDER BY started_at DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return [RunRecord.model_validate_json(r["payload"]) for r in rows]

    def count_runs(
        self,
        *,
        dc: str | None = None,
        status: str | None = None,
    ) -> int:
        where, params = self._run_where(dc, status)
        row = self._conn.execute(
            f"SELECT COUNT(*) AS cnt FROM runs {where}",
            params,
        ).fetchone()
        return int(row["cnt"]) if row else 0

    def previous(self, run_id: str) -> RunRecord | None:
        current = self.get(run_id)
        if current is None:
            return None
        clauses = ["started_at < ?"]
        params: list[str | int] = [current.started_at.isoformat()]
        if current.dc_filter:
            clauses.append("dc_filter = ?")
            params.append(current.dc_filter)
        params.append(1)
        row = self._conn.execute(
            f"SELECT payload FROM runs WHERE {' AND '.join(clauses)} ORDER BY started_at DESC LIMIT ?",
            params,
        ).fetchone()
        return RunRecord.model_validate_json(row["payload"]) if row else None

    def delete(self, run_id: str) -> bool:
        cur = self._conn.execute("DELETE FROM runs WHERE run_id = ?", (run_id,))
        _safe_commit(self._conn)
        return cur.rowcount > 0

    def prune(self, *, keep: int = 100) -> int:
        cur = self._conn.execute(
            "DELETE FROM runs WHERE run_id NOT IN (SELECT run_id FROM runs ORDER BY started_at DESC LIMIT ?)",
            (keep,),
        )
        _safe_commit(self._conn)
        return cur.rowcount

    def count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS c FROM runs").fetchone()
        return row["c"]


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: DC Configs
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteDCStore(DCStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def save_dc(self, record: DCConfigRecord) -> str:
        payload = record.model_dump_json()
        self._conn.execute(
            "INSERT OR REPLACE INTO dc_configs "
            "(dc_id, dc_name, region, enabled, created_at, updated_at, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                record.dc_id,
                record.dc_name,
                record.region,
                int(record.enabled),
                record.created_at.isoformat(),
                record.updated_at.isoformat(),
                payload,
            ),
        )
        _safe_commit(self._conn)
        return record.dc_id

    def get_dc(self, dc_name: str) -> DCConfigRecord | None:
        row = self._conn.execute("SELECT payload FROM dc_configs WHERE dc_name = ?", (dc_name,)).fetchone()
        if row is None:
            return None
        return DCConfigRecord.model_validate_json(row["payload"])

    def get_dc_by_id(self, dc_id: str) -> DCConfigRecord | None:
        row = self._conn.execute("SELECT payload FROM dc_configs WHERE dc_id = ?", (dc_id,)).fetchone()
        if row is None:
            return None
        return DCConfigRecord.model_validate_json(row["payload"])

    def list_dcs(self, *, enabled_only: bool = True) -> list[DCConfigRecord]:
        if enabled_only:
            rows = self._conn.execute("SELECT payload FROM dc_configs WHERE enabled = 1 ORDER BY dc_name").fetchall()
        else:
            rows = self._conn.execute("SELECT payload FROM dc_configs ORDER BY dc_name").fetchall()
        return [DCConfigRecord.model_validate_json(r["payload"]) for r in rows]

    def delete_dc(self, dc_name: str) -> bool:
        cur = self._conn.execute("DELETE FROM dc_configs WHERE dc_name = ?", (dc_name,))
        _safe_commit(self._conn)
        return cur.rowcount > 0

    def count_dcs(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS c FROM dc_configs").fetchone()
        return row["c"]


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Users
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteUserStore(UserStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def _to_record(self, row: sqlite3.Row) -> UserRecord:
        record = UserRecord.model_validate_json(row["payload"])
        record.password_hash = row["password_hash"]
        return record

    def save_user(self, record: UserRecord) -> str:
        payload = record.model_dump_json()
        self._conn.execute(
            "INSERT OR REPLACE INTO users "
            "(user_id, username, email, display_name, role, password_hash, "
            " active, created_at, updated_at, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.user_id,
                record.username,
                record.email,
                record.display_name,
                record.role.value,
                record.password_hash,
                int(record.active),
                record.created_at.isoformat(),
                record.updated_at.isoformat(),
                payload,
            ),
        )
        _safe_commit(self._conn)
        return record.user_id

    def get_user(self, user_id: str) -> UserRecord | None:
        row = self._conn.execute(
            "SELECT payload, password_hash FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            return None
        return self._to_record(row)

    def get_user_by_email(self, email: str) -> UserRecord | None:
        row = self._conn.execute(
            "SELECT payload, password_hash FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if row is None:
            return None
        return self._to_record(row)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        row = self._conn.execute(
            "SELECT payload, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if row is None:
            return None
        return self._to_record(row)

    def list_users(self, *, active_only: bool = True, limit: int = 100) -> list[UserRecord]:
        if active_only:
            rows = self._conn.execute(
                "SELECT payload, password_hash FROM users WHERE active = 1 ORDER BY email LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT payload, password_hash FROM users ORDER BY email LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._to_record(r) for r in rows]

    def delete_user(self, user_id: str) -> bool:
        cur = self._conn.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
        _safe_commit(self._conn)
        return cur.rowcount > 0

    def count_users(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
        return row["c"]


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Personal API tokens
# ═══════════════════════════════════════════════════════════════════════


class _SQLitePersonalTokenStore(PersonalTokenStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    @staticmethod
    def _dt(value: str | None) -> datetime | None:
        return datetime.fromisoformat(value) if value else None

    @classmethod
    def _to_record(cls, row: sqlite3.Row) -> PersonalTokenRecord:
        return PersonalTokenRecord(
            token_id=row["token_id"],
            user_id=row["user_id"],
            name=row["name"],
            token_hash=row["token_hash"],
            token_prefix=row["token_prefix"] or "",
            expires_at=datetime.fromisoformat(row["expires_at"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            last_used_at=cls._dt(row["last_used_at"]),
            revoked_at=cls._dt(row["revoked_at"]),
        )

    def save_token(self, record: PersonalTokenRecord) -> str:
        self._conn.execute(
            "INSERT INTO personal_tokens "
            "(token_id, user_id, name, token_hash, token_prefix, expires_at, "
            " created_at, last_used_at, revoked_at, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(token_id) DO UPDATE SET "
            "  name         = excluded.name, "
            "  token_hash   = excluded.token_hash, "
            "  token_prefix = excluded.token_prefix, "
            "  expires_at   = excluded.expires_at, "
            "  last_used_at = excluded.last_used_at, "
            "  revoked_at   = excluded.revoked_at, "
            "  payload      = excluded.payload",
            (
                record.token_id,
                record.user_id,
                record.name,
                record.token_hash,
                record.token_prefix,
                record.expires_at.isoformat(),
                record.created_at.isoformat(),
                record.last_used_at.isoformat() if record.last_used_at else None,
                record.revoked_at.isoformat() if record.revoked_at else None,
                record.model_dump_json(),
            ),
        )
        _safe_commit(self._conn)
        return record.token_id

    def get_token(self, token_id: str) -> PersonalTokenRecord | None:
        row = self._conn.execute(
            "SELECT token_id, user_id, name, token_hash, token_prefix, expires_at, "
            "created_at, last_used_at, revoked_at FROM personal_tokens WHERE token_id = ?",
            (token_id,),
        ).fetchone()
        return self._to_record(row) if row else None

    def list_tokens_for_user(self, user_id: str) -> list[PersonalTokenRecord]:
        rows = self._conn.execute(
            "SELECT token_id, user_id, name, token_hash, token_prefix, expires_at, "
            "created_at, last_used_at, revoked_at FROM personal_tokens "
            "WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()
        return [self._to_record(r) for r in rows]

    def revoke_token(self, token_id: str, user_id: str, *, revoked_at: datetime) -> bool:
        cur = self._conn.execute(
            "UPDATE personal_tokens SET revoked_at = ? WHERE token_id = ? AND user_id = ? AND revoked_at IS NULL",
            (revoked_at.isoformat(), token_id, user_id),
        )
        _safe_commit(self._conn)
        return cur.rowcount > 0

    def delete_tokens_for_user(self, user_id: str) -> int:
        cur = self._conn.execute("DELETE FROM personal_tokens WHERE user_id = ?", (user_id,))
        _safe_commit(self._conn)
        return cur.rowcount


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Secrets (encrypted at rest)
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteSecretStore(SecretStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    @staticmethod
    def _to_record(row: sqlite3.Row) -> SecretRecord:
        keys = row.keys()
        return SecretRecord(
            name=row["name"],
            encrypted_blob=bytes(row["encrypted_blob"]),
            secret_type=(row["secret_type"] if "secret_type" in keys else "password") or "password",
            source=row["source"] or "db",
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            created_by=row["created_by"] or "",
        )

    def save_secret(self, record: SecretRecord) -> None:
        # Use INSERT … ON CONFLICT to preserve created_at on update.
        self._conn.execute(
            "INSERT INTO secrets (name, encrypted_blob, secret_type, source, created_at, updated_at, created_by) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET "
            "  encrypted_blob = excluded.encrypted_blob, "
            "  secret_type    = excluded.secret_type, "
            "  source         = excluded.source, "
            "  updated_at     = excluded.updated_at, "
            "  created_by     = excluded.created_by",
            (
                record.name,
                record.encrypted_blob,
                record.secret_type,
                record.source,
                record.created_at.isoformat(),
                record.updated_at.isoformat(),
                record.created_by,
            ),
        )
        _safe_commit(self._conn)

    def get_secret(self, name: str) -> SecretRecord | None:
        row = self._conn.execute(
            "SELECT name, encrypted_blob, secret_type, source, created_at, updated_at, created_by "
            "FROM secrets WHERE name = ?",
            (name,),
        ).fetchone()
        if row is None:
            return None
        return self._to_record(row)

    def list_secrets(self) -> list[SecretRecord]:
        rows = self._conn.execute(
            "SELECT name, encrypted_blob, secret_type, source, created_at, updated_at, created_by "
            "FROM secrets ORDER BY name"
        ).fetchall()
        return [self._to_record(r) for r in rows]

    def list_secret_names(self) -> list[str]:
        rows = self._conn.execute("SELECT name FROM secrets ORDER BY name").fetchall()
        return [r["name"] for r in rows]

    def delete_secret(self, name: str) -> bool:
        cur = self._conn.execute("DELETE FROM secrets WHERE name = ?", (name,))
        _safe_commit(self._conn)
        return cur.rowcount > 0


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Roles (per-module RBAC)
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteRoleStore(RoleStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    @staticmethod
    def _to_record(row: sqlite3.Row) -> AccessRole:
        return AccessRole.model_validate_json(row["payload"])

    def save_role(self, record: AccessRole) -> str:
        self._conn.execute(
            "INSERT INTO roles "
            "(role_id, name, description, permissions, sso_groups, builtin, "
            " created_at, updated_at, created_by, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(role_id) DO UPDATE SET "
            "  name        = excluded.name, "
            "  description = excluded.description, "
            "  permissions = excluded.permissions, "
            "  sso_groups  = excluded.sso_groups, "
            "  builtin     = excluded.builtin, "
            "  updated_at  = excluded.updated_at, "
            "  payload     = excluded.payload",
            (
                record.role_id,
                record.name,
                record.description,
                json.dumps({m.value: lvl.value for m, lvl in record.permissions.items()}),
                json.dumps(record.sso_groups),
                int(record.builtin),
                record.created_at.isoformat(),
                record.updated_at.isoformat(),
                record.created_by,
                record.model_dump_json(),
            ),
        )
        _safe_commit(self._conn)
        return record.role_id

    def get_role(self, role_id: str) -> AccessRole | None:
        row = self._conn.execute(
            "SELECT payload FROM roles WHERE role_id = ?",
            (role_id,),
        ).fetchone()
        return None if row is None else self._to_record(row)

    def get_role_by_name(self, name: str) -> AccessRole | None:
        row = self._conn.execute(
            "SELECT payload FROM roles WHERE name = ?",
            (name,),
        ).fetchone()
        return None if row is None else self._to_record(row)

    def list_roles(self) -> list[AccessRole]:
        rows = self._conn.execute(
            "SELECT payload FROM roles ORDER BY name",
        ).fetchall()
        return [self._to_record(r) for r in rows]

    def delete_role(self, role_id: str) -> bool:
        cur = self._conn.execute("DELETE FROM roles WHERE role_id = ?", (role_id,))
        _safe_commit(self._conn)
        return cur.rowcount > 0


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: DC Status
# ═══════════════════════════════════════════════════════════════════════

#: History rows deleted per transaction; other connections get the write lock between batches.
_PRUNE_BATCH = 500

#: The DC names in the history, one index seek per DC instead of a pass over the table.
_HISTORY_DC_NAMES = (
    "WITH RECURSIVE dc(name) AS ("
    " SELECT min(dc_name) FROM dc_status_history"
    " UNION ALL"
    " SELECT (SELECT min(dc_name) FROM dc_status_history WHERE dc_name > dc.name)"
    " FROM dc WHERE dc.name IS NOT NULL"
    ") SELECT name FROM dc WHERE name IS NOT NULL"
)


class _SQLiteStatusStore(StatusStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def upsert_status(self, record: DCStatusRecord) -> None:
        payload = record.model_dump_json()
        self._conn.execute(
            "INSERT OR REPLACE INTO dc_status "
            "(dc_name, health, checks_total, checks_passed, checks_failed, "
            " last_check_at, response_time_ms, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.dc_name,
                record.health.value,
                record.checks_total,
                record.checks_passed,
                record.checks_failed,
                record.last_check_at.isoformat() if record.last_check_at else None,
                record.response_time_ms,
                payload,
            ),
        )
        _safe_commit(self._conn)

    def get_status(self, dc_name: str) -> DCStatusRecord | None:
        row = self._conn.execute("SELECT payload FROM dc_status WHERE dc_name = ?", (dc_name,)).fetchone()
        if row is None:
            return None
        return DCStatusRecord.model_validate_json(row["payload"])

    def list_status(self) -> list[DCStatusRecord]:
        rows = self._conn.execute("SELECT payload FROM dc_status ORDER BY dc_name").fetchall()
        return [DCStatusRecord.model_validate_json(r["payload"]) for r in rows]

    def delete_status(self, dc_name: str) -> bool:
        cur = self._conn.execute("DELETE FROM dc_status WHERE dc_name = ?", (dc_name,))
        _safe_commit(self._conn)
        return cur.rowcount > 0

    def save_history(self, record: DCStatusRecord) -> None:
        payload = record.model_dump_json()
        recorded_at = record.last_check_at or datetime.now(UTC)
        self._conn.execute(
            "INSERT INTO dc_status_history "
            "(dc_name, health, checks_total, checks_passed, checks_failed, "
            " recorded_at, response_time_ms, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.dc_name,
                record.health.value,
                record.checks_total,
                record.checks_passed,
                record.checks_failed,
                recorded_at.isoformat(),
                record.response_time_ms,
                payload,
            ),
        )
        _safe_commit(self._conn)

    def query_history(
        self,
        dc_name: str,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 500,
    ) -> list[DCStatusRecord]:
        clauses = ["dc_name = ?"]
        params: list[str | int] = [dc_name]
        if since:
            clauses.append("recorded_at >= ?")
            params.append(since.isoformat())
        if until:
            clauses.append("recorded_at <= ?")
            params.append(until.isoformat())
        where = " AND ".join(clauses)
        params.append(limit)
        rows = self._conn.execute(
            f"SELECT payload FROM dc_status_history WHERE {where} ORDER BY recorded_at DESC LIMIT ?",
            params,
        ).fetchall()
        return [DCStatusRecord.model_validate_json(r["payload"]) for r in rows]

    def prune_history(self, *, retention_days: int = 90) -> int:
        """Delete expired rows DC by DC, in short transactions.

        The table's only index leads with dc_name: ``recorded_at < ?`` on its own
        scans every row while holding the write lock.
        """
        from datetime import timedelta

        cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).isoformat()
        deleted = 0
        for (dc_name,) in self._conn.execute(_HISTORY_DC_NAMES).fetchall():
            while True:
                cur = self._conn.execute(
                    "DELETE FROM dc_status_history WHERE id IN (SELECT id FROM dc_status_history "
                    "WHERE dc_name = ? AND recorded_at < ? LIMIT ?)",
                    (dc_name, cutoff, _PRUNE_BATCH),
                )
                _safe_commit(self._conn)
                deleted += cur.rowcount
                if cur.rowcount < _PRUNE_BATCH:
                    break
        return deleted


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Probes
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteProbeStore(ProbeStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def save_probe(self, record: ProbeRecord) -> str:
        payload = record.model_dump_json()
        self._conn.execute(
            "INSERT OR REPLACE INTO probes "
            "(probe_id, hostname, region, dc_name, probe_type, status, "
            " last_seen_at, created_at, updated_at, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.probe_id,
                record.hostname,
                record.region,
                record.dc_name,
                record.probe_type,
                record.status,
                record.last_seen_at.isoformat() if record.last_seen_at else None,
                record.created_at.isoformat(),
                record.updated_at.isoformat(),
                payload,
            ),
        )
        _safe_commit(self._conn)
        return record.probe_id

    def get_probe(self, probe_id: str) -> ProbeRecord | None:
        row = self._conn.execute("SELECT payload FROM probes WHERE probe_id = ?", (probe_id,)).fetchone()
        if row is None:
            return None
        return ProbeRecord.model_validate_json(row["payload"])

    def list_probes(self, *, dc_name: str | None = None) -> list[ProbeRecord]:
        if dc_name:
            rows = self._conn.execute(
                "SELECT payload FROM probes WHERE dc_name = ? ORDER BY hostname",
                (dc_name,),
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT payload FROM probes ORDER BY hostname").fetchall()
        return [ProbeRecord.model_validate_json(r["payload"]) for r in rows]

    def delete_probe(self, probe_id: str) -> bool:
        cur = self._conn.execute("DELETE FROM probes WHERE probe_id = ?", (probe_id,))
        _safe_commit(self._conn)
        return cur.rowcount > 0

    def count_probes(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS c FROM probes").fetchone()
        return row["c"]

    def get_setting(self, key: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT payload FROM probe_settings WHERE key = ?",
            (key,),
        ).fetchone()
        return json.loads(row["payload"]) if row else None

    def save_setting(self, key: str, value: dict[str, Any]) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO probe_settings (key, payload, updated_at) VALUES (?, ?, ?)",
            (key, json.dumps(value), datetime.now(UTC).isoformat()),
        )
        _safe_commit(self._conn)


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Check Definitions
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteCheckDefStore(CheckDefStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def save_check_def(self, record: CheckDefRecord) -> str:
        payload = record.model_dump_json()
        self._conn.execute(
            "INSERT OR REPLACE INTO check_defs "
            "(check_id, name, category, enabled, description, "
            " created_at, updated_at, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.check_id,
                record.name,
                record.category,
                int(record.enabled),
                record.description,
                record.created_at.isoformat(),
                record.updated_at.isoformat(),
                payload,
            ),
        )
        _safe_commit(self._conn)
        return record.check_id

    def get_check_def(self, check_id: str) -> CheckDefRecord | None:
        row = self._conn.execute("SELECT payload FROM check_defs WHERE check_id = ?", (check_id,)).fetchone()
        if row is None:
            return None
        return CheckDefRecord.model_validate_json(row["payload"])

    def list_check_defs(self, *, enabled_only: bool = False) -> list[CheckDefRecord]:
        if enabled_only:
            rows = self._conn.execute(
                "SELECT payload FROM check_defs WHERE enabled = 1 ORDER BY category, name"
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT payload FROM check_defs ORDER BY category, name").fetchall()
        return [CheckDefRecord.model_validate_json(r["payload"]) for r in rows]

    def delete_check_def(self, check_id: str) -> bool:
        cur = self._conn.execute("DELETE FROM check_defs WHERE check_id = ?", (check_id,))
        _safe_commit(self._conn)
        return cur.rowcount > 0

    def count_check_defs(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS c FROM check_defs").fetchone()
        return row["c"]


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Check Templates
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteCheckTemplateStore(CheckTemplateStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def save_template(self, record: CheckTemplateRecord) -> str:
        payload = record.model_dump_json()
        self._conn.execute(
            "INSERT OR REPLACE INTO check_templates "
            "(template_id, name, description, created_at, updated_at, payload) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                record.template_id,
                record.name,
                record.description,
                record.created_at.isoformat(),
                record.updated_at.isoformat(),
                payload,
            ),
        )
        _safe_commit(self._conn)
        return record.template_id

    def get_template(self, template_id: str) -> CheckTemplateRecord | None:
        row = self._conn.execute(
            "SELECT payload FROM check_templates WHERE template_id = ?",
            (template_id,),
        ).fetchone()
        if row is None:
            return None
        return CheckTemplateRecord.model_validate_json(row["payload"])

    def list_templates(self) -> list[CheckTemplateRecord]:
        rows = self._conn.execute("SELECT payload FROM check_templates ORDER BY name").fetchall()
        return [CheckTemplateRecord.model_validate_json(r["payload"]) for r in rows]

    def delete_template(self, template_id: str) -> bool:
        cur = self._conn.execute(
            "DELETE FROM check_templates WHERE template_id = ?",
            (template_id,),
        )
        _safe_commit(self._conn)
        return cur.rowcount > 0


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Schedules
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteScheduleStore(ScheduleStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def save_schedule(self, record: DCScheduleRecord) -> str:
        payload = record.model_dump_json()
        self._conn.execute(
            "INSERT OR REPLACE INTO dc_schedules "
            "(dc_name, schedule_enabled, interval_seconds, next_run_at, "
            " last_run_at, last_run_id, last_run_status, status, "
            " created_at, updated_at, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.dc_name,
                int(record.schedule_enabled),
                record.interval_seconds,
                record.next_run_at.isoformat() if record.next_run_at else None,
                record.last_run_at.isoformat() if record.last_run_at else None,
                record.last_run_id,
                record.last_run_status,
                record.status.value if isinstance(record.status, ScheduleStatus) else record.status,
                record.created_at.isoformat(),
                record.updated_at.isoformat(),
                payload,
            ),
        )
        _safe_commit(self._conn)
        return record.dc_name

    def get_schedule(self, dc_name: str) -> DCScheduleRecord | None:
        row = self._conn.execute("SELECT payload FROM dc_schedules WHERE dc_name = ?", (dc_name,)).fetchone()
        if row is None:
            return None
        return DCScheduleRecord.model_validate_json(row["payload"])

    def list_schedules(self, *, enabled_only: bool = False) -> list[DCScheduleRecord]:
        if enabled_only:
            rows = self._conn.execute(
                "SELECT payload FROM dc_schedules WHERE schedule_enabled = 1 ORDER BY dc_name"
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT payload FROM dc_schedules ORDER BY dc_name").fetchall()
        return [DCScheduleRecord.model_validate_json(r["payload"]) for r in rows]

    def delete_schedule(self, dc_name: str) -> bool:
        cur = self._conn.execute("DELETE FROM dc_schedules WHERE dc_name = ?", (dc_name,))
        _safe_commit(self._conn)
        return cur.rowcount > 0

    def list_due(self, now: datetime) -> list[DCScheduleRecord]:
        rows = self._conn.execute(
            "SELECT payload FROM dc_schedules "
            "WHERE (schedule_enabled = 1 OR status = 'queued') "
            "  AND status != 'running' "
            "  AND next_run_at IS NOT NULL AND next_run_at <= ? "
            "ORDER BY next_run_at",
            (now.isoformat(),),
        ).fetchall()
        return [DCScheduleRecord.model_validate_json(r["payload"]) for r in rows]

    def count_schedules(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS c FROM dc_schedules").fetchone()
        return row["c"]


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Probe Latency
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteLatencyStore(LatencyStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert(
        self,
        *,
        probe_host: str,
        dc_name: str,
        role: str = "",
        feature: str = "",
        anycast_vip: str = "",
        query: str = "",
        latency_ms: float,
        status: str = "success",
        run_id: str | None = None,
        measured_at: str,
    ) -> None:
        self._conn.execute(
            "INSERT INTO probe_latency "
            "(probe_host, dc_name, role, feature, anycast_vip, query, "
            " latency_ms, status, run_id, measured_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (probe_host, dc_name, role, feature, anycast_vip, query, latency_ms, status, run_id, measured_at),
        )
        _safe_commit(self._conn)

    def insert_batch(self, rows: list[dict]) -> int:
        if not rows:
            return 0
        self._conn.executemany(
            "INSERT INTO probe_latency "
            "(probe_host, dc_name, role, feature, anycast_vip, query, "
            " latency_ms, status, run_id, measured_at) "
            "VALUES (:probe_host, :dc_name, :role, :feature, :anycast_vip, "
            " :query, :latency_ms, :status, :run_id, :measured_at)",
            rows,
        )
        _safe_commit(self._conn)
        return len(rows)

    def latest_per_probe_dc(
        self,
        *,
        query: str | None = None,
        feature: str | None = None,
        since: str | None = None,
        exclude_vc: bool = True,
    ) -> list[dict]:
        """Aggregate latency per (probe_host, dc_name).

        Default: take latest run_id per pair, exclude queries containing
        '+vc', then return the median latency_ms and sample count.
        """
        conditions = ["1=1", "status = 'success'"]
        params: list[str] = []

        if query:
            conditions.append("query = ?")
            params.append(query)
        elif exclude_vc:
            conditions.append("query NOT LIKE '%+vc%'")

        if feature:
            conditions.append("feature = ?")
            params.append(feature)

        if since:
            conditions.append("measured_at >= ?")
            params.append(since)

        where = " AND ".join(conditions)

        sql = f"""
            WITH ranked AS (
                SELECT probe_host, dc_name, latency_ms, run_id, measured_at,
                       ROW_NUMBER() OVER (
                           PARTITION BY probe_host, dc_name
                           ORDER BY measured_at DESC
                       ) AS rn,
                       FIRST_VALUE(run_id) OVER (
                           PARTITION BY probe_host, dc_name
                           ORDER BY measured_at DESC
                       ) AS latest_run_id
                FROM probe_latency
                WHERE {where}
            ),
            latest AS (
                SELECT probe_host, dc_name, latency_ms, run_id, measured_at
                FROM ranked
                WHERE run_id = latest_run_id
            )
            SELECT probe_host, dc_name,
                   COUNT(*) AS sample_count,
                   run_id,
                   MAX(measured_at) AS measured_at
            FROM latest
            GROUP BY probe_host, dc_name
        """
        rows = self._conn.execute(sql, params).fetchall()
        results = []
        for row in rows:
            p_host = row["probe_host"]
            d_name = row["dc_name"]
            r_id = row["run_id"]
            median_sql = f"""
                WITH vals AS (
                    SELECT latency_ms
                    FROM probe_latency
                    WHERE probe_host = ? AND dc_name = ? AND run_id = ?
                      AND {where}
                    ORDER BY latency_ms
                )
                SELECT AVG(latency_ms) AS median_ms, COUNT(*) AS cnt
                FROM (
                    SELECT latency_ms, ROW_NUMBER() OVER (ORDER BY latency_ms) AS rn,
                           COUNT(*) OVER () AS total
                    FROM vals
                )
                WHERE rn IN ((total + 1) / 2, (total + 2) / 2)
            """
            m_row = self._conn.execute(median_sql, [p_host, d_name, r_id] + params).fetchone()
            results.append(
                {
                    "probe_host": p_host,
                    "dc_name": d_name,
                    "latency_ms": round(m_row["median_ms"], 1) if m_row["median_ms"] is not None else None,
                    "method": "exact" if query else "median",
                    "sample_count": row["sample_count"],
                    "measured_at": row["measured_at"],
                    "run_id": r_id,
                }
            )
        return results

    def available_queries(self, *, feature: str | None = None) -> list[str]:
        if feature:
            rows = self._conn.execute(
                "SELECT DISTINCT query FROM probe_latency WHERE query != '' AND feature = ? ORDER BY query",
                (feature,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT DISTINCT query FROM probe_latency WHERE query != '' ORDER BY query"
            ).fetchall()
        return [r["query"] for r in rows]

    def available_queries_for_run(self, run_id: str) -> list[str]:
        """Check if a specific run_id already has rows in probe_latency."""
        rows = self._conn.execute(
            "SELECT DISTINCT query FROM probe_latency WHERE run_id = ? LIMIT 1",
            (run_id,),
        ).fetchall()
        return [r["query"] for r in rows]

    def clear_all(self) -> int:
        """Delete every row from probe_latency."""
        cur = self._conn.execute("DELETE FROM probe_latency")
        _safe_commit(self._conn)
        return cur.rowcount

    def prune(self, *, retention_days: int = 90) -> int:
        from datetime import datetime as dt
        from datetime import timedelta

        cutoff = (dt.now(UTC) - timedelta(days=retention_days)).isoformat()
        cur = self._conn.execute("DELETE FROM probe_latency WHERE measured_at < ?", (cutoff,))
        _safe_commit(self._conn)
        return cur.rowcount


# ═══════════════════════════════════════════════════════════════════════
# Sub-store: Infoblox Grid
# ═══════════════════════════════════════════════════════════════════════


class _SQLiteGridStore(GridStoreBase):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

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
        self._conn.execute("BEGIN")
        try:
            self._conn.execute(
                "INSERT OR REPLACE INTO grid_snapshots "
                "(snapshot_id, collected_at, source_version, payload) VALUES (?, ?, ?, ?)",
                (
                    snapshot.snapshot_id,
                    snapshot.collected_at.isoformat(),
                    snapshot.source_version,
                    snapshot.model_dump_json(),
                ),
            )

            self._conn.execute("DELETE FROM grid_members WHERE snapshot_id = ?", (snapshot.snapshot_id,))
            self._conn.execute("DELETE FROM grid_licenses WHERE snapshot_id = ?", (snapshot.snapshot_id,))
            self._conn.execute("DELETE FROM grid_nsgroups WHERE snapshot_id = ?", (snapshot.snapshot_id,))
            self._conn.execute("DELETE FROM grid_zones WHERE snapshot_id = ?", (snapshot.snapshot_id,))
            self._conn.execute("DELETE FROM grid_license_summary WHERE snapshot_id = ?", (snapshot.snapshot_id,))
            self._conn.execute("DELETE FROM grid_zone_summary WHERE snapshot_id = ?", (snapshot.snapshot_id,))

            if members:
                self._conn.executemany(
                    "INSERT INTO grid_members "
                    "(snapshot_id, member_ref, hostname, ipv4, ipv6, mgmt_ipv4, status, role, platform, version, dc, payload) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            m.snapshot_id,
                            m.member_ref,
                            m.hostname,
                            m.ipv4,
                            m.ipv6,
                            m.mgmt_ipv4,
                            m.status,
                            m.role,
                            m.platform,
                            m.version,
                            m.dc,
                            m.model_dump_json(),
                        )
                        for m in members
                    ],
                )

            if licenses:
                self._conn.executemany(
                    "INSERT INTO grid_licenses (snapshot_id, member_ref, license_type, type_detail, expiration) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [(r.snapshot_id, r.member_ref, r.license_type, r.type_detail, r.expiration) for r in licenses],
                )

            if nsgroups:
                self._conn.executemany(
                    "INSERT OR IGNORE INTO grid_nsgroups "
                    "(snapshot_id, group_name, member_ref, group_type, member_type, stealth, lead, tsig_key_name) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            r.snapshot_id,
                            r.group_name,
                            r.member_ref,
                            r.group_type,
                            r.member_type,
                            int(r.stealth),
                            int(r.lead),
                            r.tsig_key_name,
                        )
                        for r in nsgroups
                    ],
                )

            if zones:
                self._conn.executemany(
                    "INSERT INTO grid_zones (snapshot_id, zone_fqdn, zone_kind, view_name, ns_mode, ns_group, payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            z.snapshot_id,
                            z.zone_fqdn,
                            z.zone_kind,
                            z.view_name,
                            z.ns_mode,
                            z.ns_group,
                            z.model_dump_json(),
                        )
                        for z in zones
                    ],
                )

            if license_summary:
                self._conn.executemany(
                    "INSERT INTO grid_license_summary (snapshot_id, license_type, member_count) VALUES (?, ?, ?)",
                    [(r.snapshot_id, r.license_type, r.member_count) for r in license_summary],
                )

            if zone_summary:
                self._conn.executemany(
                    "INSERT INTO grid_zone_summary (snapshot_id, zone_kind, zone_count) VALUES (?, ?, ?)",
                    [(r.snapshot_id, r.zone_kind, r.zone_count) for r in zone_summary],
                )

            _safe_commit(self._conn)
            return snapshot.snapshot_id
        except Exception:
            self._conn.rollback()
            raise

    def latest_snapshot(self) -> GridSnapshotRecord | None:
        row = self._conn.execute("SELECT payload FROM grid_snapshots ORDER BY collected_at DESC LIMIT 1").fetchone()
        if row is None:
            return None
        return GridSnapshotRecord.model_validate_json(row["payload"])

    def get_snapshot(self, snapshot_id: str) -> GridSnapshotRecord | None:
        row = self._conn.execute(
            "SELECT payload FROM grid_snapshots WHERE snapshot_id = ? LIMIT 1",
            (snapshot_id,),
        ).fetchone()
        if row is None:
            return None
        return GridSnapshotRecord.model_validate_json(row["payload"])

    def list_snapshots(self, *, limit: int = 50) -> list[GridSnapshotRecord]:
        rows = self._conn.execute(
            "SELECT payload FROM grid_snapshots ORDER BY collected_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [GridSnapshotRecord.model_validate_json(r["payload"]) for r in rows]

    def license_summary(self, *, snapshot_id: str | None = None) -> list[GridLicenseSummaryRecord]:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id
        rows = self._conn.execute(
            "SELECT snapshot_id, license_type, member_count "
            "FROM grid_license_summary WHERE snapshot_id = ? ORDER BY member_count DESC, license_type ASC",
            (snapshot_id,),
        ).fetchall()
        return [
            GridLicenseSummaryRecord(
                snapshot_id=r["snapshot_id"],
                license_type=r["license_type"],
                member_count=int(r["member_count"]),
            )
            for r in rows
        ]

    def zone_summary(self, *, snapshot_id: str | None = None) -> list[GridZoneSummaryRecord]:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id
        rows = self._conn.execute(
            "SELECT snapshot_id, zone_kind, zone_count "
            "FROM grid_zone_summary WHERE snapshot_id = ? ORDER BY zone_count DESC, zone_kind ASC",
            (snapshot_id,),
        ).fetchall()
        return [
            GridZoneSummaryRecord(
                snapshot_id=r["snapshot_id"],
                zone_kind=r["zone_kind"],
                zone_count=int(r["zone_count"]),
            )
            for r in rows
        ]

    def nsgroup_summary(self, *, snapshot_id: str | None = None) -> list[GridNsGroupSummaryRecord]:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id
        rows = self._conn.execute(
            "SELECT snapshot_id, group_name, MAX(group_type) AS group_type, "
            "SUM(CASE WHEN member_ref != '' THEN 1 ELSE 0 END) AS member_count "
            "FROM grid_nsgroups WHERE snapshot_id = ? "
            "GROUP BY snapshot_id, group_name "
            "ORDER BY member_count DESC, group_name ASC",
            (snapshot_id,),
        ).fetchall()
        return [
            GridNsGroupSummaryRecord(
                snapshot_id=r["snapshot_id"],
                group_name=r["group_name"],
                member_count=int(r["member_count"]),
                group_type=str(r["group_type"] or ""),
            )
            for r in rows
        ]

    def zone_view_summary(self, *, snapshot_id: str | None = None) -> list[GridZoneViewSummaryRecord]:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id
        rows = self._conn.execute(
            "SELECT snapshot_id, COALESCE(NULLIF(view_name,''),'default') AS view_name, COUNT(*) AS zone_count "
            "FROM grid_zones WHERE snapshot_id = ? "
            "GROUP BY snapshot_id, view_name "
            "ORDER BY zone_count DESC, view_name ASC",
            (snapshot_id,),
        ).fetchall()
        return [
            GridZoneViewSummaryRecord(
                snapshot_id=r["snapshot_id"],
                view_name=str(r["view_name"]),
                zone_count=int(r["zone_count"]),
            )
            for r in rows
        ]

    def _resolve_member_ref(
        self,
        *,
        snapshot_id: str,
        member_ref: str | None,
        hostname: str | None,
    ) -> str | None:
        if member_ref:
            return member_ref
        if not hostname:
            return None
        row = self._conn.execute(
            "SELECT member_ref FROM grid_members WHERE snapshot_id = ? AND hostname = ? LIMIT 1",
            (snapshot_id, hostname),
        ).fetchone()
        if row is None:
            return None
        return str(row["member_ref"])

    def groups_for_member(
        self,
        *,
        member_ref: str | None = None,
        hostname: str | None = None,
        snapshot_id: str | None = None,
    ) -> list[str]:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id

        # NS Groups store member_ref as hostname (from nsgroup member structs),
        # while grid_members stores the WAPI _ref. Match by both.
        candidates: set[str] = set()
        if member_ref:
            candidates.add(member_ref)
        if hostname:
            candidates.add(hostname)
        # Also resolve hostname from member_ref
        if member_ref and not hostname:
            row = self._conn.execute(
                "SELECT hostname FROM grid_members WHERE snapshot_id = ? AND member_ref = ? LIMIT 1",
                (snapshot_id, member_ref),
            ).fetchone()
            if row and row["hostname"]:
                candidates.add(row["hostname"])

        if not candidates:
            return []
        placeholders = ",".join("?" for _ in candidates)
        rows = self._conn.execute(
            f"SELECT DISTINCT group_name FROM grid_nsgroups "
            f"WHERE snapshot_id = ? AND member_ref IN ({placeholders}) "
            "ORDER BY group_name ASC",
            [snapshot_id, *candidates],
        ).fetchall()
        return [str(r["group_name"]) for r in rows]

    def members_for_group(
        self,
        group_name: str,
        *,
        snapshot_id: str | None = None,
    ) -> list[GridNsGroupRecord]:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id
        rows = self._conn.execute(
            "SELECT snapshot_id, group_name, member_ref, group_type, "
            "member_type, stealth, lead, tsig_key_name "
            "FROM grid_nsgroups "
            "WHERE snapshot_id = ? AND group_name = ? AND member_ref != '' "
            "ORDER BY member_ref ASC",
            (snapshot_id, group_name),
        ).fetchall()
        return [
            GridNsGroupRecord(
                snapshot_id=r["snapshot_id"],
                group_name=r["group_name"],
                member_ref=r["member_ref"],
                group_type=r["group_type"] or "authoritative",
                member_type=r["member_type"] or "",
                stealth=bool(r["stealth"]),
                lead=bool(r["lead"]),
                tsig_key_name=r["tsig_key_name"] or "",
            )
            for r in rows
        ]

    def licenses_for_member(
        self,
        *,
        member_ref: str | None = None,
        hostname: str | None = None,
        snapshot_id: str | None = None,
    ) -> list[dict[str, str]]:
        """Return license dicts [{type, type_detail, expiration}, …] for a member."""
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id

        # Match by both member_ref and hostname (licenses may use either)
        candidates: set[str] = set()
        if member_ref:
            candidates.add(member_ref)
        if hostname:
            candidates.add(hostname)
        if member_ref and not hostname:
            row = self._conn.execute(
                "SELECT hostname FROM grid_members WHERE snapshot_id = ? AND member_ref = ? LIMIT 1",
                (snapshot_id, member_ref),
            ).fetchone()
            if row and row["hostname"]:
                candidates.add(row["hostname"])

        if not candidates:
            return []
        placeholders = ",".join("?" for _ in candidates)
        rows = self._conn.execute(
            f"SELECT license_type, type_detail, expiration "
            f"FROM grid_licenses WHERE snapshot_id = ? AND member_ref IN ({placeholders}) "
            "ORDER BY license_type ASC",
            [snapshot_id, *candidates],
        ).fetchall()
        return [
            {
                "type": str(r["license_type"]),
                "type_detail": str(r["type_detail"] or ""),
                "expiration": str(r["expiration"] or ""),
            }
            for r in rows
        ]

    def list_members(
        self,
        *,
        snapshot_id: str | None = None,
        dc: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[GridMemberRecord]:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id

        if dc:
            rows = self._conn.execute(
                "SELECT payload FROM grid_members "
                "WHERE snapshot_id = ? AND dc = ? "
                "ORDER BY hostname ASC LIMIT ? OFFSET ?",
                (snapshot_id, dc, limit, offset),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT payload FROM grid_members WHERE snapshot_id = ? ORDER BY hostname ASC LIMIT ? OFFSET ?",
                (snapshot_id, limit, offset),
            ).fetchall()
        return [GridMemberRecord.model_validate_json(r["payload"]) for r in rows]

    def list_zones(
        self,
        *,
        snapshot_id: str | None = None,
        zone_kind: str | None = None,
        view_name: str | None = None,
        search: str | None = None,
        ns_mode: str | None = None,
        ns_group: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[GridZoneRecord]:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id

        clauses = ["snapshot_id = ?"]
        params: list = [snapshot_id]
        if zone_kind:
            clauses.append("zone_kind = ?")
            params.append(zone_kind)
        if view_name is not None:
            clauses.append("COALESCE(NULLIF(view_name,''),'default') = ?")
            params.append(view_name)
        if search:
            clauses.append("zone_fqdn LIKE ?")
            params.append(f"%{search}%")
        if ns_mode:
            clauses.append("ns_mode = ?")
            params.append(ns_mode)
        if ns_group:
            clauses.append("ns_group = ?")
            params.append(ns_group)

        params += [limit, offset]
        sql = (
            "SELECT snapshot_id, zone_fqdn, zone_kind, view_name, ns_mode, ns_group, payload "
            f"FROM grid_zones WHERE {' AND '.join(clauses)} "
            "ORDER BY zone_fqdn ASC LIMIT ? OFFSET ?"
        )
        rows = self._conn.execute(sql, params).fetchall()
        return [
            GridZoneRecord(
                snapshot_id=r["snapshot_id"],
                zone_fqdn=r["zone_fqdn"],
                zone_kind=r["zone_kind"],
                view_name=r["view_name"] or "",
                ns_mode=r["ns_mode"] or "none",
                ns_group=r["ns_group"] or "",
                payload={},
            )
            for r in rows
        ]

    def count_zones(
        self,
        *,
        snapshot_id: str | None = None,
        zone_kind: str | None = None,
        view_name: str | None = None,
        search: str | None = None,
        ns_mode: str | None = None,
        ns_group: str | None = None,
    ) -> int:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return 0
            snapshot_id = latest.snapshot_id

        clauses = ["snapshot_id = ?"]
        params: list = [snapshot_id]
        if zone_kind:
            clauses.append("zone_kind = ?")
            params.append(zone_kind)
        if view_name is not None:
            clauses.append("COALESCE(NULLIF(view_name,''),'default') = ?")
            params.append(view_name)
        if search:
            clauses.append("zone_fqdn LIKE ?")
            params.append(f"%{search}%")
        if ns_mode:
            clauses.append("ns_mode = ?")
            params.append(ns_mode)
        if ns_group:
            clauses.append("ns_group = ?")
            params.append(ns_group)

        sql = f"SELECT COUNT(*) FROM grid_zones WHERE {' AND '.join(clauses)}"
        return int(self._conn.execute(sql, params).fetchone()[0])

    def zone_view_kind_summary(self, *, snapshot_id: str | None = None) -> list[GridZoneViewKindSummaryRecord]:
        if snapshot_id is None:
            latest = self.latest_snapshot()
            if latest is None:
                return []
            snapshot_id = latest.snapshot_id
        rows = self._conn.execute(
            "SELECT snapshot_id, "
            "COALESCE(NULLIF(view_name,''),'default') AS view_name, "
            "zone_kind, COUNT(*) AS zone_count "
            "FROM grid_zones WHERE snapshot_id = ? "
            "GROUP BY snapshot_id, view_name, zone_kind "
            "ORDER BY view_name ASC, zone_count DESC",
            (snapshot_id,),
        ).fetchall()
        return [
            GridZoneViewKindSummaryRecord(
                snapshot_id=r["snapshot_id"],
                view_name=str(r["view_name"]),
                zone_kind=str(r["zone_kind"]),
                zone_count=int(r["zone_count"]),
            )
            for r in rows
        ]

    # ── Scoped partial updates ────────────────────────────────────────

    def update_members(
        self,
        snapshot_id: str,
        *,
        members: list[GridMemberRecord],
        licenses: list,
        license_summary: list,
    ) -> None:
        self._conn.execute("BEGIN")
        try:
            self._conn.execute("DELETE FROM grid_members WHERE snapshot_id = ?", (snapshot_id,))
            self._conn.execute("DELETE FROM grid_licenses WHERE snapshot_id = ?", (snapshot_id,))
            self._conn.execute("DELETE FROM grid_license_summary WHERE snapshot_id = ?", (snapshot_id,))

            if members:
                self._conn.executemany(
                    "INSERT INTO grid_members "
                    "(snapshot_id, member_ref, hostname, ipv4, ipv6, mgmt_ipv4, status, role, platform, version, dc, payload) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            m.snapshot_id,
                            m.member_ref,
                            m.hostname,
                            m.ipv4,
                            m.ipv6,
                            m.mgmt_ipv4,
                            m.status,
                            m.role,
                            m.platform,
                            m.version,
                            m.dc,
                            m.model_dump_json(),
                        )
                        for m in members
                    ],
                )
            if licenses:
                self._conn.executemany(
                    "INSERT INTO grid_licenses (snapshot_id, member_ref, license_type, type_detail, expiration) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [(r.snapshot_id, r.member_ref, r.license_type, r.type_detail, r.expiration) for r in licenses],
                )
            if license_summary:
                self._conn.executemany(
                    "INSERT INTO grid_license_summary (snapshot_id, license_type, member_count) VALUES (?, ?, ?)",
                    [(r.snapshot_id, r.license_type, r.member_count) for r in license_summary],
                )
            _safe_commit(self._conn)
        except Exception:
            self._conn.rollback()
            raise

    def update_zones(
        self,
        snapshot_id: str,
        *,
        zones: list[GridZoneRecord],
        zone_summary: list,
    ) -> None:
        self._conn.execute("BEGIN")
        try:
            self._conn.execute("DELETE FROM grid_zones WHERE snapshot_id = ?", (snapshot_id,))
            self._conn.execute("DELETE FROM grid_zone_summary WHERE snapshot_id = ?", (snapshot_id,))

            if zones:
                self._conn.executemany(
                    "INSERT INTO grid_zones (snapshot_id, zone_fqdn, zone_kind, view_name, ns_mode, ns_group, payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            z.snapshot_id,
                            z.zone_fqdn,
                            z.zone_kind,
                            z.view_name,
                            z.ns_mode,
                            z.ns_group,
                            z.model_dump_json(),
                        )
                        for z in zones
                    ],
                )
            if zone_summary:
                self._conn.executemany(
                    "INSERT INTO grid_zone_summary (snapshot_id, zone_kind, zone_count) VALUES (?, ?, ?)",
                    [(r.snapshot_id, r.zone_kind, r.zone_count) for r in zone_summary],
                )
            _safe_commit(self._conn)
        except Exception:
            self._conn.rollback()
            raise

    def update_nsgroups(
        self,
        snapshot_id: str,
        *,
        nsgroups: list[GridNsGroupRecord],
    ) -> None:
        self._conn.execute("BEGIN")
        try:
            self._conn.execute("DELETE FROM grid_nsgroups WHERE snapshot_id = ?", (snapshot_id,))
            if nsgroups:
                self._conn.executemany(
                    "INSERT OR IGNORE INTO grid_nsgroups "
                    "(snapshot_id, group_name, member_ref, group_type, member_type, stealth, lead, tsig_key_name) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            r.snapshot_id,
                            r.group_name,
                            r.member_ref,
                            r.group_type,
                            r.member_type,
                            int(r.stealth),
                            int(r.lead),
                            r.tsig_key_name,
                        )
                        for r in nsgroups
                    ],
                )
            _safe_commit(self._conn)
        except Exception:
            self._conn.rollback()
            raise

    def update_snapshot_metadata(self, snapshot_id: str, snapshot: GridSnapshotRecord) -> None:
        self._conn.execute(
            "UPDATE grid_snapshots SET collected_at = ?, source_version = ?, payload = ? WHERE snapshot_id = ?",
            (
                snapshot.collected_at.isoformat(),
                snapshot.source_version,
                snapshot.model_dump_json(),
                snapshot_id,
            ),
        )
        _safe_commit(self._conn)

    def prune_snapshots(self, *, keep: int = 5) -> int:
        """Delete old grid snapshots beyond *keep* most recent ones."""
        old_ids = self._conn.execute(
            "SELECT snapshot_id FROM grid_snapshots ORDER BY collected_at DESC LIMIT -1 OFFSET ?",
            (keep,),
        ).fetchall()
        if not old_ids:
            return 0

        ids = [r["snapshot_id"] for r in old_ids]
        placeholders = ",".join("?" for _ in ids)
        child_tables = (
            "grid_members",
            "grid_licenses",
            "grid_nsgroups",
            "grid_zones",
            "grid_license_summary",
            "grid_zone_summary",
        )
        self._conn.execute("BEGIN")
        try:
            for table in child_tables:
                self._conn.execute(
                    f"DELETE FROM {table} WHERE snapshot_id IN ({placeholders})",
                    ids,
                )
            self._conn.execute(
                f"DELETE FROM grid_snapshots WHERE snapshot_id IN ({placeholders})",
                ids,
            )
            _safe_commit(self._conn)
        except Exception:
            self._conn.rollback()
            raise
        return len(ids)


class SQLiteStore(StoreBase):
    """SQLite implementation: all sub-stores sharing one connection.

    Usage::

        store = SQLiteStore()                    # default: ./dns_eyes.db
        store = SQLiteStore("/tmp/dns-eyes.db")  # explicit path

        store.runs.save(record)
        store.dcs.list_dcs()
        store.users.get_user_by_email("admin@example.com")
        store.close()
    """

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._path = Path(db_path) if db_path else Path(_DEFAULT_DB)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(self._path),
            isolation_level="DEFERRED",
            check_same_thread=False,
            factory=_Connection,
        )
        self._conn.row_factory = sqlite3.Row
        # WAL mode allows concurrent readers while a writer is active — critical
        # when the scheduler thread writes run records and the API thread reads
        # simultaneously; without WAL the write lock blocks all API reads.
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(f"PRAGMA journal_size_limit={_WAL_SIZE_LIMIT}")
        # Give readers up to 5 s to wait for a write lock before raising.
        self._conn.execute("PRAGMA busy_timeout=5000")
        # Keep frequently-accessed pages (runs, status) warm in cache.
        self._conn.execute("PRAGMA cache_size=-8000")  # 8 MB page cache
        self._conn.executescript(_SCHEMA_SQL)
        self._migrate(self._conn)

        self._runs = _SQLiteRunStore(self._conn)
        self._dcs = _SQLiteDCStore(self._conn)
        self._users = _SQLiteUserStore(self._conn)
        self._personal_tokens = _SQLitePersonalTokenStore(self._conn)
        self._secrets = _SQLiteSecretStore(self._conn)
        self._roles = _SQLiteRoleStore(self._conn)
        self._status = _SQLiteStatusStore(self._conn)
        self._probes = _SQLiteProbeStore(self._conn)
        self._checkdefs = _SQLiteCheckDefStore(self._conn)
        self._check_templates = _SQLiteCheckTemplateStore(self._conn)
        self._schedules = _SQLiteScheduleStore(self._conn)
        self._latency = _SQLiteLatencyStore(self._conn)
        self._grid = _SQLiteGridStore(self._conn)

    @property
    def path(self) -> Path:
        return self._path

    @staticmethod
    def _migrate(conn: sqlite3.Connection) -> None:
        """Apply incremental schema migrations for older DBs."""
        # grid_members: add mgmt_ipv4 column if missing (LAN remains in ipv4 column)
        member_cols = {r["name"] for r in conn.execute("PRAGMA table_info(grid_members)").fetchall()}
        if member_cols and "mgmt_ipv4" not in member_cols:
            conn.execute("ALTER TABLE grid_members ADD COLUMN mgmt_ipv4 TEXT NOT NULL DEFAULT ''")
            conn.commit()

        # grid_nsgroups: add group_type column if missing
        nsgroup_cols = {r["name"] for r in conn.execute("PRAGMA table_info(grid_nsgroups)").fetchall()}
        if nsgroup_cols and "group_type" not in nsgroup_cols:
            conn.execute("ALTER TABLE grid_nsgroups ADD COLUMN group_type TEXT NOT NULL DEFAULT 'authoritative'")
            conn.commit()
        if nsgroup_cols and "member_type" not in nsgroup_cols:
            conn.execute("ALTER TABLE grid_nsgroups ADD COLUMN member_type TEXT NOT NULL DEFAULT ''")
            conn.execute("ALTER TABLE grid_nsgroups ADD COLUMN stealth INTEGER NOT NULL DEFAULT 0")
            conn.execute("ALTER TABLE grid_nsgroups ADD COLUMN lead INTEGER NOT NULL DEFAULT 0")
            conn.execute("ALTER TABLE grid_nsgroups ADD COLUMN tsig_key_name TEXT NOT NULL DEFAULT ''")
            conn.commit()

        # grid_licenses: add type_detail and expiration columns if missing
        lic_cols = {r["name"] for r in conn.execute("PRAGMA table_info(grid_licenses)").fetchall()}
        if lic_cols and "type_detail" not in lic_cols:
            conn.execute("ALTER TABLE grid_licenses ADD COLUMN type_detail TEXT NOT NULL DEFAULT ''")
            conn.execute("ALTER TABLE grid_licenses ADD COLUMN expiration TEXT NOT NULL DEFAULT ''")
            conn.commit()

        # grid_zones: add ns_mode and ns_group columns if missing
        zone_cols = {r["name"] for r in conn.execute("PRAGMA table_info(grid_zones)").fetchall()}
        if zone_cols and "ns_mode" not in zone_cols:
            conn.execute("ALTER TABLE grid_zones ADD COLUMN ns_mode TEXT NOT NULL DEFAULT 'none'")
            conn.execute("ALTER TABLE grid_zones ADD COLUMN ns_group TEXT NOT NULL DEFAULT ''")
            conn.commit()
        # Ensure indexes exist (may be missing on DBs created before these were added to _SCHEMA_SQL)
        existing_zone_idx = {r[1] for r in conn.execute("PRAGMA index_list(grid_zones)").fetchall()}
        if "idx_grid_zones_ns_mode" not in existing_zone_idx:
            conn.execute("CREATE INDEX IF NOT EXISTS idx_grid_zones_ns_mode ON grid_zones (snapshot_id, ns_mode)")
        if "idx_grid_zones_ns_group" not in existing_zone_idx:
            conn.execute("CREATE INDEX IF NOT EXISTS idx_grid_zones_ns_group ON grid_zones (snapshot_id, ns_group)")
        conn.commit()

        cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "username" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN username TEXT NOT NULL DEFAULT ''")
            conn.commit()

        # ``secret_type`` distinguishes password secrets from ssh_key secrets.
        # Older DBs (created before the ssh_key type) get the column with a
        # back-compat default of 'password'.
        secret_cols = {r["name"] for r in conn.execute("PRAGMA table_info(secrets)").fetchall()}
        if "secret_type" not in secret_cols:
            conn.execute("ALTER TABLE secrets ADD COLUMN secret_type TEXT NOT NULL DEFAULT 'password'")
            conn.commit()

        existing_idx = {r[1] for r in conn.execute("PRAGMA index_list(users)").fetchall()}
        if "idx_users_username_uniq" not in existing_idx:
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_uniq ON users(username) WHERE username != ''"
            )
        if "idx_users_email_uniq" not in existing_idx:
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_uniq ON users(email) WHERE email != ''")
        conn.commit()

    @property
    def runs(self) -> _SQLiteRunStore:
        return self._runs

    @property
    def dcs(self) -> _SQLiteDCStore:
        return self._dcs

    @property
    def users(self) -> _SQLiteUserStore:
        return self._users

    @property
    def personal_tokens(self) -> _SQLitePersonalTokenStore:
        return self._personal_tokens

    @property
    def status(self) -> _SQLiteStatusStore:
        return self._status

    @property
    def probes(self) -> _SQLiteProbeStore:
        return self._probes

    @property
    def checkdefs(self) -> _SQLiteCheckDefStore:
        return self._checkdefs

    @property
    def check_templates(self) -> _SQLiteCheckTemplateStore:
        return self._check_templates

    @property
    def schedules(self) -> _SQLiteScheduleStore:
        return self._schedules

    @property
    def latency(self) -> _SQLiteLatencyStore:
        return self._latency

    @property
    def grid(self) -> _SQLiteGridStore:
        return self._grid

    @property
    def secrets(self) -> _SQLiteSecretStore:
        return self._secrets

    @property
    def roles(self) -> _SQLiteRoleStore:
        return self._roles

    # ── Site settings (global admin-configurable KV) ────────────────

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM site_settings WHERE key = ?",
            (key,),
        ).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO site_settings (key, value) VALUES (?, ?)",
            (key, value),
        )
        _safe_commit(self._conn)

    def get_all_settings(self) -> dict[str, str]:
        rows = self._conn.execute("SELECT key, value FROM site_settings").fetchall()
        return {r["key"]: r["value"] for r in rows}

    # ── Backup store ──────────────────────────────────────────────────

    class _BackupStore:
        """Lightweight backup config + record persistence, scoped to SQLiteStore."""

        def __init__(self, conn: sqlite3.Connection) -> None:
            self._conn = conn

        # ── Config ────────────────────────────────────────────────────

        def get_config(self) -> dict:
            row = self._conn.execute(
                "SELECT enabled, interval_hours, retention_days, next_backup_at FROM backup_config WHERE id = 1"
            ).fetchone()
            if row is None:
                return {
                    "enabled": True,
                    "interval_hours": 24,
                    "retention_days": 7,
                    "next_backup_at": None,
                }
            return {
                "enabled": bool(row["enabled"]),
                "interval_hours": row["interval_hours"],
                "retention_days": row["retention_days"],
                "next_backup_at": row["next_backup_at"],
            }

        def save_config(
            self,
            enabled: bool,
            interval_hours: int,
            retention_days: int,
            next_backup_at: str | None = None,
        ) -> None:
            self._conn.execute(
                """
                INSERT INTO backup_config (id, enabled, interval_hours, retention_days, next_backup_at)
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    enabled        = excluded.enabled,
                    interval_hours = excluded.interval_hours,
                    retention_days = excluded.retention_days,
                    next_backup_at = excluded.next_backup_at
                """,
                (int(enabled), interval_hours, retention_days, next_backup_at),
            )
            _safe_commit(self._conn)

        def set_next_backup_at(self, next_backup_at: str | None) -> None:
            self._conn.execute(
                "UPDATE backup_config SET next_backup_at = ? WHERE id = 1",
                (next_backup_at,),
            )
            _safe_commit(self._conn)

        # ── Records ───────────────────────────────────────────────────

        def list_records(self) -> list[dict]:
            rows = self._conn.execute(
                "SELECT backup_id, filename, file_size, kind, created_at, notes "
                "FROM backup_records ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

        def save_record(
            self,
            backup_id: str,
            filename: str,
            file_size: int,
            kind: str,
            created_at: str,
            notes: str = "",
        ) -> None:
            self._conn.execute(
                """
                INSERT INTO backup_records (backup_id, filename, file_size, kind, created_at, notes)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(backup_id) DO NOTHING
                """,
                (backup_id, filename, file_size, kind, created_at, notes),
            )
            _safe_commit(self._conn)

        def delete_record(self, backup_id: str) -> bool:
            cur = self._conn.execute("DELETE FROM backup_records WHERE backup_id = ?", (backup_id,))
            _safe_commit(self._conn)
            return cur.rowcount > 0

        def get_record(self, backup_id: str) -> dict | None:
            row = self._conn.execute(
                "SELECT backup_id, filename, file_size, kind, created_at, notes "
                "FROM backup_records WHERE backup_id = ?",
                (backup_id,),
            ).fetchone()
            return dict(row) if row else None

    @property
    def backup_store(self) -> _BackupStore:
        if not hasattr(self, "_backup_store_instance"):
            self._backup_store_instance = self._BackupStore(self._conn)
        return self._backup_store_instance

    @property
    def db_path(self) -> Path:
        return self._path

    @property
    def db_conn(self) -> sqlite3.Connection:
        """Expose the raw connection for online backup (sqlite3.Connection.backup)."""
        return self._conn

    def close(self) -> None:
        self._conn.close()


# ── Backward compatibility alias ─────────────────────────────────────


class SQLiteRunStore(RunStoreBase):
    """Standalone run store (backward-compatible convenience wrapper).

    Prefer :class:`SQLiteStore` for new code — it gives access to all
    sub-stores via ``store.runs``, ``store.dcs``, ``store.users``.
    """

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._facade = SQLiteStore(db_path)

    def save(self, record: RunRecord) -> str:
        return self._facade.runs.save(record)

    def get(self, run_id: str) -> RunRecord | None:
        return self._facade.runs.get(run_id)

    def list_runs(
        self, *, dc: str | None = None, status: str | None = None, limit: int = 50, offset: int = 0
    ) -> list[RunRecord]:
        return self._facade.runs.list_runs(dc=dc, status=status, limit=limit, offset=offset)

    def count_runs(self, *, dc: str | None = None, status: str | None = None) -> int:
        return self._facade.runs.count_runs(dc=dc, status=status)

    def previous(self, run_id: str) -> RunRecord | None:
        return self._facade.runs.previous(run_id)

    def delete(self, run_id: str) -> bool:
        return self._facade.runs.delete(run_id)

    def prune(self, *, keep: int = 100) -> int:
        return self._facade.runs.prune(keep=keep)

    def count(self) -> int:
        return self._facade.runs.count()

    @property
    def path(self) -> Path:
        return self._facade.path

    def close(self) -> None:
        self._facade.close()

    def __enter__(self) -> SQLiteRunStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
