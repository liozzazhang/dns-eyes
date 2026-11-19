"""Unified configuration for dns-eyes.

Loads ``dns-eyes.yaml`` (or falls back to legacy ``verify.yaml`` + ``ssh_profiles.yaml``).
All settings live in a single Pydantic model tree.

Example ``dns-eyes.yaml``::

    verification:
      config: config/verify.yaml
      ssh_profiles: config/ssh_profiles.yaml

    dc_root: /path/to/dc   # optional

    store:
      backend: sqlite
      sqlite:
        path: dns_eyes.db
      # postgresql:
      #   dsn: postgresql://dns_eyes@host/dbname
      # mongodb:
      #   uri: mongodb://host:27017
      #   database: dns_eyes

    report:
      output_dir: docs
      layout: ghpages        # ghpages | report
      max_per_dc: 20

    portal:
      enabled: false
      host: 0.0.0.0
      port: 8080

    notifications:
      webex:
        enabled: false
        room_id: ""
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

# ── Sub-models ────────────────────────────────────────────────────────


class VerificationPaths(BaseModel):
    """Pointers to verify.yaml / ssh_profiles.yaml."""

    config: Path = Path("config/verify.yaml")
    ssh_profiles: Path = Path("config/ssh_profiles.yaml")


class SQLiteConfig(BaseModel):
    path: Path = Path("dns_eyes.db")


class PostgreSQLConfig(BaseModel):
    dsn: str = ""


class MongoDBConfig(BaseModel):
    uri: str = ""
    database: str = "dns_eyes"


class StoreConfig(BaseModel):
    """Persistence backend — used for runs, DC configs, users, and alerts."""

    backend: Literal["sqlite", "postgresql", "mongodb"] = "sqlite"
    sqlite: SQLiteConfig = Field(default_factory=SQLiteConfig)
    postgresql: PostgreSQLConfig = Field(default_factory=PostgreSQLConfig)
    mongodb: MongoDBConfig = Field(default_factory=MongoDBConfig)
    # Optional override for SQLite backup files.  When unset, backups live in
    # ``<sqlite-db-dir>/backups/`` (legacy layout).
    backup_dir: Path | None = None


class ReportConfig(BaseModel):
    """Static report generation (GitHub Pages / run-store HTML)."""

    output_dir: Path = Path("docs")
    layout: Literal["ghpages", "report"] = "ghpages"
    max_per_dc: int = 20
    reports_dir: Path | None = None


class SchedulerConfig(BaseModel):
    """Configuration for the automated DC verification scheduler."""

    enabled: bool = False
    max_concurrent_runs: int = 2
    default_interval: int = 300
    run_timeout: int = 1800  # max seconds per DC verification run
    probe_run_timeout: int = 900  # max seconds per Probe test run
    poll_interval: int = 10


class TLSConfig(BaseModel):
    """TLS/HTTPS configuration for the portal server."""

    enabled: bool = False
    certfile: Path | None = None
    keyfile: Path | None = None


class PortalConfig(BaseModel):
    """Live website portal (ThousandEyes-style dashboard) — Phase 3+.

    When ``enabled``, ``dns-eyes serve`` starts a FastAPI server on *host:port*
    serving the Jinja2/HTMX frontend backed by the store.
    """

    enabled: bool = False
    host: str = "0.0.0.0"
    port: int = 8080
    secret_key: str = ""
    health_check_interval: int = 30
    probe_check_interval: int = 300
    probe_health_enabled: bool = True
    probe_health_interval: int = 1800
    # Stop attempting SSH health checks after this many consecutive failures.
    # Prevents account lockout on MFA-protected jump servers where a failed
    # non-interactive auth attempt counts against the account.  Set to 0 to
    # disable the limit (not recommended for MFA environments).
    probe_health_max_failures: int = 3
    # Seconds a suspended probe waits before one attempt is allowed through.
    # Without this a suspension is permanent until someone notices, so a probe
    # stays dark long after its credential was fixed.  0 = never auto-resume.
    probe_health_resume_after: int = 21600
    health_history_retention_days: int = 90
    auto_seed: bool = True
    tls: TLSConfig = Field(default_factory=TLSConfig)
    scheduler: SchedulerConfig = Field(default_factory=SchedulerConfig)


class SsoConfig(BaseModel):
    """SAML single sign-on, delegated to the ``py-duo`` SP client.

    Disabled unless ``enabled`` is true and both URLs are set.  Local password
    login always stays available as break-glass: if the IdP is unreachable or
    the group-to-role mapping is wrong, that is the only way back in.

    ``group_attribute`` names the SAML assertion attribute(s) carrying group
    membership; their values are what roles bind to in Security → Roles.
    """

    enabled: bool = False
    # e.g. https://sso-<tenant>.duosecurity.com/saml2/sp/<id>/metadata
    idp_metadata_url: str = ""
    # Public origin of this portal, scheme included.  Must match what the IdP
    # has registered, since it derives the SP entity ID and ACS URL.
    domain: str = ""
    # One name or several, merged.  Some IdPs release each group filter as
    # its own attribute and allow one filter per name, so groups matched by
    # different filters arrive under different attribute names.
    group_attribute: list[str] = Field(default_factory=lambda: ["member_of"])
    # Seconds the one-time handoff code stays valid between the ACS redirect
    # and the login page exchanging it for a JWT.  Short by design.
    handoff_ttl_seconds: int = 60
    debug: bool = False

    @field_validator("group_attribute", mode="before")
    @classmethod
    def _split_group_attribute(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.split(",")
        if isinstance(value, list):
            return [str(name).strip() for name in value if str(name).strip()]
        return value

    @property
    def configured(self) -> bool:
        return bool(self.enabled and self.idp_metadata_url and self.domain)


class AuthConfig(BaseModel):
    """RBAC settings for the website portal."""

    login_required: bool = True
    admin_user: str = "admin"
    admin_email: str = ""
    admin_default_password: str = "dns-eyes-admin"
    session_timeout_minutes: int = 10080
    allow_registration: bool = False
    sso: SsoConfig = Field(default_factory=SsoConfig)


class WebexNotification(BaseModel):
    enabled: bool = False
    room_id: str = ""


class NotificationsConfig(BaseModel):
    webex: WebexNotification = Field(default_factory=WebexNotification)


class InfobloxWapiConfig(BaseModel):
    """Infoblox WAPI connection options.

    Credential resolution order (first non-empty value wins):
    1. DB secret named by ``username_secret_ref`` / ``password_secret_ref``
    2. Environment variable named by ``username_env`` / ``password_env``
    3. Inline ``username`` / ``password`` in this config block
    """

    base_url: str = ""
    version: str = "v2.13"
    timeout_seconds: int = 20
    verify_tls: bool = True
    username_env: str = "INFOBLOX_WAPI_USERNAME"
    password_env: str = "INFOBLOX_WAPI_PASSWORD"
    username_secret_ref: str = ""
    password_secret_ref: str = ""
    # Inline fallback — used when the env var is not set.
    # Prefer env vars so credentials stay out of YAML files committed to VCS.
    username: str = ""
    password: str = ""


class InfobloxSyncConfig(BaseModel):
    """Background synchronization options for Infoblox Grid data."""

    enabled: bool = False
    interval_seconds: int = 1800
    lookback_hours: int = 24
    snapshot_retention: int = 5


class InfobloxScopeConfig(BaseModel):
    """Optional scoping filters for Infoblox Grid collection."""

    dcs: list[str] = Field(default_factory=list)


class InfobloxGmSshConfig(BaseModel):
    """Grid Master SSH settings for CLI-only data (e.g. ``show license csv``).

    WAPI doesn't expose per-member static licenses; we SSH to the GM to
    collect them.  Password resolution order is:
    1. DB secret named by ``password_secret_ref``
    2. DB secret named by ``password_env`` (for Portal-managed deploys)
    3. Environment variable named by ``password_env``
    4. Inline ``password``
    5. First line from ``password_file``
    """

    host: str = ""
    user: str = "admin"
    password_env: str = "INFOBLOX_GM_SSH_PASSWORD"
    password_secret_ref: str = ""
    password: str = ""
    password_file: str = ""
    proxy_jump: str = ""
    identity_file: str = ""
    ssh_config: str = ""
    extra_ssh_options: list[str] = Field(default_factory=list)
    timeout: int = 60


class InfobloxConfig(BaseModel):
    """Top-level Infoblox Grid settings."""

    wapi: InfobloxWapiConfig = Field(default_factory=InfobloxWapiConfig)
    gm_ssh: InfobloxGmSshConfig = Field(default_factory=InfobloxGmSshConfig)
    sync: InfobloxSyncConfig = Field(default_factory=InfobloxSyncConfig)
    scope: InfobloxScopeConfig = Field(default_factory=InfobloxScopeConfig)


# ── Root model ────────────────────────────────────────────────────────


class DnsEyesConfig(BaseModel):
    """Root configuration model for ``dns-eyes.yaml``."""

    verification: VerificationPaths = Field(default_factory=VerificationPaths)
    dc_root: Path | None = None
    store: StoreConfig = Field(default_factory=StoreConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)
    portal: PortalConfig = Field(default_factory=PortalConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    notifications: NotificationsConfig = Field(default_factory=NotificationsConfig)
    infoblox: InfobloxConfig = Field(default_factory=InfobloxConfig)


# ── Verification path resolution (env-var → hardcoded default) ────────

_DEFAULT_VERIFY_CONFIG = Path("config/verify.yaml")
_DEFAULT_SSH_PROFILES = Path("config/ssh_profiles.yaml")


def resolve_verify_yaml_path(explicit: Path | None = None) -> Path:
    """Resolve verify.yaml: CLI option → env ``VERIFICATION_VERIFY_CONFIG`` → hardcoded default."""
    if explicit is not None:
        return explicit
    env = os.environ.get("VERIFICATION_VERIFY_CONFIG", "").strip()
    if env:
        return Path(env)
    return _DEFAULT_VERIFY_CONFIG


def resolve_ssh_profiles_path(explicit: Path | None = None) -> Path:
    """Resolve ssh_profiles.yaml: CLI option → env ``VERIFICATION_SSH_PROFILES`` → hardcoded default."""
    if explicit is not None:
        return explicit
    env = os.environ.get("VERIFICATION_SSH_PROFILES", "").strip()
    if env:
        return Path(env)
    return _DEFAULT_SSH_PROFILES


# ── Loader (dns-eyes.yaml — only for serve / store / portal) ─────────

_DEFAULT_CONFIG_NAMES = ("dns-eyes.yaml", "dns-eyes.yml", ".dns-eyes.yaml")


def find_config(start: Path | None = None) -> Path | None:
    """Walk upward from *start* (default: cwd) looking for a config file.

    Search order per directory: dns-eyes.yaml, dns-eyes.yml, .dns-eyes.yaml.
    Returns ``None`` if nothing found within 10 levels.
    """
    cur = (start or Path.cwd()).resolve()
    for _ in range(10):
        for name in _DEFAULT_CONFIG_NAMES:
            p = cur / name
            if p.is_file():
                return p
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return None


def load_config(
    path: Path | None = None,
    *,
    auto_discover: bool = True,
) -> DnsEyesConfig:
    """Load the unified dns-eyes configuration.

    Resolution order:
    1. Explicit *path* argument.
    2. ``DNS_EYES_CONFIG`` environment variable.
    3. Auto-discover by walking up from cwd (if *auto_discover* is True).
    4. Default values (all paths relative to cwd).
    """
    if path is None:
        env_val = os.environ.get("DNS_EYES_CONFIG", "").strip()
        if env_val:
            path = Path(env_val).expanduser()

    if path is None and auto_discover:
        path = find_config()

    if path is not None and path.is_file():
        raw_text = path.read_text(encoding="utf-8")
        raw: dict[str, Any] = yaml.safe_load(raw_text) or {}
        cfg = DnsEyesConfig.model_validate(raw)
    else:
        cfg = DnsEyesConfig()

    return _apply_env_overrides(cfg)


def _apply_env_overrides(cfg: DnsEyesConfig) -> DnsEyesConfig:
    """Let environment variables override the handful of deployment-specific
    fields, so one ``dns-eyes.yaml`` serves both local dev and the container.

    Only paths live here; secrets stay out of the file entirely
    (``$DNS_EYES_SECRET_KEY`` is applied later in ``api.app``).  The container
    image sets these via ``ENV`` in the Dockerfile; local runs leave them unset
    and fall back to the YAML defaults.
    """
    store_path = os.environ.get("DNS_EYES_STORE_PATH", "").strip()
    if store_path:
        cfg.store.sqlite.path = Path(store_path)

    backup_dir = os.environ.get("DNS_EYES_BACKUP_DIR", "").strip()
    if backup_dir:
        cfg.store.backup_dir = Path(backup_dir)

    return cfg


def open_store_from_config(cfg: DnsEyesConfig | None = None):  # noqa: ANN201
    """Instantiate a ``StoreBackend`` from the store config section.

    The returned object provides sub-stores for runs, DC configs, users, etc.
    Returns the appropriate backend implementation based on ``cfg.store.backend``.
    """
    if cfg is None:
        cfg = load_config()

    backend = cfg.store.backend

    if backend == "sqlite":
        from dns_eyes.store.sqlite import SQLiteStore

        return SQLiteStore(cfg.store.sqlite.path)

    if backend == "postgresql":
        raise NotImplementedError("PostgreSQL backend is not yet implemented")

    if backend == "mongodb":
        raise NotImplementedError("MongoDB backend is not yet implemented")

    raise ValueError(f"Unknown store backend: {backend!r}")
