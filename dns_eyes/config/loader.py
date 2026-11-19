"""Configuration for dns-eyes.

Every setting has a default, so ``dns-eyes serve`` starts with no files at all.
Runtime state lives in one data directory (``$DNS_EYES_DATA_DIR``, default
``./data``): the SQLite database, the generated keys, ``datacenters.yaml`` and
``ssh.yaml``. The last two, and ``dns-eyes.yaml`` itself, are edited from the
portal (Admin → Config).

``dns-eyes.yaml`` is optional. It is looked up via ``--config``,
``$DNS_EYES_CONFIG``, the working directory, then the data directory. See ``dns-eyes.example.yaml`` for the keys worth changing.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, PrivateAttr, field_validator


def data_dir() -> Path:
    """Directory for the database, generated keys and the editable YAML files."""
    return Path(os.environ.get("DNS_EYES_DATA_DIR", "").strip() or "data")


def _data_file(name: str, legacy: str) -> Path:
    """``<data_dir>/<name>``, or the file's pre-rename name when only that exists."""
    current, old = data_dir() / name, data_dir() / legacy
    return old if old.is_file() and not current.exists() else current


# ── Sub-models ────────────────────────────────────────────────────────


class VerificationPaths(BaseModel):
    """Pointers to datacenters.yaml (``config``) and ssh.yaml (``ssh_profiles``)."""

    config: Path = Field(default_factory=lambda: _data_file("datacenters.yaml", "verify.yaml"))
    ssh_profiles: Path = Field(default_factory=lambda: _data_file("ssh.yaml", "ssh_profiles.yaml"))


class SQLiteConfig(BaseModel):
    path: Path = Field(default_factory=lambda: data_dir() / "dns_eyes.db")


class StoreConfig(BaseModel):
    """Persistence — runs, DC configs, users, secrets, Grid snapshots."""

    backend: Literal["sqlite"] = "sqlite"
    sqlite: SQLiteConfig = Field(default_factory=SQLiteConfig)
    # Optional override for SQLite backup files.  When unset, backups live in
    # ``<sqlite-db-dir>/backups/`` (legacy layout).
    backup_dir: Path | None = None


class ReportConfig(BaseModel):
    """Static report generation (GitHub Pages / run-store HTML)."""

    output_dir: Path = Field(default_factory=lambda: data_dir() / "reports")
    layout: Literal["ghpages", "report"] = "ghpages"
    max_per_dc: int = 20
    reports_dir: Path | None = None


class SchedulerConfig(BaseModel):
    """Run queue for portal-triggered and scheduled DC verification.

    Each DC's periodic schedule is off until enabled on the DC page, so the
    queue being on only means runs can be started from the portal.
    """

    enabled: bool = True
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
    """The web portal served by ``dns-eyes serve``."""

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
    """Grid sync options (syncs run from the Grid page)."""

    snapshot_retention: int = 5


class InfobloxScopeConfig(BaseModel):
    """Optional scoping filters for Infoblox Grid collection."""

    dcs: list[str] = Field(default_factory=list)


class InfobloxGmSshConfig(BaseModel):
    """Grid Master SSH settings for CLI-only data (e.g. ``show license csv``).

    Configured as ``grid_master`` in ssh.yaml; ``infoblox.gm_ssh`` here is
    the older location and is used only when ssh.yaml has no host.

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
    infoblox: InfobloxConfig = Field(default_factory=InfobloxConfig)

    _source: Path | None = PrivateAttr(default=None)

    @property
    def source_path(self) -> Path:
        """The ``dns-eyes.yaml`` this config came from, or where the portal should create one."""
        return self._source or (data_dir() / "dns-eyes.yaml")


# ── Loader (dns-eyes.yaml — only for serve / store / portal) ─────────

_DEFAULT_CONFIG_NAMES = ("dns-eyes.yaml", "dns-eyes.yml", ".dns-eyes.yaml")


def find_config(start: Path | None = None) -> Path | None:
    """Return the first of dns-eyes.yaml, dns-eyes.yml, .dns-eyes.yaml in *start*
    (default: cwd), then ``<data_dir>/dns-eyes.yaml``; ``None`` if neither exists."""
    cur = start or Path.cwd()
    for name in _DEFAULT_CONFIG_NAMES:
        if (cur / name).is_file():
            return cur / name
    fallback = data_dir() / "dns-eyes.yaml"
    return fallback if fallback.is_file() else None


def load_config(
    path: Path | None = None,
    *,
    auto_discover: bool = True,
) -> DnsEyesConfig:
    """Load the dns-eyes configuration.

    Resolution order:
    1. Explicit *path* argument.
    2. ``DNS_EYES_CONFIG`` environment variable.
    3. ``dns-eyes.yaml`` in cwd, then ``<data_dir>/dns-eyes.yaml``
       (if *auto_discover* is True).
    4. Default values.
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
    cfg._source = path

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
    """Open the SQLite store named by the config, creating its directory."""
    from dns_eyes.store.sqlite import SQLiteStore

    if cfg is None:
        cfg = load_config()
    db_path = Path(cfg.store.sqlite.path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return SQLiteStore(db_path)
