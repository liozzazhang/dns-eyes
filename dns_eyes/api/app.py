"""FastAPI application factory for the dns-eyes website portal.

Usage::

    from dns_eyes.api.app import create_app
    app = create_app()              # uses auto-discovered config
    app = create_app(config=cfg)    # explicit DnsEyesConfig

The app exposes:

* ``/api/auth``  — login, register, profile
* ``/api/runs``  — verification run history
* ``/api/dcs``   — data-center configuration CRUD
* ``/api/users`` — user management (admin)
* ``/portal/``   — Jinja2 web UI (overview, runs, DCs, admin)
* ``/health``    — simple health check
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

from dns_eyes import __version__
from dns_eyes.api import auth as auth_mod
from dns_eyes.api.openapi_docs import install_openapi_docs
from dns_eyes.api.rbac import builtin_role_definitions
from dns_eyes.api.rbac_middleware import PermissionMiddleware
from dns_eyes.api.routes.auth_routes import _make_router as make_auth_router
from dns_eyes.api.routes.backup_routes import _make_router as make_backup_router
from dns_eyes.api.routes.check_def_routes import _make_router as make_check_def_router
from dns_eyes.api.routes.check_template_routes import _make_router as make_check_template_router
from dns_eyes.api.routes.config_routes import _make_router as make_config_router
from dns_eyes.api.routes.dc_routes import _make_router as make_dc_router
from dns_eyes.api.routes.dc_source_routes import _make_router as make_dc_source_router
from dns_eyes.api.routes.grid_routes import _make_router as make_grid_router
from dns_eyes.api.routes.latency_routes import _make_router as make_latency_router
from dns_eyes.api.routes.probe_routes import _make_router as make_probe_router
from dns_eyes.api.routes.rbac_routes import _make_router as make_rbac_router
from dns_eyes.api.routes.report_routes import _make_router as make_report_router
from dns_eyes.api.routes.run_routes import _make_router as make_run_router
from dns_eyes.api.routes.schedule_routes import _make_router as make_schedule_router
from dns_eyes.api.routes.secret_routes import _make_router as make_secret_router
from dns_eyes.api.routes.status_routes import _make_router as make_status_router
from dns_eyes.api.routes.user_routes import _make_router as make_user_router
from dns_eyes.api.sso import HandoffStore, build_sso_router
from dns_eyes.api.static_files import PortalStaticFiles
from dns_eyes.config.dc_source import DCSourceError, DCSourceService
from dns_eyes.config.loader import AuthConfig, DnsEyesConfig, load_config, open_store_from_config
from dns_eyes.config.models import PersonalTokenRecord, UserRecord, UserRole
from dns_eyes.config.portal_seed import seed_all
from dns_eyes.engine.backup import BackupManager, BackupScheduler
from dns_eyes.engine.health_monitor import HealthMonitor
from dns_eyes.engine.verify_scheduler import VerifyScheduler
from dns_eyes.grid.license_ssh import set_secret_resolver as set_gm_ssh_secret_resolver
from dns_eyes.grid.sync import set_secret_resolver as set_grid_secret_resolver
from dns_eyes.portal.routes import router as portal_router
from dns_eyes.portal.routes import set_login_required
from dns_eyes.security import (
    SecretBox,
    SecretBoxError,
    default_key_file_for_config_dir,
    load_secret_box,
)
from dns_eyes.store.base import StoreBase

log = logging.getLogger(__name__)

_PORTAL_STATIC = Path(__file__).resolve().parent.parent / "portal" / "static"


def _run_portal_seed(store: StoreBase, cfg: DnsEyesConfig, dc_source: DCSourceService | None = None) -> None:
    """Auto-seed DCs, probes, and check definitions from verify.yaml + ssh_profiles."""
    verify_path = Path(cfg.verification.config)
    ssh_path = Path(cfg.verification.ssh_profiles)
    dc_root = cfg.dc_root
    if dc_source is not None:
        try:
            snapshot = dc_source.snapshot(max_age=None)
        except DCSourceError as exc:
            log.warning("DC source has nothing installed yet (%s); seeding from the local dc_root", exc)
            snapshot = None
        if snapshot is not None:
            dc_root = snapshot.dc_root

    if not verify_path.is_file():
        log.warning("verify.yaml not found at %s — skipping portal auto-seed", verify_path)
        return

    try:
        result = seed_all(store, verify_path, ssh_path, dc_root=dc_root)
        total = sum(result.values())
        if total:
            log.info("Portal auto-seed: %s", result)
    except Exception:
        log.exception("Portal auto-seed failed")


def _resolve_db_secret(
    store: StoreBase | None,
    box: SecretBox | None,
    name: str,
) -> str | None:
    """Decrypt the DB-stored secret *name*, or return ``None``.

    Failures are deliberately quiet about the cause beyond a warning: callers
    fall back to env vars, and secret material must never reach the log.
    """
    if store is None or not name:
        return None
    try:
        record = store.secrets.get_secret(name)
    except Exception:
        log.debug("DB secret lookup failed for %r", name, exc_info=True)
        return None
    if record is None or not record.encrypted_blob:
        return None
    if box is None:
        log.warning(
            "DB secret %r exists but the master key is unavailable — cannot decrypt",
            name,
        )
        return None
    try:
        return box.decrypt(record.encrypted_blob, aad=name.encode("utf-8"))
    except Exception:
        log.warning("DB secret %r failed to decrypt", name)
        return None


def _migrate_yaml_secrets(store: StoreBase, cfg: DnsEyesConfig, box: SecretBox) -> None:
    """Encrypt yaml ``secrets:`` entries into the DB on first startup.

    Strategy:
    * Read ``ssh_profiles.yaml`` ``secrets:`` section via the existing
      :class:`ProbeSSHProfile` parser.
    * For every named secret whose value resolves to non-empty plaintext, and
      which is *not* already present in the DB, encrypt it and insert with
      ``source="yaml"`` so we remember the origin.
    * Existing DB entries are never overwritten — re-importing the yaml is a
      safe no-op for already-migrated secrets.
    """
    from dns_eyes.targets.profiles import load_ssh_profiles

    ssh_path = Path(cfg.verification.ssh_profiles)
    if not ssh_path.is_file():
        return
    try:
        probe_profile, _infoblox_profile = load_ssh_profiles(ssh_path)
    except Exception:
        log.exception("Cannot read %s for secret migration", ssh_path)
        return

    yaml_secrets = getattr(probe_profile, "secrets", {}) or {}
    if not yaml_secrets:
        return

    now = datetime.now(UTC)
    migrated = 0
    skipped = 0
    for name, named in yaml_secrets.items():
        if store.secrets.get_secret(name) is not None:
            skipped += 1
            continue
        try:
            value = named.resolve()
        except Exception as e:
            log.warning("yaml secret %r: cannot resolve value (%s) — skipping migration", name, e)
            continue
        if not value:
            skipped += 1
            continue
        try:
            blob = box.encrypt(value, aad=name.encode("utf-8"))
        except SecretBoxError as e:
            log.warning("yaml secret %r: encryption failed (%s) — skipping", name, e)
            continue
        from dns_eyes.config.models import SecretRecord

        store.secrets.save_secret(
            SecretRecord(
                name=name,
                encrypted_blob=blob,
                source="yaml",
                created_at=now,
                updated_at=now,
                created_by="auto-migrated",
            )
        )
        migrated += 1

    if migrated or skipped:
        log.info(
            "Secret migration: %d encrypted into DB, %d already present/empty",
            migrated,
            skipped,
        )


def _ensure_admin(store: StoreBase, auth_cfg: AuthConfig) -> None:
    """Create or upgrade the default admin user.

    Handles migration from the old email-only admin to username-based:
    if an existing admin user has no username, adopt it.
    """
    admin_user = auth_cfg.admin_user
    if not admin_user:
        return

    existing = store.users.get_user_by_username(admin_user)
    if existing is not None:
        return

    for legacy in store.users.list_users(active_only=False, limit=100):
        if legacy.role == UserRole.ADMIN and not legacy.username:
            legacy.username = admin_user
            legacy.updated_at = datetime.now(UTC)
            store.users.save_user(legacy)
            log.info("Migrated legacy admin (email=%s) → username '%s'", legacy.email, admin_user)
            return

    now = datetime.now(UTC)
    user = UserRecord(
        username=admin_user,
        email=auth_cfg.admin_email,
        display_name="Admin",
        role=UserRole.ADMIN,
        password_hash=auth_mod.hash_password(auth_cfg.admin_default_password),
        created_at=now,
        updated_at=now,
    )
    store.users.save_user(user)
    log.info(
        "Created default admin user: %s (password: %s) — change it after first login",
        admin_user,
        auth_cfg.admin_default_password,
    )


def _ensure_builtin_roles(store: StoreBase) -> None:
    """Seed the three roles that carry the legacy global roles forward.

    Only missing roles are inserted — an operator's edits to a builtin role's
    permissions or SSO group bindings survive a restart.  Without this seed,
    every existing local ``operator`` / ``viewer`` account would resolve to no
    permissions at all on first boot after upgrading.
    """
    existing = {role.role_id for role in store.roles.list_roles()}
    created = 0
    for role in builtin_role_definitions():
        if role.role_id in existing:
            continue
        store.roles.save_role(role)
        created += 1
    if created:
        log.info("Seeded %d builtin role(s)", created)


def create_app(
    config: DnsEyesConfig | None = None,
    *,
    store_override: StoreBase | None = None,
    **kwargs: Any,
) -> FastAPI:
    """Build and return the configured FastAPI application.

    Parameters
    ----------
    store_override:
        If provided, this store is used instead of creating one from config.
        Useful in tests where the caller pre-populates the database.
        The caller is responsible for closing the store.
    """
    cfg = config or load_config()

    # $DNS_EYES_SECRET_KEY wins over the YAML value so containerised
    # deployments can inject the JWT signing key instead of committing it.
    # Without either, the key is regenerated per process: tokens issued by an
    # earlier run (or a sibling replica) fail to validate.
    secret_key = os.environ.get("DNS_EYES_SECRET_KEY", "").strip() or cfg.portal.secret_key
    if not secret_key:
        secret_key = secrets.token_urlsafe(64)
        log.warning(
            "No portal.secret_key or $DNS_EYES_SECRET_KEY set — generated an "
            "ephemeral JWT key; sessions will not survive a restart and will "
            "not work across replicas",
        )

    state: dict[str, StoreBase | None] = {"store": store_override}
    owns_store = store_override is None
    health_monitor: HealthMonitor | None = None
    verify_scheduler: VerifyScheduler | None = None
    backup_manager: BackupManager | None = None
    backup_scheduler: BackupScheduler | None = None
    secret_box: SecretBox | None = None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal health_monitor, verify_scheduler, backup_manager, backup_scheduler, secret_box
        if state["store"] is None:
            state["store"] = open_store_from_config(cfg)
        _ensure_admin(state["store"], cfg.auth)
        _ensure_builtin_roles(state["store"])
        set_login_required(cfg.auth.login_required)

        # Try to load the master key for at-rest secret encryption.  Failure
        # is non-fatal: secret CRUD endpoints will return 503, but yaml-based
        # secrets and the rest of the portal continue to work.
        #
        # Path convention: ``<config_dir>/.secret/secrets.key`` where
        # ``config_dir`` is the directory holding ``ssh_profiles.yaml``.  The
        # ``.secret/`` folder is auto-created with mode 0700 so operators only
        # have to drop the key file in.
        ssh_path = Path(cfg.verification.ssh_profiles)
        secret_dir = ssh_path.parent / ".secret"
        try:
            secret_dir.mkdir(parents=True, exist_ok=True)
            try:
                secret_dir.chmod(0o700)
            except OSError:
                # Non-fatal on filesystems that ignore POSIX perms (e.g. SMB).
                log.debug("SecretBox: cannot enforce 0700 on %s", secret_dir)
        except OSError as e:
            log.warning("SecretBox: cannot create %s (%s)", secret_dir, e)

        secret_key_file = default_key_file_for_config_dir(ssh_path.parent)
        try:
            secret_box = load_secret_box(key_file=secret_key_file)
            log.info(
                "SecretBox: master key loaded — DB-backed secrets enabled (key=%s)",
                "$DNS_EYES_SECRETS_KEY" if "DNS_EYES_SECRETS_KEY" in os.environ else secret_key_file,
            )
        except SecretBoxError as e:
            secret_box = None
            log.warning("SecretBox unavailable: %s", e)

        if cfg.portal.auto_seed:
            _run_portal_seed(state["store"], cfg, dc_source)
            # One-shot migration: encrypt any yaml secrets the DB doesn't know
            # about.  Idempotent — re-runs leave existing DB rows alone.
            if secret_box is not None:
                try:
                    _migrate_yaml_secrets(state["store"], cfg, secret_box)
                except Exception:
                    log.exception("yaml→DB secret migration failed")

        # ``ssh_path`` was already resolved earlier when we figured out the
        # secrets directory — reuse it.
        health_monitor = HealthMonitor(
            state["store"],
            interval=cfg.portal.health_check_interval,
            probe_check_interval=cfg.portal.probe_check_interval,
            probe_health_enabled=cfg.portal.probe_health_enabled,
            probe_health_interval=cfg.portal.probe_health_interval,
            probe_health_max_failures=cfg.portal.probe_health_max_failures,
            probe_health_resume_after=cfg.portal.probe_health_resume_after,
            retention_days=cfg.portal.health_history_retention_days,
            ssh_profiles_path=ssh_path if ssh_path.is_file() else None,
            secret_box=secret_box,
        )
        await health_monitor.start()

        sched_cfg = cfg.portal.scheduler
        if sched_cfg.enabled:
            verify_path = Path(cfg.verification.config)
            dc_root = cfg.dc_root
            if verify_path.is_file() and ssh_path.is_file():
                html_report_dir = cfg.report.reports_dir or (cfg.report.output_dir / "src")
                portal_index_dir = cfg.report.output_dir if cfg.report.layout == "ghpages" else None
                verify_scheduler = VerifyScheduler(
                    state["store"],
                    verify_config_path=verify_path,
                    ssh_profiles_path=ssh_path,
                    scheduler_cfg=sched_cfg,
                    dc_root_override=dc_root,
                    dc_root_provider=lambda: dc_source.dc_root_for_run(dc_root),
                    report_dir=html_report_dir,
                    portal_dir=portal_index_dir,
                    secret_resolver=(
                        (lambda name: _resolve_db_secret(state["store"], secret_box, name))
                        if secret_box is not None
                        else None
                    ),
                )
                await verify_scheduler.start()
                app.state.verify_scheduler = verify_scheduler
            else:
                log.warning(
                    "VerifyScheduler enabled but config files not found: verify=%s ssh=%s",
                    verify_path,
                    ssh_path,
                )

        # ── Grid credential secrets ───────────────────────────────────
        # Lets the WAPI and Grid Master SSH clients resolve secret refs against
        # the encrypted DB store.
        set_grid_secret_resolver(lambda name: _resolve_db_secret(state["store"], secret_box, name))
        set_gm_ssh_secret_resolver(lambda name: _resolve_db_secret(state["store"], secret_box, name))

        dc_source.refresh_in_background()

        from dns_eyes.store.sqlite import SQLiteStore

        _store = state["store"]

        # ── Backup scheduler ─────────────────────────────────────────
        if isinstance(_store, SQLiteStore):
            backup_manager = BackupManager(
                conn=_store.db_conn,
                backup_store=_store.backup_store,
                db_path=_store.db_path,
                backup_dir=cfg.store.backup_dir,
            )
            backup_scheduler = BackupScheduler(backup_manager)
            backup_scheduler.start()
        else:
            log.info("Backup scheduler skipped (non-SQLite store)")

        yield

        log.info("Lifespan shutdown: stopping background tasks …")
        if backup_scheduler is not None:
            try:
                await asyncio.wait_for(backup_scheduler.stop(), timeout=4.0)
            except TimeoutError:
                log.warning("BackupScheduler stop timed out")
        if verify_scheduler is not None:
            try:
                await asyncio.wait_for(verify_scheduler.stop(), timeout=6.0)
            except TimeoutError:
                log.warning("VerifyScheduler stop timed out")
        if health_monitor is not None:
            try:
                await asyncio.wait_for(health_monitor.stop(), timeout=4.0)
            except TimeoutError:
                log.warning("HealthMonitor stop timed out — forcing")
                health_monitor._kill_children()
        if owns_store and state["store"] is not None:
            state["store"].close()
            state["store"] = None
        log.info("Lifespan shutdown complete")

    app = FastAPI(
        title="dns-eyes Portal API",
        version=__version__,
        description="Global DNS Assurance for Infoblox Infrastructure",
        lifespan=lifespan,
        **kwargs,
    )
    install_openapi_docs(app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def _no_cache_portal_html(request, call_next):  # type: ignore[no-untyped-def]  # noqa: ARG001
        response = await call_next(request)
        if request.url.path.startswith("/portal") and "text/html" in response.headers.get("content-type", ""):
            response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response

    def get_store() -> StoreBase:
        s = state["store"]
        assert s is not None, "Store not initialised (lifespan not started)"
        return s

    def resolve_personal_token(raw_token: str) -> dict[str, Any] | None:
        token_id = auth_mod.personal_token_id(raw_token)
        if not token_id:
            return None
        try:
            store = get_store()
            record: PersonalTokenRecord | None = store.personal_tokens.get_token(token_id)
        except Exception:  # noqa: BLE001
            log.exception("Personal token lookup failed")
            return None
        if record is None or not record.is_active():
            return None
        presented_hash = auth_mod.personal_token_hash(raw_token)
        if not secrets.compare_digest(presented_hash, record.token_hash):
            return None
        user = store.users.get_user(record.user_id)
        if user is None or not user.active:
            return None
        try:
            now = datetime.now(UTC)
            record.last_used_at = now
            store.personal_tokens.save_token(record)
        except Exception:  # noqa: BLE001
            log.debug("Personal token last-used update failed", exc_info=True)
        return {
            "sub": user.user_id,
            "username": user.username,
            "email": user.email,
            "role": user.role.value,
            "iat": record.created_at,
            "exp": record.expires_at,
            "jti": record.token_id,
            "token_type": "personal",
        }

    # Per-module access control for both /api/* and /portal/*.  Registered
    # after the response-header middleware above so it runs *before* it on
    # the way in (Starlette applies middleware in reverse registration
    # order), keeping a denied request from reaching route handlers.
    app.add_middleware(
        PermissionMiddleware,
        secret_key=secret_key,
        get_store=lambda: state["store"],
        login_required=cfg.auth.login_required,
        personal_token_resolver=resolve_personal_token,
    )

    def get_backup_manager() -> BackupManager | None:
        return backup_manager

    get_token = auth_mod.get_token_dependency(
        secret_key,
        login_required=cfg.auth.login_required,
        personal_token_resolver=resolve_personal_token,
    )
    auth_mod._get_current_token = get_token

    # ── SAML SSO (optional) ──────────────────────────────────────────
    # Built here rather than in lifespan so the routes exist before the first
    # request; a failure to reach the IdP leaves ``sso_router`` as None and
    # the portal falls back to local password login.
    sso_handoff = HandoffStore(cfg.auth.sso.handoff_ttl_seconds)
    sso_router = build_sso_router(
        cfg.auth.sso,
        get_store=get_store,
        secret_key=secret_key,
        session_minutes=cfg.auth.session_timeout_minutes,
        handoff=sso_handoff,
    )

    app.include_router(
        make_auth_router(
            get_store,
            get_token,
            secret_key,
            cfg.auth,
            handoff=sso_handoff if sso_router is not None else None,
            sso_enabled=lambda: sso_router is not None,
        )
    )
    if sso_router is not None:
        app.include_router(sso_router)
    dc_source = DCSourceService(
        get_store,
        lambda name: _resolve_db_secret(state["store"], secret_box, name),
        Path(cfg.store.sqlite.path).parent / "dc-source",
    )
    app.state.dc_source = dc_source

    app.include_router(make_run_router(get_store, get_token))
    app.include_router(make_dc_router(get_store, get_token, app_cfg=cfg, dc_source=dc_source))
    user_router, settings_router = make_user_router(get_store, get_token)
    app.include_router(user_router)
    app.include_router(settings_router)
    app.include_router(make_status_router(get_store, get_token))

    def get_health_monitor() -> HealthMonitor | None:
        return health_monitor

    def get_secret_box() -> SecretBox | None:
        return secret_box

    app.include_router(make_dc_source_router(get_store, get_token, dc_source, app_cfg=cfg))
    app.include_router(make_probe_router(get_store, get_token, get_health_monitor, app_cfg=cfg, dc_source=dc_source))
    app.include_router(make_secret_router(get_store, get_token, get_secret_box, get_health_monitor))
    app.include_router(make_check_def_router(get_store, get_token))
    app.include_router(make_check_template_router(get_store, get_token))
    app.include_router(make_config_router(get_store, get_token, dc_source=dc_source, app_cfg=cfg))
    app.include_router(make_schedule_router(get_store, get_token))
    app.include_router(make_latency_router(get_store, get_token))
    app.include_router(make_grid_router(get_store, get_token, app_cfg=cfg))
    app.include_router(make_backup_router(get_backup_manager, get_token))
    app.include_router(make_rbac_router(get_store, get_token))

    report_src = cfg.report.reports_dir or (cfg.report.output_dir / "src")
    app.include_router(make_report_router(get_store, get_token, report_src))

    app.include_router(portal_router)
    app.mount("/portal/static", PortalStaticFiles(directory=str(_PORTAL_STATIC)), name="portal-static")

    @app.get("/", include_in_schema=False)
    async def root_redirect():
        return RedirectResponse(url="/portal/")

    @app.get("/health", tags=["system"])
    async def health():
        return {
            "status": "ok",
            "version": __version__,
            "store": "connected" if state["store"] is not None else "disconnected",
        }

    return app
