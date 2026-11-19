"""Background health monitor for data-center and probe status.

Runs as an ``asyncio`` task inside the FastAPI lifespan.  Each cycle:

1. Iterates over enabled DCs, performs lightweight health probes, and
   writes results to both ``dc_status`` (current snapshot) and
   ``dc_status_history`` (time-series).
2. Checks probe connectivity via SSH and updates ``last_seen_at`` / ``status``.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dns_eyes.config.models import DCHealth, DCStatusRecord

if TYPE_CHECKING:
    from dns_eyes.store.base import StoreBase

logger = logging.getLogger(__name__)

# Hosts that run locally — no SSH needed; always reachable and healthy.
_LOCAL_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "local"})


def _is_local_host(hostname: str) -> bool:
    return hostname.lower() in _LOCAL_HOSTS


def compute_health(passed: int, total: int) -> DCHealth:
    """Derive a :class:`DCHealth` value from check counts."""
    if total == 0:
        return DCHealth.UNKNOWN
    if passed == total:
        return DCHealth.HEALTHY
    if passed > total / 2:
        return DCHealth.DEGRADED
    return DCHealth.CRITICAL


def _suspension_resume_at(meta: dict, resume_after: int) -> datetime | None:
    """When a suspended probe may try again, or ``None`` if never."""
    if resume_after <= 0:
        return None
    raw = str(meta.get("health_suspended_at", "") or "")
    if not raw:
        # Suspended by an older build that did not record the time.  Treat it
        # as suspended now rather than as eligible immediately, so upgrading
        # does not release a burst of logins against every stuck probe.
        return datetime.now(UTC) + timedelta(seconds=resume_after)
    try:
        started = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if started.tzinfo is None:
        started = started.replace(tzinfo=UTC)
    return started + timedelta(seconds=resume_after)


def _mark_suspended(meta: dict, failures: int, reason: str) -> None:
    meta["health_suspended"] = True
    meta["health_suspended_at"] = datetime.now(UTC).isoformat()
    meta["health_reason"] = f"{reason} [suspended after {failures} consecutive failure(s)]"


def clear_suspension(meta: dict) -> dict:
    """Drop every trace of a suspension so the next cycle checks normally.

    Also stamps ``health_reset_at``.  A check already in flight when an
    operator resets the probe is carrying the old failure streak, and the
    stamp is how it knows not to write that streak back over the reset.
    """
    for key in (
        "health_suspended",
        "health_suspended_at",
        "health_consecutive_failures",
    ):
        meta.pop(key, None)
    meta["health_reset_at"] = datetime.now(UTC).isoformat()
    return meta


#: Keys in ``probe.config`` that the health monitor owns.  Everything else in
#: there belongs to operators — the SSH user, credential references, and the
#: switch that turns these checks off — and a check never writes it back.
HEALTH_STATE_KEYS = (
    "health",
    "health_reason",
    "health_checked_at",
    "health_consecutive_failures",
    "health_suspended",
    "health_suspended_at",
)

#: Keys an edit of the probe must not overwrite: the monitor's state, plus the
#: switch and reset stamp, which have endpoints of their own.  The edit form
#: posts back the config it loaded, which may predate a suspension or a
#: switch-off.
PROTECTED_CONFIG_KEYS = (*HEALTH_STATE_KEYS, "health_check_enabled", "health_reset_at")

#: Probe setting behind the Probes page's switch for every probe at once.
#: Stored once rather than stamped onto each probe, so it also covers probes
#: created or re-imported while it is off.
GLOBAL_HEALTH_SWITCH = "scheduled_health_checks"

#: Output meaning the credential itself was refused.  Replaying a refused
#: credential is what trips lockout policies and failed-login alerts, so one
#: such failure suspends the probe outright instead of counting towards the
#: threshold that timeouts and unreachable hosts use.
_AUTH_REJECTED = (
    "permission denied",
    "authentication failed",
    "too many authentication failures",
)


def auth_rejected(reason: str) -> bool:
    text = (reason or "").lower()
    return any(marker in text for marker in _AUTH_REJECTED)


def global_health_switch(store: StoreBase) -> dict[str, Any]:
    """The switch for every probe: ``{"enabled": bool, ...who and when}``."""
    saved = store.probes.get_setting(GLOBAL_HEALTH_SWITCH) if hasattr(store, "probes") else None
    return {"enabled": True, **(saved or {})}


class HealthMonitor:
    """Async background task that polls DC health on a configurable interval.

    Parameters
    ----------
    store:
        Unified store handle (must expose ``.dcs``, ``.status``).
    interval:
        Seconds between health check cycles (default 30).
    retention_days:
        How many days of history to keep (default 90).
    """

    def __init__(
        self,
        store: StoreBase,
        *,
        interval: int = 30,
        probe_check_interval: int = 300,
        probe_health_enabled: bool = True,
        probe_health_interval: int = 1800,
        probe_health_max_failures: int = 3,
        probe_health_resume_after: int = 21600,
        retention_days: int = 90,
        ssh_profiles_path: Path | None = None,
        secret_box: Any | None = None,
    ) -> None:
        self._store = store
        self._interval = max(interval, 5)
        self._probe_interval = max(probe_check_interval, 60)
        self._probe_health_enabled = probe_health_enabled
        self._probe_health_interval = max(probe_health_interval, 300)
        # 0 disables the circuit breaker entirely.  Leaving it off means every
        # cycle throws credentials at a host that is already rejecting them,
        # which is how an account gets locked out or trips a failed-login
        # alert — so treat 0 as a deliberate, temporary choice only.
        self._max_health_failures = max(0, probe_health_max_failures)
        # How long a suspended probe stays suspended before one probing attempt
        # is allowed through.  Permanent suspension would need an operator to
        # notice and reset it; a cooldown lets a probe recover on its own once
        # the credential or host is fixed, while keeping attempts rare.
        self._health_resume_after = max(0, probe_health_resume_after)
        self._retention_days = retention_days
        self._ssh_profiles_path = ssh_profiles_path
        # Optional :class:`dns_eyes.security.SecretBox` for decrypting
        # DB-stored probe passwords.  ``None`` means DB secrets are
        # unavailable; resolution falls back to yaml/global silently.
        self._secret_box = secret_box
        self._probe_ssh_profile: Any | None = None
        self._infoblox_bundle: Any | None = None
        # ``mtime_ns`` of ssh_profiles.yaml at load time.  Used to detect
        # on-disk edits so the cached profile auto-refreshes without a
        # service restart.  Operators routinely tweak passwords / hosts
        # there, and stale caches cause obscure auth failures (sshpass
        # using an old password against a host whose creds have rotated,
        # for example).
        self._probe_ssh_profile_mtime_ns: int | None = None
        self._task: asyncio.Task[None] | None = None
        self._prune_counter = 0
        self._probe_check_counter = 0
        self._probe_health_counter = 0
        self._first_cycle = True
        self._child_procs: set[asyncio.subprocess.Process] = set()
        self._stopping = False

    async def start(self) -> None:
        if self._task is not None:
            return
        self._stopping = False
        self._task = asyncio.create_task(self._loop(), name="health-monitor")
        logger.info(
            "HealthMonitor started (dc_interval=%ds, probe_interval=%ds, probe_health=%s/%ds)",
            self._interval,
            self._probe_interval,
            "on" if self._probe_health_enabled else "off",
            self._probe_health_interval,
        )

    def _should_suspend(self, failures: int, reason: str = "") -> bool:
        if self._max_health_failures <= 0:
            return False
        return failures >= self._max_health_failures or auth_rejected(reason)

    def _suspended_reason(self, meta: dict) -> str:
        failures = meta.get("health_consecutive_failures", self._max_health_failures)
        resume_at = _suspension_resume_at(meta, self._health_resume_after)
        return f"health checks suspended after {failures} consecutive failure(s) — " + (
            f"retrying once after {resume_at.isoformat()}" if resume_at else "reset it from the Probes page"
        )

    def _login_blocked(self, probe_id: str) -> str:
        """Why a login must not happen now, read fresh; ``""`` when it may.

        Called immediately before each login rather than once per cycle.  A
        cycle over every probe takes minutes, and each check awaits SSH
        config and socket lookups before it logs in — a switch flipped in
        that time has to stop the login, not the next one.
        """
        if not global_health_switch(self._store)["enabled"]:
            return "health checks are switched off for all probes"
        current = self._store.probes.get_probe(probe_id)
        if current is None:
            return "probe was deleted"
        if current.status == "disabled":
            return "probe is disabled"
        if (current.config or {}).get("health_check_enabled") is False:
            return "health checks turned off for this probe"
        return ""

    def _save_health(self, probe) -> None:
        """Persist a check's outcome onto the probe as it is *now*.

        A check holds its copy of the probe across an SSH round trip, and
        ``save_probe`` replaces the whole row.  Saving that copy would undo
        whatever an operator changed meanwhile — most dangerously switching
        health checks off, which is exactly what gets done while a probe is
        failing.  So only the monitor's own fields are written, onto a fresh
        read.  An outcome from before an operator reset is dropped.
        """
        current = self._store.probes.get_probe(probe.probe_id)
        if current is None:
            return
        seen = probe.config or {}
        meta = dict(current.config or {})
        if meta.get("health_reset_at") != seen.get("health_reset_at"):
            logger.info(
                "Probe %s was reset during its health check; result dropped",
                probe.hostname,
            )
            return
        for key in HEALTH_STATE_KEYS:
            if key in seen:
                meta[key] = seen[key]
            else:
                meta.pop(key, None)
        current.config = meta
        self._merge_reachability(current, probe)
        self._store.probes.save_probe(current)

    def _save_reachability(self, probe) -> None:
        """Persist ``status``/``last_seen_at`` only; see :meth:`_save_health`."""
        current = self._store.probes.get_probe(probe.probe_id)
        if current is None:
            return
        self._merge_reachability(current, probe)
        self._store.probes.save_probe(current)

    @staticmethod
    def _merge_reachability(current, probe) -> None:
        if current.status != "disabled":
            current.status = probe.status
        if probe.last_seen_at and (current.last_seen_at is None or probe.last_seen_at > current.last_seen_at):
            current.last_seen_at = probe.last_seen_at

    def _cooldown_expired(self, meta: dict) -> bool:
        resume_at = _suspension_resume_at(meta, self._health_resume_after)
        return resume_at is not None and datetime.now(UTC) >= resume_at

    async def stop(self) -> None:
        if self._task is None:
            return
        self._stopping = True

        self._kill_children()
        self._task.cancel()

        try:
            await asyncio.wait_for(asyncio.shield(self._task), timeout=2.0)
        except (TimeoutError, asyncio.CancelledError):
            pass

        self._kill_children()
        self._task = None
        logger.info("HealthMonitor stopped")

    def _kill_children(self) -> None:
        """Force-kill all tracked child subprocesses."""
        for proc in list(self._child_procs):
            if proc.returncode is None:
                try:
                    proc.kill()
                except (ProcessLookupError, OSError):
                    pass
        self._child_procs.clear()

    def _track(self, proc: asyncio.subprocess.Process) -> asyncio.subprocess.Process:
        """Register a subprocess for cleanup on shutdown."""
        self._child_procs.add(proc)
        return proc

    def _untrack(self, proc: asyncio.subprocess.Process) -> None:
        self._child_procs.discard(proc)

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    @property
    def probe_health_settings(self) -> dict[str, Any]:
        """The ``portal.probe_health_*`` settings from the config file, for display."""
        return {
            "config_file_enabled": self._probe_health_enabled,
            "interval_seconds": self._probe_health_interval,
            "max_failures": self._max_health_failures,
            "resume_after_seconds": self._health_resume_after,
        }

    async def trigger_probe_health_check(self) -> dict[str, dict[str, str]]:
        """Run probe health checks on demand.

        Returns ``{hostname: {health, reason, checked_at}}``.
        """
        results: dict[str, dict[str, str]] = {}
        if not hasattr(self._store, "probes"):
            return results
        for probe_id in [p.probe_id for p in self._store.probes.list_probes()]:
            # Read as its turn comes; see _check_probe_health.
            probe = self._store.probes.get_probe(probe_id)
            if probe is None:
                continue
            result = await self._run_single_health_check(probe)
            results[probe.name or probe.hostname] = result
        for h, r in results.items():
            if r["health"] != "healthy":
                logger.warning(
                    "Probe health check: %s → %s (%s)",
                    h,
                    r["health"],
                    r.get("reason", ""),
                )
        logger.info(
            "Manual probe health check (all): %s",
            {h: r["health"] for h, r in results.items()},
        )
        return results

    async def trigger_single_probe_health_check(self, probe_id: str) -> dict[str, str]:
        """Run health check for a single probe by ID.

        Returns ``{health, reason, checked_at}`` or ``{health: "not_found"}``.
        """
        if not hasattr(self._store, "probes"):
            return {"health": "error", "reason": "probe store unavailable"}
        probe = self._store.probes.get_probe(probe_id)
        if probe is None:
            return {"health": "not_found", "reason": "probe not found"}
        result = await self._run_single_health_check(probe)
        if result["health"] == "healthy":
            logger.info("Manual probe health check: %s → healthy", probe.hostname)
        else:
            logger.warning(
                "Manual probe health check: %s → %s (%s)",
                probe.hostname,
                result["health"],
                result.get("reason", ""),
            )
        return result

    def _get_probe_ssh_profile(self):
        """Lazy-load the ProbeSSHProfile from ssh_profiles.yaml.

        The profile is cached, but the cache auto-invalidates when the
        underlying yaml file's mtime changes.  This lets operators edit
        passwords, hosts, identity files, or named secrets without
        restarting the service — and prevents the obscure "I changed the
        password but health checks still fail" class of bug where a
        stale in-memory profile silently overrides on-disk truth.
        """
        path = self._ssh_profiles_path
        if path is None or not path.is_file():
            return None
        try:
            mtime_ns = path.stat().st_mtime_ns
        except OSError:
            mtime_ns = None
        if (
            self._probe_ssh_profile is not None
            and mtime_ns is not None
            and mtime_ns == self._probe_ssh_profile_mtime_ns
        ):
            return self._probe_ssh_profile
        # First load OR file changed on disk → reload.
        try:
            from dns_eyes.targets.profiles import load_ssh_profiles

            probe_profile, ib_bundle = load_ssh_profiles(path)
        except Exception:
            logger.debug("Failed to (re)load ssh_profiles for health check", exc_info=True)
            return self._probe_ssh_profile
        if self._probe_ssh_profile is not None:
            logger.info("ssh_profiles.yaml changed on disk — profile cache refreshed")
        self._probe_ssh_profile = probe_profile
        self._infoblox_bundle = ib_bundle
        self._probe_ssh_profile_mtime_ns = mtime_ns
        return probe_profile

    def list_yaml_secret_names(self) -> list[str]:
        """Return secret names defined in ``ssh_profiles.yaml`` only."""
        profile = self._get_probe_ssh_profile()
        if not profile or not getattr(profile, "secrets", None):
            return []
        return sorted(profile.secrets.keys())

    def list_probe_secret_names(self, secret_type: str = "password") -> list[str]:
        """Return secret names usable as a probe reference, filtered by type.

        ``secret_type='password'`` (default) merges DB password secrets with
        yaml ``secrets:`` entries (yaml secrets are always passwords).
        ``secret_type='ssh_key'`` returns only DB-managed SSH-key secrets —
        yaml has no notion of key secrets.

        DB-managed secrets win on name collisions because the DB is the
        canonical source after migration.  Only names are exposed — never the
        secret values themselves.
        """
        names: set[str] = set()
        if secret_type == "password":
            names.update(self.list_yaml_secret_names())
        try:
            for rec in self._store.secrets.list_secrets():
                if rec.secret_type == secret_type:
                    names.add(rec.name)
        except Exception:
            logger.debug("list_probe_secret_names: DB lookup failed", exc_info=True)
        return sorted(names)

    def _resolve_probe_password(self, meta: dict, profile, *, hostname: str = "") -> str | None:
        """Decide the password to use for a probe.

        Priority:

        1. ``meta['password_secret_ref']`` →
           a. DB ``secrets[ref]`` (decrypted via :class:`SecretBox`)
           b. yaml ``profile.secrets[ref]`` (env > inline > file)
        2. Global ``profile.sshpass_secret()`` (legacy behaviour).

        Returns ``None`` when neither yields a value.  When a ref is
        configured but cannot be resolved, the caller still gets the global
        fallback so that mis-configurations don't break health checks
        silently — but a WARNING is logged so operators notice.
        """
        host = hostname or meta.get("hostname", "?")
        if not profile:
            logger.debug(
                "probe %s: no SSH profile loaded — cannot resolve password "
                "(check ssh_profiles.yaml exists and is parsable)",
                host,
            )
            return None
        ref = (meta.get("password_secret_ref") or "").strip()
        if ref:
            sec = self._resolve_db_secret(ref)
            if sec:
                logger.debug("probe %s: password from DB secret %r", host, ref)
                return sec
            sec = profile.secret_for_ref(ref)
            if sec:
                logger.debug("probe %s: password from yaml secret %r", host, ref)
                return sec
            logger.warning(
                "probe %s: password_secret_ref=%r unresolved (not in DB or yaml) — "
                "falling back to global probe password",
                host,
                ref,
            )
        # Fall back to the global probe password.  ``None`` here means the
        # operator did not configure any global password either; the caller
        # interprets this as "no password auth" and lets BatchMode/keys decide.
        global_secret = profile.sshpass_secret()
        if global_secret:
            logger.debug("probe %s: password from global probe.sshpass_secret()", host)
        else:
            logger.debug(
                "probe %s: no password resolved (ref=%s, global also empty) — will rely on key/socket auth",
                host,
                ref or "<unset>",
            )
        return global_secret

    def _resolve_probe_key(self, meta: dict, *, hostname: str = "") -> str | None:
        """Return the decrypted SSH private key for a probe, or ``None``.

        A probe opts into key-secret auth by setting ``key_secret_ref`` to the
        name of a ``ssh_key``-typed DB secret.  The key is decrypted here and
        materialised to an ephemeral 0600 file only at connect time (see
        :meth:`_ssh_health_check`) — plaintext never persists on disk.
        """
        ref = (meta.get("key_secret_ref") or "").strip()
        if not ref:
            return None
        host = hostname or meta.get("hostname", "?")
        key = self._resolve_db_secret(ref)
        if key:
            logger.debug("probe %s: SSH key from DB secret %r", host, ref)
            return key
        logger.warning(
            "probe %s: key_secret_ref=%r unresolved (not in DB or master key "
            "unavailable) — falling back to ambient key/socket auth",
            host,
            ref,
        )
        return None

    def _resolve_db_secret(self, name: str) -> str | None:
        """Decrypt a DB-stored secret by *name*.  Returns None on failure."""
        try:
            record = self._store.secrets.get_secret(name)
        except Exception:
            logger.debug("DB secret lookup failed for %r", name, exc_info=True)
            return None
        if record is None or not record.encrypted_blob:
            return None
        box = self._secret_box
        if box is None:
            logger.warning(
                "DB secret %r exists but master key is unavailable — cannot decrypt; falling back to yaml/global",
                name,
            )
            return None
        try:
            return box.decrypt(record.encrypted_blob, aad=name.encode("utf-8"))
        except Exception:
            # SecretBoxDecryptError or anything else — never log details.
            logger.warning("DB secret %r failed to decrypt; falling back to yaml/global", name)
            return None

    def _get_infoblox_ssh_profile(self, dc_name: str = ""):
        """Lazy-load the InfobloxSSHProfile for *dc_name* from ssh_profiles.yaml.

        Always routes through :meth:`_get_probe_ssh_profile` so the same
        mtime-based hot-reload applies — without this, the infoblox
        bundle would stay frozen at first-load state forever.
        """
        # Drive a (cheap) mtime check; this also refreshes _infoblox_bundle.
        self._get_probe_ssh_profile()
        if self._infoblox_bundle is None:
            return None
        return self._infoblox_bundle.for_dc(dc_name)

    @staticmethod
    async def _resolve_ssh_config(spec: str) -> dict[str, str]:
        """Run ``ssh -G <spec>`` and return the resolved config as a lowercase dict."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "ssh",
                "-G",
                spec,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            cfg: dict[str, str] = {}
            for line in stdout.decode(errors="replace").splitlines():
                kv = line.split(None, 1)
                if len(kv) == 2:
                    cfg[kv[0].lower()] = kv[1]
            return cfg
        except Exception:
            return {}

    async def _ssh_O_check(self, control_path: str, target: str) -> bool:
        """Run ``ssh -O check -o ControlPath=<path> <target>`` → True on rc=0."""
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "ssh",
                "-O",
                "check",
                "-o",
                f"ControlPath={control_path}",
                target,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            self._track(proc)
            await asyncio.wait_for(proc.communicate(), timeout=5.0)
            self._untrack(proc)
            return proc.returncode == 0
        except Exception:
            _kill_proc(proc)
            if proc:
                self._untrack(proc)
            return False

    async def _ssh_path_status(self, hostname: str, *, user: str = "") -> dict:
        """Decide whether (and how) we may attempt SSH to ``user@hostname``.

        Returns a dict with these keys:

        - ``proceed``        — ``True`` if we should attempt SSH; ``False`` if
                               the path is gated and the caller must surface
                               a ``no_socket`` result.
        - ``auth_inherited`` — ``True`` only when a live ControlMaster session
                               exists *to the target itself*; a multiplexed
                               slave then skips authentication.
        - ``no_socket_reason`` — populated when ``proceed=False`` (human-
                               readable, included in health status).
        - ``has_live_socket``  — ``True`` if any control-master/bastion socket
                               is alive for this host (used by the lightweight
                               reachability sweep).

        Decision tree (matches user-defined logic):

        1. Resolve target's SSH config (``ssh -G user@hostname``).
        2. If target has a direct ``ControlPath`` configured:
           a. Socket alive  → proceed, ``auth_inherited=True``
           b. Socket dead   → proceed, ``auth_inherited=False``
              (SSH will start its own master with normal auth.)
        3. Else if a ``ProxyJump`` is configured (jumpserver case):
           a. Bastion socket alive   → proceed, ``auth_inherited=False``
              (target still requires its own credentials.)
           b. Bastion socket missing → ``proceed=False`` (avoid MFA lockout
              and keep the user's manual SSH workflow as the single
              remediation path.)
           c. Bastion has no ControlPath in config → proceed (no gate).
        4. Else (no ControlPath, no ProxyJump): proceed directly — no gate.
        """
        import os as _os

        target = f"{user}@{hostname}" if user else hostname
        cfg = await self._resolve_ssh_config(target)
        cp = cfg.get("controlpath", "none")
        pj = cfg.get("proxyjump", "")
        logger.debug(
            "probe %s: ssh -G %s → controlpath=%r  proxyjump=%r",
            hostname,
            target,
            cp,
            pj,
        )

        # ── 2. Direct ControlPath for the target ──────────────────────────────
        if cp and cp not in ("none", ""):
            alive = await self._ssh_O_check(cp, target)
            logger.debug(
                "probe %s: direct socket %r alive=%s",
                hostname,
                cp,
                alive,
            )
            return {
                "proceed": True,
                "auth_inherited": alive,
                "has_live_socket": alive,
                "no_socket_reason": "",
            }

        # ── 3. ProxyJump → bastion socket gate ────────────────────────────────
        if pj and pj not in ("none", ""):
            jcfg = await self._resolve_ssh_config(pj)
            jcp = jcfg.get("controlpath", "none")
            if jcp and jcp not in ("none", ""):
                alive = _os.path.exists(jcp)
                logger.debug(
                    "probe %s: jump-host %r socket %r exists=%s",
                    hostname,
                    pj,
                    jcp,
                    alive,
                )
                if not alive:
                    return {
                        "proceed": False,
                        "auth_inherited": False,
                        "has_live_socket": False,
                        "no_socket_reason": (
                            f"ProxyJump '{pj}' socket missing — run "
                            f"'ssh {pj}' once to establish it; health checks "
                            f"will resume automatically"
                        ),
                    }
                return {
                    "proceed": True,
                    "auth_inherited": False,
                    "has_live_socket": True,
                    "no_socket_reason": "",
                }
            # ProxyJump configured but no ControlPath → just try.
            logger.debug(
                "probe %s: ProxyJump %r has no ControlPath — attempting SSH",
                hostname,
                pj,
            )
            return {
                "proceed": True,
                "auth_inherited": False,
                "has_live_socket": False,
                "no_socket_reason": "",
            }

        # ── 4. No ControlPath, no ProxyJump → try directly ────────────────────
        logger.debug(
            "probe %s: no ControlPath/ProxyJump — attempting direct SSH",
            hostname,
        )
        return {
            "proceed": True,
            "auth_inherited": False,
            "has_live_socket": False,
            "no_socket_reason": "",
        }

    async def _infoblox_health_check(self, probe) -> dict[str, str]:
        """NIOS CLI health check for Infoblox probes (probe_type=='infoblox').

        Connects to the management IP via ``run_infoblox_ssh`` and runs
        ``show status``.  Because Infoblox SSH uses a PTY/stdin-feed approach
        (not a normal shell), there is no ControlMaster socket to check.
        Password authentication is handled by the Infoblox SSH profile.

        Health logic
        ────────────
        * Any non-empty NIOS CLI output that does not contain an obvious auth
          error → **healthy**.
        * No output or SSH failure → **unhealthy**.
        * Profile not found in ssh_profiles.yaml → **no_profile**.

        The login is the Grid's own admin account, so the same circuit
        breaker as the SSH path applies, and an authentication failure is
        not retried within the check: ``run_infoblox_ssh`` retries exactly
        those, twice by default, which made every rejected login three.
        """
        from dns_eyes.agents.ssh_exec import run_infoblox_ssh

        meta = dict(probe.config) if probe.config else {}
        now_str = datetime.now(UTC).isoformat()

        ib_profile = self._get_infoblox_ssh_profile(probe.dc_name or "")
        if ib_profile is None:
            reason = "infoblox SSH profile not found in ssh_profiles.yaml — add an [infoblox] section with credentials"
            meta["health"] = "no_profile"
            meta["health_reason"] = reason
            meta["health_checked_at"] = now_str
            probe.config = meta
            self._save_health(probe)
            return {"health": "no_profile", "reason": reason, "checked_at": now_str}

        if meta.get("health_suspended") and not self._cooldown_expired(meta):
            reason = self._suspended_reason(meta)
            meta["health"] = "suspended"
            meta["health_reason"] = reason
            meta["health_checked_at"] = now_str
            probe.config = meta
            self._save_health(probe)
            return {"health": "suspended", "reason": reason, "checked_at": now_str}
        if meta.get("health_suspended"):
            logger.info(
                "Probe %s: suspension cooldown expired — one probing attempt",
                probe.hostname,
            )
            meta.pop("health_suspended", None)
            meta.pop("health_suspended_at", None)

        blocked = self._login_blocked(probe.probe_id)
        if blocked:
            return {"health": "off", "reason": blocked}

        try:
            proc = await asyncio.wait_for(
                asyncio.to_thread(
                    run_infoblox_ssh,
                    ib_profile,
                    probe.hostname,
                    "show status",
                    timeout=25,
                    retries=0,
                ),
                timeout=35.0,
            )
            combined = (proc.stdout or "") + (proc.stderr or "")
            combined_lower = combined.lower()

            if "permission denied" in combined_lower or "authentication failed" in combined_lower:
                health = "unhealthy"
                reason = "SSH/NIOS authentication failed"
            elif not combined.strip():
                if proc.returncode != 0:
                    health = "unhealthy"
                    reason = f"NIOS CLI returned no output (rc={proc.returncode})"
                else:
                    # rc=0 + empty output can happen on NIOS if the command was
                    # consumed by the shell before reaching the NIOS CLI; still
                    # counts as reachable since the SSH session was established.
                    health = "healthy"
                    reason = "NIOS CLI reachable (empty show status output)"
            else:
                health = "healthy"
                # Include the first non-empty line as a summary in the reason.
                first_line = next((ln.strip() for ln in combined.splitlines() if ln.strip()), "")
                reason = f"NIOS CLI responding — {first_line}" if first_line else "NIOS CLI responding"

        except TimeoutError:
            health = "unhealthy"
            reason = "NIOS CLI health check timed out (35s)"
        except Exception as exc:
            logger.debug("Infoblox health check error for %s", probe.hostname, exc_info=True)
            health = "error"
            reason = f"health check error: {exc}"

        meta["health"] = health
        meta["health_reason"] = reason
        meta["health_checked_at"] = now_str
        if health == "healthy":
            meta.pop("health_consecutive_failures", None)
        else:
            failures = meta.get("health_consecutive_failures", 0) + 1
            meta["health_consecutive_failures"] = failures
            if self._should_suspend(failures, reason):
                _mark_suspended(meta, failures, reason)
                logger.warning(
                    "Probe %s: NIOS health checks suspended after %d failure(s): %s",
                    probe.hostname,
                    failures,
                    reason,
                )
        probe.config = meta
        # Sync status with health outcome.
        if probe.status != "disabled":
            if health == "healthy":
                probe.status = "active"
                probe.last_seen_at = datetime.now(UTC)
            elif health in ("unhealthy", "error"):
                probe.status = "unreachable"
        self._save_health(probe)
        return {"health": health, "reason": meta["health_reason"], "checked_at": now_str}

    async def _run_single_health_check(self, probe) -> dict[str, str]:
        """Execute SSH health check for one probe, persist result.

        Dispatches to :meth:`_infoblox_health_check` for
        ``probe_type == "infoblox"`` probes and falls back to the Linux SSH
        flow for all other types.

        Auth-mode-aware logic (Linux SSH probes)
        ─────────────────────────────────────────
        ControlMaster socket is ALWAYS checked first, regardless of whether a
        password is configured.  The socket represents an already-authenticated
        session that bypasses PAM / Duo MFA entirely — making it both the
        fastest and safest path.

        1. Run ``ssh -O check <hostname>`` (zero-cost, no new connection).
        2. If socket alive → proceed with SSH health check using the socket.
           Skip sshpass so the command stays in BatchMode and avoids any
           interactive auth prompt (including Duo keyboard-interactive steps
           that sshpass cannot handle).
        3. If socket dead + no password configured → return "no_socket"; the
           user must re-establish the ControlMaster manually (MFA is required).
        4. If socket dead + password configured → try password auth (sshpass).
           This covers simple non-MFA password-auth probes.  The failure
           circuit-breaker still applies.
        5. After ``_max_health_failures`` consecutive SSH failures (for
           non-password probes), suspend further attempts to protect against
           Duo / account-lockout on flapping connections.
        """
        if probe.status == "disabled":
            return {"health": "disabled", "reason": "probe is disabled"}

        # Health checking is switched off separately from the probe itself, so
        # an operator can stop the SSH logins against one host without taking
        # it out of verification runs.  Absent means on, so existing probes
        # keep their behaviour.
        if (probe.config or {}).get("health_check_enabled") is False:
            return {"health": "off", "reason": "health checks turned off for this probe"}
        if not global_health_switch(self._store)["enabled"]:
            return {"health": "off", "reason": "health checks are switched off for all probes"}

        # Infoblox probes use a dedicated NIOS CLI health check.
        if getattr(probe, "probe_type", "ssh") == "infoblox":
            return await self._infoblox_health_check(probe)

        # Local probes run in-process — no SSH required, always healthy.
        if _is_local_host(probe.hostname):
            now_str = datetime.now(UTC).isoformat()
            meta = dict(probe.config) if probe.config else {}
            meta["health"] = "healthy"
            meta["health_reason"] = "local probe (no SSH)"
            meta["health_checked_at"] = now_str
            meta.pop("health_consecutive_failures", None)
            meta.pop("health_suspended", None)
            probe.config = meta
            self._save_health(probe)
            return {"health": "healthy", "reason": "local probe (no SSH)", "checked_at": now_str}

        meta = dict(probe.config) if probe.config else {}
        now_str = datetime.now(UTC).isoformat()

        profile = self._get_probe_ssh_profile()
        # Resolve probe password once: per-probe secret_ref takes precedence
        # over the global probe password.  ``None`` ⇒ key-only auth.
        probe_password = self._resolve_probe_password(meta, profile, hostname=probe.hostname)
        # Resolve a per-probe SSH key secret (encrypted at rest).  When present
        # the probe authenticates with this key only — no password is sent.
        probe_key = self._resolve_probe_key(meta, hostname=probe.hostname)
        has_password = bool(probe_password) and not meta.get("key_only") and not probe_key

        # Resolve the effective SSH user so %C hashes consistently with the
        # actual health-check command (user@host determines the socket path).
        effective_user: str = meta.get("user", "") or (profile.user if profile else "")

        # ── Gate 1: SSH path status (ProxyJump-aware) ────────────────────────
        # The gate fires *only* when a ProxyJump is configured but its bastion
        # socket is dead — that's the case where new connections risk MFA
        # lockouts.  Direct connections (no ProxyJump) are not gated; SSH is
        # attempted and ``BatchMode``/``sshpass`` decide how to authenticate.
        path = await self._ssh_path_status(probe.hostname, user=effective_user)

        if not path["proceed"]:
            # No login is attempted here, so a failure streak or suspension
            # must stand: clearing them would let a rejected password be
            # tried again each time the bastion socket comes back.
            meta["health"] = "no_socket"
            meta["health_reason"] = path["no_socket_reason"]
            meta["health_checked_at"] = now_str
            # Check TCP reachability so the status badge reflects whether the
            # host is online even when SSH auth is not yet established.
            if probe.status != "disabled":
                try:
                    tcp_ok = await asyncio.wait_for(self._ssh_reachable(probe.hostname), timeout=6.0)
                    probe.status = "active" if tcp_ok else "unreachable"
                    if tcp_ok:
                        probe.last_seen_at = datetime.now(UTC)
                except Exception:
                    pass
            probe.config = meta
            self._save_health(probe)
            return {"health": "no_socket", "reason": meta["health_reason"], "checked_at": now_str}

        # ── Gate 2: proceed → decide auth mode ───────────────────────────────
        # Note that reaching here does *not* clear a suspension.  ``proceed``
        # only says the SSH path is usable; it says nothing about whether the
        # credentials are still being rejected, which is what the suspension
        # is protecting.  Clearing it here used to defeat the circuit breaker
        # entirely: the flag was dropped every cycle before the check below
        # could ever see it.  A suspension now ends only on a successful
        # check, the cooldown expiring, or an operator resetting it.

        # Skip authentication when:
        #   1. ``key_only`` is set on the probe — the target only accepts
        #      pubkey auth, so sending sshpass + the global probe password
        #      would land on sshd's password prompt and be rejected with
        #      ``exit=5; Permission denied, please try again.`` (the
        #      sshpass-specific failure mode reported in the field).  In
        #      this mode we must force ``BatchMode=yes`` and let the SSH
        #      key authenticate directly.
        #   2. A master session is already authenticated *to the target*
        #      (direct ControlPath alive).  Bastion-only sockets do not
        #      grant target auth — those still need the configured method.
        #   3. A per-probe SSH key secret is configured — authenticate with
        #      that key alone (BatchMode), never a password.
        force_no_password = bool(meta.get("key_only")) or bool(path["auth_inherited"]) or bool(probe_key)

        # ── Suspension check (applies to both auth modes) ───────────────────
        if meta.get("health_suspended") and not self._cooldown_expired(meta):
            reason = self._suspended_reason(meta)
            meta["health"] = "suspended"
            meta["health_reason"] = reason
            meta["health_checked_at"] = now_str
            # TCP reachability needs no credentials, so keep refreshing it:
            # the operator still wants to see the host come back, and that is
            # the signal that resetting the probe is worth trying.
            if probe.status != "disabled":
                try:
                    tcp_ok = await asyncio.wait_for(
                        self._ssh_reachable(probe.hostname),
                        timeout=6.0,
                    )
                    probe.status = "active" if tcp_ok else "unreachable"
                    if tcp_ok:
                        probe.last_seen_at = datetime.now(UTC)
                except Exception:  # noqa: BLE001 — reachability is best-effort
                    pass
            probe.config = meta
            self._save_health(probe)
            return {"health": "suspended", "reason": reason, "checked_at": now_str}

        if meta.get("health_suspended"):
            # Cooldown expired: let exactly one attempt through.  If it fails
            # the counter is already at the limit, so it suspends again
            # immediately and the next window starts.
            logger.info(
                "Probe %s: suspension cooldown expired — one probing attempt",
                probe.hostname,
            )
            meta.pop("health_suspended", None)
            meta.pop("health_suspended_at", None)

        blocked = self._login_blocked(probe.probe_id)
        if blocked:
            return {"health": "off", "reason": blocked}

        # ── Perform SSH health check ─────────────────────────────────────────
        try:
            health, reason = await asyncio.wait_for(
                self._ssh_health_check(
                    probe.hostname,
                    user_override=meta.get("user", ""),
                    force_no_password=force_no_password,
                    password_override=probe_password if has_password else None,
                    key_material=probe_key,
                ),
                timeout=25.0,
            )
            now_str = datetime.now(UTC).isoformat()
            meta["health"] = health
            meta["health_reason"] = reason
            meta["health_checked_at"] = now_str

            if health == "healthy":
                meta.pop("health_consecutive_failures", None)
                meta.pop("health_suspended", None)
                # Sync status: a successful SSH health check proves reachability.
                if probe.status != "disabled":
                    probe.status = "active"
                    probe.last_seen_at = datetime.now(UTC)
            else:
                failures = meta.get("health_consecutive_failures", 0) + 1
                meta["health_consecutive_failures"] = failures
                # Suspend after too many failures whatever the auth mode.
                # Password probes used to be exempt on the grounds that only
                # MFA can lock an account out — backwards: a password replayed
                # at a host that keeps rejecting it is the textbook way to trip
                # a lockout policy or a failed-login alert.  A rejection
                # suspends at once; the threshold is for transient failures.
                if self._should_suspend(failures, reason):
                    _mark_suspended(meta, failures, reason)
                    logger.warning(
                        "Probe %s: health checks suspended after %d consecutive failure(s)",
                        probe.hostname,
                        failures,
                    )
                # Sync status: SSH command failed → mark unreachable.
                if probe.status != "disabled":
                    probe.status = "unreachable"

            probe.config = meta
            self._save_health(probe)
            return {"health": health, "reason": meta["health_reason"], "checked_at": now_str}

        except TimeoutError:
            now_str = datetime.now(UTC).isoformat()
            reason = "SSH health check timed out (25s)"
            failures = meta.get("health_consecutive_failures", 0) + 1
            meta["health"] = "unhealthy"
            meta["health_reason"] = reason
            meta["health_checked_at"] = now_str
            meta["health_consecutive_failures"] = failures
            if self._should_suspend(failures):
                _mark_suspended(meta, failures, reason)
                logger.warning(
                    "Probe %s: health checks suspended after %d consecutive timeout(s)",
                    probe.hostname,
                    failures,
                )
            if probe.status != "disabled":
                probe.status = "unreachable"
            probe.config = meta
            self._save_health(probe)
            return {"health": "unhealthy", "reason": meta["health_reason"], "checked_at": now_str}

        except Exception as exc:
            logger.debug("Probe health check error for %s", probe.hostname, exc_info=True)
            return {"health": "error", "reason": str(exc)}

    async def _loop(self) -> None:
        while True:
            try:
                await self._check_all()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("HealthMonitor cycle failed")
            await asyncio.sleep(self._interval)

    async def _check_all(self) -> None:
        """Run one health-check cycle over all DCs and probes.

        Disabled DCs are written once as DISABLED (no history accumulation)
        and then skipped on subsequent cycles until re-enabled.
        """
        dcs = self._store.dcs.list_dcs(enabled_only=False)
        for dc_cfg in dcs:
            if self._stopping:
                return
            try:
                if not dc_cfg.enabled:
                    existing = self._store.status.get_status(dc_cfg.dc_name)
                    if existing and existing.health == DCHealth.DISABLED:
                        continue
                    record = DCStatusRecord(
                        dc_name=dc_cfg.dc_name,
                        health=DCHealth.DISABLED,
                        last_check_at=datetime.now(UTC),
                        response_time_ms=0.0,
                    )
                    self._store.status.upsert_status(record)
                    continue

                record = await self._check_dc(dc_cfg.dc_name)
                self._store.status.upsert_status(record)
                self._store.status.save_history(record)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Health check failed for DC %s", dc_cfg.dc_name)

        if self._stopping:
            return

        self._probe_check_counter += 1
        probe_every = max(1, self._probe_interval // self._interval)
        if self._probe_check_counter >= probe_every:
            self._probe_check_counter = 0
            await self._check_probes()

        if self._probe_health_enabled and not self._stopping:
            run_health = self._first_cycle
            if not run_health:
                self._probe_health_counter += 1
                health_every = max(1, self._probe_health_interval // self._interval)
                run_health = self._probe_health_counter >= health_every
            if run_health:
                self._probe_health_counter = 0
                await self._check_probe_health()

        self._first_cycle = False

        self._prune_counter += 1
        prune_every = max(1, 3600 // self._interval)
        if self._prune_counter >= prune_every:
            self._prune_counter = 0
            try:
                started = time.monotonic()
                deleted = await asyncio.to_thread(
                    self._store.status.prune_history,
                    retention_days=self._retention_days,
                )
                if deleted:
                    logger.info(
                        "Pruned %d old history entries in %.1fs",
                        deleted,
                        time.monotonic() - started,
                    )
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("History prune failed")

    async def _check_dc(self, dc_name: str) -> DCStatusRecord:
        """Derive DC health from the latest ``dns-eyes verify`` run.

        **Principle**: a DC's health is determined by the results of its
        most recent verification run — the same checks that the CLI
        ``dns-eyes verify <dc>`` executes:

        * All probe checks (``probe_dig_resolver_tcp``,
          ``probe_dig_hostname_bind``, ``probe_dig_instance_fqdn``, etc.)
        * All Infoblox checks (``infoblox_status``, ``infoblox_bgp``,
          ``infoblox_bfd``, etc.)

        The monitor reads the stored ``RunRecord`` for each DC and counts
        passed / failed features across all roles to derive health.

        Health derivation (see :func:`compute_health`):

        * **healthy** — every feature in every role passed
        * **degraded** — more than half the features passed, but not all
        * **critical** — half or fewer features passed
        * **unknown** — no verification run has been recorded yet
        """
        t0 = time.monotonic()
        run_record = self._latest_run_for_dc(dc_name)

        if run_record is None:
            return DCStatusRecord(
                dc_name=dc_name,
                health=DCHealth.UNKNOWN,
                last_check_at=datetime.now(UTC),
                response_time_ms=0.0,
                details={"source": "no verification run found"},
            )

        checks_total, checks_passed, details = self._tally_run(run_record, dc_name)
        elapsed_ms = (time.monotonic() - t0) * 1000
        health = compute_health(checks_passed, checks_total)

        run_ts = run_record.finished_at or run_record.started_at
        details["run_id"] = run_record.run_id
        details["run_status"] = run_record.status
        details["run_at"] = run_ts.isoformat() if run_ts else ""

        return DCStatusRecord(
            dc_name=dc_name,
            health=health,
            checks_total=checks_total,
            checks_passed=checks_passed,
            checks_failed=checks_total - checks_passed,
            last_check_at=datetime.now(UTC),
            response_time_ms=round(elapsed_ms, 2),
            details=details,
        )

    def _latest_run_for_dc(self, dc_name: str):
        """Find the most recent RunRecord that contains results for *dc_name*.

        Tries DC-filtered query first, then falls back to the global latest.
        """
        try:
            run = self._store.runs.latest(dc=dc_name)
            if run and dc_name in run.dcs:
                return run
            run = self._store.runs.latest()
            if run and dc_name in run.dcs:
                return run
        except Exception:
            logger.debug("Could not fetch run for DC %s", dc_name, exc_info=True)
        return None

    @staticmethod
    def _tally_run(run_record, dc_name: str) -> tuple[int, int, dict[str, object]]:
        """Count passed/failed features for *dc_name* across all roles.

        Returns ``(total, passed, details)`` where *details* maps
        ``role:feature_id`` to its status string.
        """
        dc_data = run_record.dcs.get(dc_name)
        if dc_data is None:
            return 0, 0, {"error": f"DC {dc_name} not in run"}

        total = 0
        passed = 0
        details: dict[str, object] = {}

        for role_name, role_rec in (dc_data.roles or {}).items():
            for feat_id, feat_rec in (role_rec.features or {}).items():
                total += 1
                key = f"{role_name}:{feat_id}"
                if feat_rec.status == "success":
                    passed += 1
                    details[key] = "success"
                else:
                    details[key] = feat_rec.message or "failure"

        return total, passed, details

    # ── Probe connectivity ─────────────────────────────────────────

    async def _check_probes(self) -> None:
        """Update probe status by attempting lightweight SSH connectivity.

        Strategy (in order):
        1. ControlMaster socket alive → "active" immediately (no TCP needed).
           This handles ProxyJump/jump-host targets correctly and is the fastest path.
        2. Socket dead but host was healthy within the last 10 minutes → trust the
           recent deep health check; avoid overwriting with a direct-TCP result that
           would fail for jump-host targets.
        3. Fall back to direct TCP banner check for hosts without a recent health result.
        """
        if not hasattr(self._store, "probes"):
            return

        probes = self._store.probes.list_probes()
        for probe in probes:
            if self._stopping:
                return
            if probe.status == "disabled":
                continue
            # Local probes are always reachable — no TCP check needed.
            if _is_local_host(probe.hostname):
                now = datetime.now(UTC)
                probe.status = "active"
                probe.last_seen_at = now
                self._save_reachability(probe)
                continue
            try:
                now = datetime.now(UTC)
                _p_meta = probe.config or {}
                _p_profile = self._get_probe_ssh_profile()
                _p_user: str = _p_meta.get("user", "") or (_p_profile.user if _p_profile else "")

                # 1. ControlMaster socket check — zero-cost, handles ProxyJump.
                # For the lightweight reachability sweep, any live socket
                # (direct or bastion) counts as "reachable".  We do NOT gate
                # here; gating only happens in the deep health check.
                _path = await self._ssh_path_status(probe.hostname, user=_p_user)
                if _path["has_live_socket"]:
                    probe.status = "active"
                    probe.last_seen_at = now
                    self._save_reachability(probe)
                    continue

                # 2. Recent successful deep health check — trust it for 10 min.
                meta = probe.config or {}
                if meta.get("health") == "healthy":
                    checked_str = meta.get("health_checked_at", "")
                    if checked_str:
                        try:
                            from datetime import timedelta

                            checked_dt = datetime.fromisoformat(checked_str)
                            if checked_dt.tzinfo is None:
                                checked_dt = checked_dt.replace(tzinfo=UTC)
                            if (now - checked_dt) < timedelta(minutes=10):
                                probe.status = "active"
                                self._save_reachability(probe)
                                continue
                        except Exception:
                            pass

                # 3. Direct TCP banner check (may fail for jump-host targets).
                reachable = await asyncio.wait_for(
                    self._ssh_reachable(
                        probe.hostname,
                        user=meta.get("user", ""),
                    ),
                    timeout=8.0,
                )
                if reachable:
                    probe.status = "active"
                    probe.last_seen_at = now
                else:
                    probe.status = "unreachable"
                self._save_reachability(probe)
            except asyncio.CancelledError:
                raise
            except TimeoutError:
                probe.status = "unreachable"
                self._save_reachability(probe)
            except Exception:
                logger.debug("Probe check failed for %s", probe.hostname, exc_info=True)

    async def _check_probe_health(self) -> None:
        """Deep probe health check via actual SSH command execution.

        Uses the same ``_run_single_health_check`` path as manual triggers
        so that ``sshpass`` auth and reason capture are consistent.
        """
        if not hasattr(self._store, "probes"):
            return

        for probe_id in [p.probe_id for p in self._store.probes.list_probes()]:
            if self._stopping:
                return
            # Each probe, and the switch for all of them, is read as its turn
            # comes.  Reading everything up front meant a switch flipped
            # mid-cycle did not stop the probes the cycle had not reached.
            if not global_health_switch(self._store)["enabled"]:
                logger.info("Probe health checks are switched off; cycle stopped")
                return
            probe = self._store.probes.get_probe(probe_id)
            if probe is None or probe.status == "disabled":
                continue
            try:
                result = await self._run_single_health_check(probe)
                logger.debug(
                    "Probe %s SSH health: %s (%s)",
                    probe.hostname,
                    result["health"],
                    result.get("reason", ""),
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.debug("Probe health check error for %s", probe.hostname, exc_info=True)

    async def _ssh_health_check(
        self,
        hostname: str,
        *,
        user_override: str = "",
        force_no_password: bool = False,
        password_override: str | None = None,
        key_material: str | None = None,
    ) -> tuple[str, str]:
        """Attempt a real SSH connection and run ``echo ok``.

        Returns ``("healthy", "")`` on success or ``("unhealthy", reason)``
        on failure.  Uses the probe SSH profile from ``ssh_profiles.yaml``
        when available (supports ``sshpass`` for password-authenticated hosts).

        Parameters
        ----------
        force_no_password:
            When *True*, skip sshpass entirely even if the profile has a
            password configured.  Set this when the ControlMaster socket is
            confirmed alive — the multiplexed connection inherits the master's
            authenticated session and must not attempt re-authentication (which
            would trigger Duo prompts that sshpass cannot satisfy).
        key_material:
            An SSH private key (from an encrypted ``ssh_key`` secret).  When
            provided it is written to an ephemeral 0600 temp file for the life
            of the ``ssh`` process and passed via ``-i`` with
            ``IdentitiesOnly=yes``; the file is removed immediately after.
        """
        from dns_eyes.security import ephemeral_key_file

        if key_material:
            # Materialise the decrypted key only for the duration of this check.
            with ephemeral_key_file(key_material) as key_path:
                return await self._ssh_health_check_inner(
                    hostname,
                    user_override=user_override,
                    force_no_password=True,
                    password_override=None,
                    identity_override=str(key_path),
                )
        return await self._ssh_health_check_inner(
            hostname,
            user_override=user_override,
            force_no_password=force_no_password,
            password_override=password_override,
            identity_override=None,
        )

    async def _ssh_health_check_inner(
        self,
        hostname: str,
        *,
        user_override: str = "",
        force_no_password: bool = False,
        password_override: str | None = None,
        identity_override: str | None = None,
    ) -> tuple[str, str]:
        proc = None
        env = None
        try:
            profile = self._get_probe_ssh_profile()
            cmd = self._build_ssh_health_cmd(
                hostname,
                profile,
                user_override=user_override,
                force_no_password=force_no_password,
                password_override=password_override,
                identity_override=identity_override,
            )
            if not force_no_password:
                # Use the explicitly-resolved password (per-probe ref or global
                # fallback) when provided; otherwise let the profile decide.
                secret = (
                    password_override
                    if password_override is not None
                    else (profile.sshpass_secret() if profile else None)
                )
                if secret and shutil.which("sshpass"):
                    import os as _os

                    env = {**_os.environ, "SSHPASS": secret}

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            self._track(proc)
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=20.0)
            self._untrack(proc)

            stdout_s = stdout.decode("utf-8", errors="replace").strip()
            stderr_s = stderr.decode("utf-8", errors="replace").strip()

            if proc.returncode == 0 and "ok" in stdout_s:
                return ("healthy", "")

            reason_parts: list[str] = []
            if proc.returncode != 0:
                reason_parts.append(f"exit={proc.returncode}")
            if stderr_s:
                reason_parts.append(stderr_s[:200])
            elif stdout_s and "ok" not in stdout_s:
                reason_parts.append(f"unexpected output: {stdout_s[:100]}")
            return ("unhealthy", "; ".join(reason_parts) or "unknown failure")

        except asyncio.CancelledError:
            _kill_proc(proc)
            if proc:
                self._untrack(proc)
            raise
        except TimeoutError:
            _kill_proc(proc)
            if proc:
                self._untrack(proc)
            return ("unhealthy", "SSH command timed out (20s)")
        except Exception as exc:
            _kill_proc(proc)
            if proc:
                self._untrack(proc)
            return ("unhealthy", str(exc)[:200])

    @staticmethod
    def _build_ssh_health_cmd(
        hostname: str,
        profile,
        *,
        user_override: str = "",
        force_no_password: bool = False,
        password_override: str | None = None,
        identity_override: str | None = None,
    ) -> list[str]:
        """Build the SSH command list for a health check.

        We deliberately do NOT add ``-o ServerAliveInterval`` / ``-o ServerAliveCountMax``
        here. SSH command-line ``-o`` options override ``~/.ssh/config`` settings, so if
        we added aggressive values (e.g. 5 s / 2 count = 10 s tolerance) they would be
        inherited by any ControlPersist master that this call creates — overriding the
        user's own config (e.g. ``ServerAliveInterval 30 ServerAliveCountMax 10``) and
        making the long-lived master fragile. The asyncio-level timeout is the safety net.

        ``ConnectTimeout`` is set short (12 s) so it always fires before the
        ``asyncio.wait_for(proc.communicate(), timeout=20)`` guard.

        Parameters
        ----------
        force_no_password:
            When *True*, treat the profile as if no password is configured —
            ``BatchMode=yes`` is used and sshpass is not added.  This is the
            correct mode when a ControlMaster socket is confirmed alive:
            the mux slave inherits the master's session and must not attempt
            any authentication (doing so would trigger Duo keyboard-interactive
            that sshpass cannot satisfy, causing ``exit=5 Permission denied``).
        """
        if profile is not None:
            # Decide which secret value to feed probe_ssh_prefix:
            # - force_no_password=True → "" so BatchMode=yes (no auth attempt)
            # - else: explicit per-probe override if given, otherwise fall back
            #   to the profile's own sshpass_secret().
            if force_no_password:
                secret: str | None = ""
            elif password_override is not None:
                secret = password_override
            else:
                secret = profile.sshpass_secret()
            from dns_eyes.agents.ssh_exec import probe_ssh_prefix
            from dns_eyes.targets.profiles import ssh_target_spec

            prefix = probe_ssh_prefix(profile, host=hostname, secret=secret)
            user = user_override or profile.user
            target = ssh_target_spec(user, hostname)
            # Override ConnectTimeout to be safely below the asyncio timeout (20 s).
            # probe_ssh_prefix uses ConnectTimeout=25 which would race with it.
            extra = ["-o", "ConnectTimeout=12"]
            # A per-probe key secret was materialised to a temp file — force
            # pubkey auth with only that identity so we don't spray other keys.
            if identity_override:
                extra += [
                    "-i",
                    identity_override,
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "PreferredAuthentications=publickey",
                ]
            cmd = list(prefix) + extra + [target, "--", "echo", "ok"]
            # sshpass is only added when actually using password auth.
            if not force_no_password and secret and shutil.which("sshpass"):
                cmd = ["sshpass", "-e"] + cmd
            return cmd

        base = [
            "ssh",
            "-o",
            "ConnectTimeout=12",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "BatchMode=yes",
        ]
        if identity_override:
            base += [
                "-i",
                identity_override,
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "PreferredAuthentications=publickey",
            ]
        return base + [hostname, "echo", "ok"]

    async def _resolve_ssh_host(self, alias: str) -> tuple[str, int]:
        """Resolve an SSH config alias to (hostname, port) via ``ssh -G``.

        ``ssh -G <alias>`` prints the fully resolved config (HostName, Port,
        ProxyJump, etc.) without establishing a connection.  If the alias is
        already a valid hostname/IP, ``ssh -G`` simply echoes it back.

        Returns the original (alias, 22) if resolution fails.
        """
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "ssh",
                "-G",
                alias,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            self._track(proc)
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            self._untrack(proc)
            resolved_host = alias
            resolved_port = 22
            for line in stdout.decode(errors="replace").splitlines():
                parts = line.split(None, 1)
                if len(parts) != 2:
                    continue
                key, val = parts[0].lower(), parts[1]
                if key == "hostname":
                    resolved_host = val
                elif key == "port":
                    try:
                        resolved_port = int(val)
                    except ValueError:
                        pass
            return resolved_host, resolved_port
        except Exception:
            _kill_proc(proc)
            if proc:
                self._untrack(proc)
            return alias, 22

    async def _ssh_reachable(self, hostname: str, *, port: int = 22, **_kw: object) -> bool:
        """Check SSH reachability via TCP banner handshake only.

        If *hostname* looks like an SSH config alias (no dots and no colons),
        it is first resolved via ``ssh -G`` to discover the real HostName and
        Port configured in ``~/.ssh/config``.  This handles aliases like
        ``nrt-jump`` that are not DNS-resolvable.

        Then opens a TCP connection, reads the first line, and verifies it
        starts with ``SSH-``.  **No authentication is performed**, so this
        never creates a shell session, produces no audit trail / dirty data
        on the target, and immediately releases the socket.

        Resource impact: one short-lived TCP connection per check, closed
        within ~5 s even in the worst case.
        """
        actual_host = hostname
        actual_port = port
        if "." not in hostname and ":" not in hostname:
            actual_host, actual_port = await self._resolve_ssh_host(hostname)
            logger.debug(
                "Resolved SSH alias %s -> %s:%d",
                hostname,
                actual_host,
                actual_port,
            )
        writer = None
        try:
            reader, writer = await asyncio.open_connection(actual_host, actual_port)
            banner = await asyncio.wait_for(reader.readline(), timeout=5.0)
            writer.close()
            await writer.wait_closed()
            return banner.startswith(b"SSH-")
        except Exception:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
            return False


def _kill_proc(proc: asyncio.subprocess.Process | None) -> None:
    """Best-effort kill a subprocess, ignoring race conditions."""
    if proc is None or proc.returncode is not None:
        return
    try:
        proc.kill()
    except (ProcessLookupError, OSError):
        pass
