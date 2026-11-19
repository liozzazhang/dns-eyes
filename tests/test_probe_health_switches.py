"""Operators can stop the periodic probe logins, per probe or all at once.

The circuit breaker in ``health_monitor`` is automatic and reactive: it stops
a probe only after it has already failed.  These switches are the manual
half — the thing you reach for when an account is about to lock out and you
need the logins to stop *now*, without waiting for a threshold and without
taking the probe out of verification runs.

Everything here goes through the real app so the wiring is covered too: a
switch that flips a field the monitor does not read is worse than no switch,
because it reports success while the logins continue.
"""

from __future__ import annotations

import asyncio
import subprocess
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from dns_eyes.api.app import create_app
from dns_eyes.api.auth import hash_password
from dns_eyes.config.loader import DnsEyesConfig
from dns_eyes.config.models import AuthSource, ProbeRecord, UserRecord, UserRole
from dns_eyes.engine.health_monitor import (
    GLOBAL_HEALTH_SWITCH,
    HealthMonitor,
    clear_suspension,
    global_health_switch,
)
from dns_eyes.store.sqlite import SQLiteStore
from dns_eyes.targets.profiles import InfobloxSSHProfile


@pytest.fixture()
def store(tmp_path) -> SQLiteStore:
    s = SQLiteStore(str(tmp_path / "switches.db"))
    yield s
    s.close()


@pytest.fixture()
def client(tmp_path, store: SQLiteStore):
    cfg = DnsEyesConfig.model_validate(
        {
            "store": {"backend": "sqlite", "sqlite": {"path": str(tmp_path / "switches.db")}},
            # auto_seed would import the repo's real DCs and their probes, so the
            # counts below would drift with config/verify.yaml.  The app's own
            # monitor must not log in behind the tests' backs; they run their own.
            "portal": {
                "enabled": True,
                "auto_seed": False,
                "secret_key": "test-secret-key-for-switch-tests",
                "probe_health_enabled": False,
            },
            "auth": {"admin_email": "admin@test.com"},
        }
    )
    app = create_app(config=cfg, store_override=store)
    store.users.save_user(
        UserRecord(
            email="ops@test.com",
            display_name="ops",
            role=UserRole.ADMIN,
            password_hash=hash_password("ops-password"),
            auth_source=AuthSource.LOCAL,
        )
    )
    with TestClient(app) as c:
        resp = c.post(
            "/api/auth/login",
            json={"email": "ops@test.com", "password": "ops-password"},
        )
        assert resp.status_code == 200, resp.text
        c.headers["Authorization"] = f"Bearer {resp.json()['access_token']}"
        yield c


def _probe(store: SQLiteStore, probe_id: str, *, probe_type: str = "ssh", **config) -> ProbeRecord:
    record = ProbeRecord(
        probe_id=probe_id,
        hostname=f"{probe_id}.example.com",
        dc="DFW14",
        region="nam",
        status="active",
        probe_type=probe_type,
        config=config or {},
    )
    store.probes.save_probe(record)
    return record


def _config(store: SQLiteStore, probe_id: str) -> dict:
    return store.probes.get_probe(probe_id).config or {}


def _set(store: SQLiteStore, probe_id: str, **config) -> None:
    """Change a probe the way an operator does: read, change, save."""
    probe = store.probes.get_probe(probe_id)
    probe.config = {**(probe.config or {}), **config}
    store.probes.save_probe(probe)


def _now() -> str:
    return datetime.now(UTC).isoformat()


_USABLE_PATH = {"proceed": True, "auth_inherited": False, "has_live_socket": False, "no_socket_reason": ""}


def _monitor_that_counts_logins(
    store: SQLiteStore,
    *,
    outcome=("healthy", ""),
    before_login=None,
    during_login=None,
):
    """A monitor whose only observable effect is the login attempts it makes.

    ``before_login`` runs while the check is looking up the SSH path, which
    is the last await before the login; ``during_login`` runs mid-login.
    """
    monitor = HealthMonitor(store)
    attempts: list[str] = []

    async def attempt(hostname, **kwargs):
        attempts.append(hostname)
        if during_login:
            during_login()
        return outcome

    async def path_is_usable(hostname, user=""):
        if before_login:
            before_login()
        return dict(_USABLE_PATH)

    monitor._ssh_health_check = attempt
    monitor._ssh_path_status = path_is_usable
    monitor._ssh_reachable = lambda hostname: _true()
    monitor._get_probe_ssh_profile = lambda: None
    monitor._resolve_probe_password = lambda *a, **k: "probe-password"
    monitor._resolve_probe_key = lambda *a, **k: None
    return monitor, attempts


async def _true() -> bool:
    return True


def _check(monitor: HealthMonitor, store: SQLiteStore, probe_id: str) -> dict:
    return asyncio.run(monitor._run_single_health_check(store.probes.get_probe(probe_id)))


class TestTheSwitchActuallyStopsLogins:
    """The flag is only worth anything if the monitor obeys it."""

    @pytest.mark.asyncio()
    async def test_a_probe_with_checks_off_is_never_logged_into(self, store):
        probe = _probe(store, "off", health_check_enabled=False)
        monitor, attempts = _monitor_that_counts_logins(store)

        result = await monitor._run_single_health_check(probe)

        assert attempts == []
        assert result["health"] == "off"

    @pytest.mark.asyncio()
    async def test_a_probe_with_checks_on_is_logged_into(self, store):
        probe = _probe(store, "on", health_check_enabled=True)
        monitor, attempts = _monitor_that_counts_logins(store)

        await monitor._run_single_health_check(probe)

        assert attempts == ["on.example.com"]

    @pytest.mark.asyncio()
    async def test_a_probe_predating_the_flag_keeps_checking(self, store):
        """Absent must mean on, or an upgrade silently blinds every probe."""
        probe = _probe(store, "legacy")
        assert "health_check_enabled" not in (probe.config or {})
        monitor, attempts = _monitor_that_counts_logins(store)

        await monitor._run_single_health_check(probe)

        assert attempts == ["legacy.example.com"]

    @pytest.mark.asyncio()
    async def test_a_dead_bastion_socket_does_not_lift_a_suspension(self, store):
        """No login happens then, so there is nothing to reset the streak."""
        _probe(
            store,
            "p",
            health_suspended=True,
            health_suspended_at=_now(),
            health_consecutive_failures=1,
        )
        monitor, attempts = _monitor_that_counts_logins(store)
        paths = iter(
            [
                {**_USABLE_PATH, "proceed": False, "no_socket_reason": "bastion socket down"},
                dict(_USABLE_PATH),
            ]
        )

        async def bastion_drops_then_returns(hostname, user=""):
            return next(paths)

        monitor._ssh_path_status = bastion_drops_then_returns
        for _ in range(2):
            await monitor._run_single_health_check(store.probes.get_probe("p"))

        assert attempts == []
        assert _config(store, "p")["health_suspended"] is True


class TestAChangeMadeDuringACheckSticks:
    """An operator acts while a check is in flight, which takes seconds.

    The check holds its own copy of the probe the whole time, and saving a
    probe replaces the row — so unless the monitor takes care, the check's
    result puts back whatever the operator just changed.  Switching a probe
    off is exactly what gets done while it is failing.
    """

    @pytest.mark.asyncio()
    async def test_switching_a_probe_off_mid_login_is_not_undone(self, store):
        _probe(store, "p")
        monitor, _ = _monitor_that_counts_logins(
            store,
            during_login=lambda: _set(store, "p", health_check_enabled=False),
        )

        await monitor._run_single_health_check(store.probes.get_probe("p"))

        assert _config(store, "p")["health_check_enabled"] is False
        assert _config(store, "p")["health"] == "healthy"

    @pytest.mark.asyncio()
    async def test_switching_a_probe_off_just_before_the_login_stops_it(self, store):
        _probe(store, "p")
        monitor, attempts = _monitor_that_counts_logins(
            store,
            before_login=lambda: _set(store, "p", health_check_enabled=False),
        )

        result = await monitor._run_single_health_check(store.probes.get_probe("p"))

        assert attempts == []
        assert result["health"] == "off"

    @pytest.mark.asyncio()
    async def test_switching_all_off_mid_cycle_stops_the_probes_not_yet_reached(self, store):
        for name in ("a", "b", "c"):
            _probe(store, name)
        monitor, attempts = _monitor_that_counts_logins(
            store,
            during_login=lambda: store.probes.save_setting(
                GLOBAL_HEALTH_SWITCH,
                {"enabled": False},
            ),
        )

        await monitor._check_probe_health()

        assert len(attempts) == 1

    @pytest.mark.asyncio()
    async def test_a_reset_mid_login_is_not_overwritten_by_the_failure(self, store):
        """The in-flight check carries the old streak; writing it back would
        count this failure on top and suspend the probe just reset."""
        _probe(store, "p", health_consecutive_failures=2)

        def operator_resets():
            probe = store.probes.get_probe("p")
            probe.config = clear_suspension(dict(probe.config))
            store.probes.save_probe(probe)

        monitor, _ = _monitor_that_counts_logins(
            store,
            outcome=("unhealthy", "Connection timed out"),
            during_login=operator_resets,
        )

        await monitor._run_single_health_check(store.probes.get_probe("p"))

        config = _config(store, "p")
        assert "health_consecutive_failures" not in config
        assert not config.get("health_suspended")

    @pytest.mark.asyncio()
    async def test_the_reachability_sweep_does_not_undo_a_switch(self, store):
        _probe(store, "p")
        monitor, _ = _monitor_that_counts_logins(store)

        async def reachable_while_operator_switches_off(hostname, user=""):
            _set(store, "p", health_check_enabled=False)
            return True

        monitor._ssh_reachable = reachable_while_operator_switches_off

        await monitor._check_probes()

        assert _config(store, "p")["health_check_enabled"] is False
        assert store.probes.get_probe("p").status == "active"


class TestInfobloxProbes:
    """NIOS probes log in with the Grid's admin account; same rules apply.

    Only ``subprocess.run`` is replaced, so the count is of real ``ssh``
    invocations, retries inside ``run_infoblox_ssh`` included.
    """

    @staticmethod
    def _monitor(store, monkeypatch, *, output="Permission denied, please try again.\n"):
        from dns_eyes.agents import ssh_exec

        logins: list[list[str]] = []

        def ssh(args, **kwargs):
            logins.append(args)
            return subprocess.CompletedProcess(args=args, returncode=255, stdout=output, stderr="")

        monkeypatch.setattr(ssh_exec.subprocess, "run", ssh)
        monkeypatch.setattr(ssh_exec, "_INFOBLOX_SSH_RETRY_DELAY", 0)
        monitor = HealthMonitor(store)
        profile = InfobloxSSHProfile(
            user="admin",
            ssh_config=None,
            identity_file=None,
            proxy_jump=None,
            password_env=None,
            password=None,
            password_file=None,
            extra_ssh_options=(),
        )
        monitor._get_infoblox_ssh_profile = lambda dc="": profile
        return monitor, logins

    def test_a_rejected_login_is_one_attempt_and_suspends(self, store, monkeypatch):
        _probe(store, "ib", probe_type="infoblox")
        monitor, logins = self._monitor(store, monkeypatch)

        for _ in range(5):
            _check(monitor, store, "ib")

        assert len(logins) == 1
        assert _config(store, "ib")["health_suspended"] is True

    def test_other_failures_get_the_threshold(self, store, monkeypatch):
        """Only a rejection skips the threshold; a timeout says nothing
        about the credential."""
        _probe(store, "ib", probe_type="infoblox")
        monitor, logins = self._monitor(store, monkeypatch, output="")

        for _ in range(5):
            _check(monitor, store, "ib")

        assert len(logins) == 3

    def test_both_switches_stop_it(self, store, monkeypatch):
        _probe(store, "off", probe_type="infoblox", health_check_enabled=False)
        _probe(store, "on", probe_type="infoblox")
        monitor, logins = self._monitor(store, monkeypatch)

        _check(monitor, store, "off")
        store.probes.save_setting(GLOBAL_HEALTH_SWITCH, {"enabled": False})
        _check(monitor, store, "on")

        assert logins == []


class TestTheApi:
    def test_one_probe_can_be_switched_off_without_touching_the_others(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _probe(store, "a")
        _probe(store, "b")

        resp = client.post("/api/probes/a/scheduled-health-checks", json={"enabled": False})

        assert resp.status_code == 200, resp.text
        assert _config(store, "a")["health_check_enabled"] is False
        assert "health_check_enabled" not in _config(store, "b")

    def test_switching_back_on_also_clears_the_suspension(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        """Otherwise the probe stays dark and the switch looks broken."""
        _probe(
            store,
            "stuck",
            health_check_enabled=False,
            health_suspended=True,
            health_suspended_at="2026-09-01T00:00:00+00:00",
            health_consecutive_failures=7,
        )

        resp = client.post("/api/probes/stuck/scheduled-health-checks", json={"enabled": True})

        assert resp.status_code == 200, resp.text
        config = _config(store, "stuck")
        assert config["health_check_enabled"] is True
        assert "health_suspended" not in config
        assert "health_consecutive_failures" not in config

    def test_resume_clears_a_suspension_without_changing_the_switch(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _probe(
            store,
            "stuck",
            health_suspended=True,
            health_suspended_at="2026-09-01T00:00:00+00:00",
            health_consecutive_failures=7,
        )

        resp = client.post("/api/probes/stuck/scheduled-health-checks/resume")

        assert resp.status_code == 200, resp.text
        config = _config(store, "stuck")
        assert "health_suspended" not in config
        assert "health_consecutive_failures" not in config

    def test_a_resumed_probe_is_logged_into_again(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        """The round trip that matters: suspended, resumed, checking again."""
        _probe(
            store,
            "stuck",
            health_suspended=True,
            health_suspended_at="2026-09-01T00:00:00+00:00",
            health_consecutive_failures=7,
        )
        monitor, attempts = _monitor_that_counts_logins(store)

        client.post("/api/probes/stuck/scheduled-health-checks/resume")
        _check(monitor, store, "stuck")

        assert attempts == ["stuck.example.com"]

    def test_an_unknown_probe_is_a_404_not_a_crash(self, client: TestClient):
        assert (
            client.post(
                "/api/probes/nope/scheduled-health-checks",
                json={"enabled": False},
            ).status_code
            == 404
        )
        assert (
            client.post(
                "/api/probes/nope/scheduled-health-checks/resume",
            ).status_code
            == 404
        )

    def test_a_viewer_cannot_turn_health_checks_off(
        self,
        client: TestClient,
        store: SQLiteStore,
        tmp_path,
    ):
        """Disabling every probe's health check is not a read operation.

        Enforced by the ``/api/probes`` prefix rule in ``rbac.py``, not by the
        route decorator — dropping that rule is what makes this fail.
        """
        _probe(store, "a")
        store.users.save_user(
            UserRecord(
                email="viewer@test.com",
                display_name="viewer",
                role=UserRole.VIEWER,
                password_hash=hash_password("viewer-password"),
                auth_source=AuthSource.LOCAL,
            )
        )
        token = client.post(
            "/api/auth/login",
            json={"email": "viewer@test.com", "password": "viewer-password"},
        ).json()["access_token"]

        resp = client.post(
            "/api/probes/scheduled-health-checks",
            json={"enabled": False},
            headers={"Authorization": f"Bearer {token}"},
        )

        assert resp.status_code == 403, resp.text
        assert global_health_switch(store)["enabled"] is True

    def test_the_toggle_is_not_confusable_with_running_a_check_now(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        """``/health-check`` runs one; ``/scheduled-health-checks`` turns them off.

        These were one letter apart at first.  Pinning both paths here means
        renaming either one breaks a test rather than quietly turning a
        "check everything now" button into a "stop checking anything" button.
        """
        _probe(store, "a")

        client.post("/api/probes/scheduled-health-checks", json={"enabled": False})

        assert global_health_switch(store)["enabled"] is False
        # The trigger endpoint exists and is a different route.
        assert client.post("/api/probes/health-check").status_code != 404


class TestTheSwitchForAllProbes:
    """One stored switch, not a flag stamped onto each probe.

    Stamping each probe missed every probe created or re-imported while
    the switch was off, and switching back on overwrote the probes an
    operator had turned off one by one.
    """

    def test_off_leaves_each_probes_own_setting_alone(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _probe(store, "a")
        _probe(store, "b", health_check_enabled=False)

        resp = client.post("/api/probes/scheduled-health-checks", json={"enabled": False})

        assert resp.status_code == 200, resp.text
        assert resp.json()["enabled"] is False
        assert "health_check_enabled" not in _config(store, "a")
        assert _config(store, "b")["health_check_enabled"] is False

    def test_off_covers_probes_added_afterwards(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _probe(store, "before")
        client.post("/api/probes/scheduled-health-checks", json={"enabled": False})
        _probe(store, "after")
        monitor, attempts = _monitor_that_counts_logins(store)

        results = [_check(monitor, store, pid)["health"] for pid in ("before", "after")]

        assert attempts == []
        assert results == ["off", "off"]

    def test_back_on_returns_each_probe_to_its_own_setting(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _probe(store, "kept-off", health_check_enabled=False)
        _probe(store, "default")
        client.post("/api/probes/scheduled-health-checks", json={"enabled": False})
        client.post("/api/probes/scheduled-health-checks", json={"enabled": True})
        monitor, attempts = _monitor_that_counts_logins(store)

        for pid in ("kept-off", "default"):
            _check(monitor, store, pid)

        assert attempts == ["default.example.com"]

    def test_its_state_is_reported_with_the_config_file_setting(
        self,
        client: TestClient,
    ):
        client.post("/api/probes/scheduled-health-checks", json={"enabled": False})

        resp = client.get("/api/probes/scheduled-health-checks")

        assert resp.status_code == 200, resp.text
        state = resp.json()
        assert state["enabled"] is False
        assert state["changed_by"] == "ops@test.com"
        assert state["config_file_enabled"] is False
        assert state["max_failures"] == 3


class TestEditingAProbe:
    """The edit form posts back the config as the page loaded it.

    That copy can predate a suspension or a switch flipped since, and a
    PATCH replaces the whole config — so those keys are kept as stored.
    """

    def test_an_edit_does_not_lift_a_suspension_or_undo_a_switch_off(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _probe(
            store,
            "p",
            user="old-user",
            health_check_enabled=False,
            health_suspended=True,
            health_suspended_at=_now(),
            health_consecutive_failures=1,
        )

        resp = client.patch("/api/probes/p", json={"config": {"user": "new-user"}})

        assert resp.status_code == 200, resp.text
        config = _config(store, "p")
        assert config["user"] == "new-user"
        assert config["health_check_enabled"] is False
        assert config["health_suspended"] is True
        assert config["health_consecutive_failures"] == 1

    def test_an_edit_does_not_put_back_state_cleared_since(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _probe(store, "p", user="old-user")

        client.patch(
            "/api/probes/p",
            json={
                "config": {
                    "user": "new-user",
                    "health_check_enabled": False,
                    "health_suspended": True,
                }
            },
        )

        config = _config(store, "p")
        assert config["user"] == "new-user"
        assert "health_check_enabled" not in config
        assert "health_suspended" not in config
