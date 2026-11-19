"""Tests for the HealthMonitor background engine."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from dns_eyes.config.models import (
    DCConfigRecord,
    DCHealth,
    DCRecord,
    DCStatusRecord,
    FeatureRecord,
    RoleRecord,
    RunRecord,
)
from dns_eyes.engine.health_monitor import HealthMonitor, compute_health
from dns_eyes.store.sqlite import SQLiteStore


@pytest.fixture()
def store(tmp_path) -> SQLiteStore:
    s = SQLiteStore(tmp_path / "test_hm.db")
    yield s
    s.close()


class TestProbeCredentialCircuitBreaker:
    """Failed probe logins must stop, not repeat forever.

    A probe whose credentials are being rejected is the case where retrying
    is most harmful: every cycle is another failed authentication against a
    real account, which is what trips lockout policies and floods security
    alerting.  So a rejection stops the logins at once, while failures that
    say nothing about the credential — timeouts, a host that is down — get
    the threshold.  Both auth modes are covered because the original breaker
    exempted password probes — exactly backwards.
    """

    REJECTED = "Permission denied, please try again."
    TIMED_OUT = "ssh: connect to host probe-1 port 22: Connection timed out"

    @staticmethod
    def _monitor(
        store: SQLiteStore,
        *,
        password: str | None,
        resume_after: int = 21600,
        failure: str = REJECTED,
    ):
        from dns_eyes.config.models import ProbeRecord

        store.probes.save_probe(
            ProbeRecord(
                probe_id="p1",
                hostname="probe-1",
                dc="DFW14",
                region="nam",
                status="active",
            )
        )
        monitor = HealthMonitor(
            store,
            probe_health_max_failures=3,
            probe_health_resume_after=resume_after,
        )
        attempts: list[str] = []

        async def path_is_usable(hostname, user=""):
            # No ProxyJump: the common case, and the one where the gate that
            # used to clear the suspension always fired.
            return {"proceed": True, "auth_inherited": False, "has_live_socket": False, "no_socket_reason": ""}

        async def login_always_fails(hostname, **kwargs):
            attempts.append(hostname)
            return ("unhealthy", failure)

        async def host_is_down(hostname):
            return False

        monitor._ssh_path_status = path_is_usable
        monitor._ssh_health_check = login_always_fails
        monitor._ssh_reachable = host_is_down
        monitor._get_probe_ssh_profile = lambda: None
        monitor._resolve_probe_password = lambda *a, **k: password
        monitor._resolve_probe_key = lambda *a, **k: None
        return monitor, attempts

    async def _cycles(self, monitor, store, count: int) -> None:
        for _ in range(count):
            await monitor._run_single_health_check(store.probes.get_probe("p1"))

    @pytest.mark.asyncio()
    @pytest.mark.parametrize("password", ["probe-password", None], ids=["password-auth", "key-or-mfa-auth"])
    async def test_a_rejected_credential_is_tried_once(self, store, password):
        monitor, attempts = self._monitor(store, password=password)

        await self._cycles(monitor, store, 20)

        assert len(attempts) == 1, f"20 cycles produced {len(attempts)} logins"
        assert (store.probes.get_probe("p1").config or {}).get("health") == "suspended"

    @pytest.mark.asyncio()
    @pytest.mark.parametrize("password", ["probe-password", None], ids=["password-auth", "key-or-mfa-auth"])
    async def test_other_failures_stop_at_the_failure_limit(self, store, password):
        monitor, attempts = self._monitor(
            store,
            password=password,
            failure=self.TIMED_OUT,
        )

        await self._cycles(monitor, store, 20)

        assert len(attempts) == 3, f"20 cycles produced {len(attempts)} logins"
        assert (store.probes.get_probe("p1").config or {}).get("health") == "suspended"

    @pytest.mark.asyncio()
    async def test_a_suspended_probe_still_reports_reachability(self, store):
        """Status must stay live while auth is suspended — a TCP check needs
        no credentials, and the host coming back is the cue to reset."""
        monitor, _ = self._monitor(store, password="probe-password")

        await self._cycles(monitor, store, 5)

        assert store.probes.get_probe("p1").status == "unreachable"

    @pytest.mark.asyncio()
    async def test_the_cooldown_releases_exactly_one_attempt(self, store):
        import asyncio

        monitor, attempts = self._monitor(store, password="pw", resume_after=1)
        await self._cycles(monitor, store, 5)
        assert len(attempts) == 1

        await asyncio.sleep(1.1)
        await self._cycles(monitor, store, 2)

        assert len(attempts) == 2, "cooldown must be half-open, not wide open"

    @pytest.mark.asyncio()
    async def test_a_probe_suspended_by_an_older_build_is_not_released_at_once(self, store):
        """Upgrading must not fire a burst of logins at every stuck probe."""
        monitor, attempts = self._monitor(store, password="pw")
        probe = store.probes.get_probe("p1")
        # No ``health_suspended_at``: how the previous build recorded it.
        probe.config = {"health_suspended": True, "health_consecutive_failures": 9}
        store.probes.save_probe(probe)

        await self._cycles(monitor, store, 3)

        assert attempts == []


class TestComputeHealth:
    def test_healthy(self):
        assert compute_health(5, 5) == DCHealth.HEALTHY

    def test_degraded(self):
        assert compute_health(3, 5) == DCHealth.DEGRADED

    def test_critical(self):
        assert compute_health(1, 5) == DCHealth.CRITICAL

    def test_unknown_zero_checks(self):
        assert compute_health(0, 0) == DCHealth.UNKNOWN

    def test_all_failed(self):
        assert compute_health(0, 3) == DCHealth.CRITICAL

    def test_exactly_half(self):
        assert compute_health(2, 4) == DCHealth.CRITICAL

    def test_just_above_half(self):
        assert compute_health(3, 4) == DCHealth.DEGRADED

    def test_just_below_half(self):
        assert compute_health(1, 4) == DCHealth.CRITICAL


class TestHealthMonitorLifecycle:
    @pytest.mark.asyncio
    async def test_start_stop(self, store: SQLiteStore):
        monitor = HealthMonitor(store, interval=60)
        assert not monitor.running

        await monitor.start()
        assert monitor.running

        await monitor.stop()
        assert not monitor.running

    @pytest.mark.asyncio
    async def test_double_start(self, store: SQLiteStore):
        monitor = HealthMonitor(store, interval=60)
        await monitor.start()
        await monitor.start()
        assert monitor.running
        await monitor.stop()

    @pytest.mark.asyncio
    async def test_stop_when_not_started(self, store: SQLiteStore):
        monitor = HealthMonitor(store, interval=60)
        await monitor.stop()
        assert not monitor.running


def _save_run(store: SQLiteStore, dc: str, **features: str) -> None:
    store.runs.save(
        RunRecord(
            status="success",
            dc_filter=dc,
            dcs={
                dc: DCRecord(
                    dc=dc,
                    status="success",
                    roles={
                        "ns": RoleRecord(
                            role="ns",
                            status="success",
                            features={fid: FeatureRecord(feature_id=fid, status=st) for fid, st in features.items()},
                        ),
                    },
                )
            },
        )
    )


class TestHealthMonitorCheck:
    @pytest.mark.asyncio
    async def test_check_dc_from_latest_run(self, store: SQLiteStore):
        _save_run(store, "dfw14", infoblox_bgp="success")
        monitor = HealthMonitor(store, interval=60)
        result = await monitor._check_dc("dfw14")
        assert result.dc_name == "dfw14"
        assert result.health == DCHealth.HEALTHY
        assert result.checks_passed == 1
        assert result.response_time_ms is not None

    @pytest.mark.asyncio
    async def test_check_dc_without_run_is_unknown(self, store: SQLiteStore):
        monitor = HealthMonitor(store, interval=60)
        result = await monitor._check_dc("dfw14")
        assert result.health == DCHealth.UNKNOWN
        assert result.response_time_ms == 0.0

    @pytest.mark.asyncio
    async def test_check_all_marks_disabled_dc(self, store: SQLiteStore):
        store.dcs.save_dc(DCConfigRecord(dc_name="dfw14", enabled=False))
        monitor = HealthMonitor(store, interval=60)
        await monitor._check_all()
        assert store.status.get_status("dfw14").health == DCHealth.DISABLED

    @pytest.mark.asyncio
    async def test_check_all_writes_to_store(self, store: SQLiteStore):
        dc = DCConfigRecord(dc_name="dfw14", region="us-west")
        store.dcs.save_dc(dc)
        _save_run(store, "dfw14", infoblox_bgp="success")

        monitor = HealthMonitor(store, interval=60)
        await monitor._check_all()

        status = store.status.get_status("dfw14")
        assert status is not None
        assert status.health == DCHealth.HEALTHY

        history = store.status.query_history("dfw14", limit=10)
        assert len(history) >= 1


class TestStatusStorePrune:
    def test_prune_history(self, store: SQLiteStore):
        from datetime import timedelta

        old_time = datetime.now(UTC) - timedelta(days=100)
        old_record = DCStatusRecord(
            dc_name="old_dc",
            health=DCHealth.HEALTHY,
            last_check_at=old_time,
        )
        store.status.save_history(old_record)

        recent_record = DCStatusRecord(
            dc_name="recent_dc",
            health=DCHealth.HEALTHY,
            last_check_at=datetime.now(UTC),
        )
        store.status.save_history(recent_record)

        deleted = store.status.prune_history(retention_days=90)
        assert deleted >= 1

        remaining = store.status.query_history("old_dc", limit=10)
        assert len(remaining) == 0

        recent = store.status.query_history("recent_dc", limit=10)
        assert len(recent) == 1
