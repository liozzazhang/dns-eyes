"""Tests for the dns-eyes FastAPI website portal API."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from dns_eyes.api.app import create_app
from dns_eyes.api.auth import hash_password
from dns_eyes.config.loader import DnsEyesConfig
from dns_eyes.config.models import (
    DCConfigRecord,
    DCHealth,
    DCRecord,
    DCStatusRecord,
    FeatureRecord,
    GridLicenseRecord,
    GridLicenseSummaryRecord,
    GridMemberRecord,
    GridSnapshotRecord,
    ProbeRecord,
    RoleConfig,
    RoleRecord,
    RunRecord,
    UserRecord,
    UserRole,
)
from dns_eyes.store.sqlite import SQLiteStore


@pytest.fixture()
def cfg(tmp_path) -> DnsEyesConfig:
    db = tmp_path / "test.db"
    return DnsEyesConfig.model_validate(
        {
            "store": {"backend": "sqlite", "sqlite": {"path": str(db)}},
            "portal": {"enabled": True, "auto_seed": False, "secret_key": "test-secret-key-for-unit-tests-only"},
            "auth": {"admin_email": "admin@test.com", "allow_registration": True},
        }
    )


@pytest.fixture()
def store(cfg: DnsEyesConfig) -> SQLiteStore:
    s = SQLiteStore(cfg.store.sqlite.path)
    yield s
    s.close()


@pytest.fixture()
def client(cfg: DnsEyesConfig, store: SQLiteStore) -> TestClient:
    app = create_app(config=cfg, store_override=store)
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def admin_user(store: SQLiteStore) -> UserRecord:
    user = UserRecord(
        email="admin@test.com",
        display_name="Admin",
        role=UserRole.ADMIN,
        password_hash=hash_password("admin-pass"),
    )
    store.users.save_user(user)
    return user


@pytest.fixture()
def admin_token(client: TestClient, admin_user: UserRecord) -> str:
    resp = client.post("/api/auth/login", json={"email": "admin@test.com", "password": "admin-pass"})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest.fixture()
def admin_client(client: TestClient, admin_token: str) -> TestClient:  # noqa: ARG001
    """Client carrying the session cookie the login endpoint sets.

    Portal HTML pages are authorized server-side from that cookie (a browser
    navigation carries no Authorization header), so a client that has not
    logged in gets redirected to the login page.  Requesting ``admin_token``
    performs the login, which populates the cookie jar.
    """
    return client


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _save_grid_snapshot(store: SQLiteStore, *, snapshot_id: str, host: str, collected_at: datetime) -> None:
    snapshot = GridSnapshotRecord(
        snapshot_id=snapshot_id,
        collected_at=collected_at,
        source_version="9.1.0",
        metadata={"test": True},
    )
    member = GridMemberRecord(
        snapshot_id=snapshot_id,
        member_ref=host,
        hostname=host,
        ipv4="192.0.2.10",
        status="Running",
        dc="qa",
    )
    license_row = GridLicenseRecord(
        snapshot_id=snapshot_id,
        member_ref=host,
        license_type="DNS",
        type_detail="",
        expiration="2030-01-01",
    )
    license_summary = GridLicenseSummaryRecord(
        snapshot_id=snapshot_id,
        license_type="DNS",
        member_count=1,
    )
    store.grid.save_snapshot(
        snapshot,
        members=[member],
        licenses=[license_row],
        nsgroups=[],
        zones=[],
        license_summary=[license_summary],
        zone_summary=[],
    )


# ── Health ────────────────────────────────────────────────────────────


class TestHealth:
    def test_health(self, client: TestClient):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"


# ── Auth ──────────────────────────────────────────────────────────────


class TestAuth:
    def test_login_success(self, client: TestClient, admin_user: UserRecord):
        resp = client.post("/api/auth/login", json={"email": "admin@test.com", "password": "admin-pass"})
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert body["token_type"] == "bearer"

    def test_login_wrong_password(self, client: TestClient, admin_user: UserRecord):
        resp = client.post("/api/auth/login", json={"email": "admin@test.com", "password": "wrong"})
        assert resp.status_code == 401
        assert "Invalid username or password" in resp.json()["detail"]

    def test_login_unknown_user(self, client: TestClient):
        resp = client.post("/api/auth/login", json={"email": "nobody@test.com", "password": "x"})
        assert resp.status_code == 401

    def test_register(self, client: TestClient):
        resp = client.post(
            "/api/auth/register", json={"email": "new@test.com", "password": "newpass123", "display_name": "New User"}
        )
        assert resp.status_code == 201
        assert resp.json()["email"] == "new@test.com"

    def test_register_duplicate(self, client: TestClient, admin_user: UserRecord):
        resp = client.post("/api/auth/register", json={"email": "admin@test.com", "password": "x"})
        assert resp.status_code == 409

    def test_me(self, client: TestClient, admin_token: str):
        resp = client.get("/api/auth/me", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert resp.json()["email"] == "admin@test.com"

    def test_update_me(self, client: TestClient, admin_token: str):
        resp = client.patch("/api/auth/me", headers=_auth(admin_token), json={"display_name": "Platform Admin"})
        assert resp.status_code == 200
        assert resp.json()["display_name"] == "Platform Admin"

    def test_personal_token_create_list_use_and_revoke(
        self,
        client: TestClient,
        admin_token: str,
        admin_user: UserRecord,
        store: SQLiteStore,
    ):
        expires_at = (datetime.now(UTC) + timedelta(days=1)).isoformat()
        resp = client.post(
            "/api/auth/tokens",
            headers=_auth(admin_token),
            json={"name": "automation", "expires_at": expires_at},
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        personal_token = body["access_token"]
        assert personal_token.startswith("depat_")
        assert body["token_prefix"] == personal_token[:18]

        listing = client.get("/api/auth/tokens", headers=_auth(admin_token))
        assert listing.status_code == 200
        listed = listing.json()
        assert listed[0]["name"] == "automation"
        assert "access_token" not in listed[0]

        me = client.get("/api/auth/me", headers=_auth(personal_token))
        assert me.status_code == 200
        assert me.json()["email"] == admin_user.email
        record = store.personal_tokens.get_token(body["token_id"])
        assert record is not None
        assert record.last_used_at is not None

        revoked = client.delete(
            f"/api/auth/tokens/{body['token_id']}",
            headers=_auth(admin_token),
        )
        assert revoked.status_code == 200
        assert client.get("/api/auth/me", headers=_auth(personal_token)).status_code == 401

    def test_personal_token_rejects_past_expiry(self, client: TestClient, admin_token: str):
        expires_at = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
        resp = client.post(
            "/api/auth/tokens",
            headers=_auth(admin_token),
            json={"name": "expired", "expires_at": expires_at},
        )
        assert resp.status_code == 400


# ── Runs ──────────────────────────────────────────────────────────────


class TestRuns:
    def test_list_empty(self, client: TestClient, admin_token: str):
        resp = client.get("/api/runs", headers=_auth(admin_token))
        assert resp.status_code == 200
        data = resp.json()
        assert data["items"] == []
        assert data["total"] == 0

    def test_list_and_get(self, client: TestClient, admin_token: str, store: SQLiteStore):
        run = RunRecord(
            status="success",
            dc_filter="dfw14",
            dcs={
                "dfw14": DCRecord(
                    dc="dfw14",
                    status="success",
                    roles={
                        "ns": RoleRecord(
                            role="ns",
                            status="success",
                            features={"bgp": FeatureRecord(feature_id="bgp", status="success")},
                        )
                    },
                )
            },
        )
        store.runs.save(run)

        resp = client.get("/api/runs", headers=_auth(admin_token))
        assert resp.status_code == 200
        data = resp.json()
        items = data["items"]
        assert len(items) == 1
        assert items[0]["run_id"] == run.run_id

        resp = client.get(f"/api/runs/{run.run_id}", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert resp.json()["status"] == "success"

    def test_unauthenticated(self, client: TestClient):
        resp = client.get("/api/runs")
        assert resp.status_code in (401, 403)


class TestApiDocs:
    def test_portal_api_docs_require_login(self, client: TestClient):
        resp = client.get("/portal/api-docs", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["location"] == "/portal/login"

    def test_portal_api_docs_inject_bearer_from_session(
        self,
        admin_client: TestClient,
    ):
        resp = admin_client.get("/portal/api-docs")
        assert resp.status_code == 200
        assert "apiDocsPage" in resp.text
        assert "Portal.apiFetch" in resp.text
        assert "bodyFields" in resp.text
        assert "credentialOptions" in resp.text
        assert "api-control" in resp.text

    def test_openapi_documents_common_api_params(self, admin_client: TestClient):
        resp = admin_client.get("/openapi.json")
        assert resp.status_code == 200
        spec = resp.json()

        params = {p["name"]: p for p in spec["paths"]["/api/grid/zones"]["get"]["parameters"]}
        assert "Infoblox Grid snapshot ID" in params["snapshot_id"]["description"]
        assert "name-server group" in params["ns_group"]["description"]
        assert "Zero-based pagination offset" in params["offset"]["description"]

        token_schema = spec["components"]["schemas"]["PersonalTokenCreateRequest"]
        assert "Expiration timestamp" in token_schema["properties"]["expires_at"]["description"]


# ── DCs ───────────────────────────────────────────────────────────────


class TestDCs:
    def test_list_empty(self, client: TestClient, admin_token: str):
        resp = client.get("/api/dcs", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert resp.json() == []

    def test_crud(self, client: TestClient, admin_token: str, store: SQLiteStore):
        dc = DCConfigRecord(
            dc_name="dfw14",
            region="us-west",
            roles={"ns": RoleConfig(role="ns")},
            probes=["nrt-jump"],
        )
        store.dcs.save_dc(dc)

        resp = client.get("/api/dcs", headers=_auth(admin_token))
        assert len(resp.json()) == 1

        resp = client.get("/api/dcs/dfw14", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert resp.json()["dc_name"] == "dfw14"

        resp = client.patch("/api/dcs/dfw14", headers=_auth(admin_token), json={"enabled": False})
        assert resp.status_code == 200
        assert resp.json()["enabled"] is False

        resp = client.delete("/api/dcs/dfw14", headers=_auth(admin_token))
        assert resp.status_code == 200


# ── Users ─────────────────────────────────────────────────────────────


class TestUsers:
    def test_list_users(self, client: TestClient, admin_token: str):
        resp = client.get("/api/users", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert len(resp.json()) >= 1

    def test_update_user(self, client: TestClient, admin_token: str, admin_user: UserRecord):
        resp = client.patch(
            f"/api/users/{admin_user.user_id}",
            headers=_auth(admin_token),
            json={"display_name": "Super Admin"},
        )
        assert resp.status_code == 200
        assert resp.json()["display_name"] == "Super Admin"

    def test_viewer_cannot_list_users(self, client: TestClient, store: SQLiteStore):
        viewer = UserRecord(
            email="viewer@test.com",
            display_name="Viewer",
            role=UserRole.VIEWER,
            password_hash=hash_password("viewer-pass"),
        )
        store.users.save_user(viewer)
        resp = client.post("/api/auth/login", json={"email": "viewer@test.com", "password": "viewer-pass"})
        token = resp.json()["access_token"]

        resp = client.get("/api/users", headers=_auth(token))
        assert resp.status_code == 403


# ── Portal Pages ─────────────────────────────────────────────────────


class TestPortalPages:
    def test_login_page(self, client: TestClient):
        resp = client.get("/portal/login")
        assert resp.status_code == 200
        assert "dns-eyes" in resp.text
        assert "loginForm" in resp.text

    def test_overview_page(self, admin_client: TestClient):
        resp = admin_client.get("/portal/")
        assert resp.status_code == 200
        assert "Global Overview" in resp.text

    def test_runs_page(self, admin_client: TestClient):
        resp = admin_client.get("/portal/runs")
        assert resp.status_code == 200
        assert "Verification Runs" in resp.text

    def test_run_detail_page(self, admin_client: TestClient):
        resp = admin_client.get("/portal/run/test-run-id")
        assert resp.status_code == 200
        assert "test-run-id" in resp.text

    def test_dcs_page(self, admin_client: TestClient):
        resp = admin_client.get("/portal/dcs")
        assert resp.status_code == 200
        assert "Data Centers" in resp.text

    def test_dc_detail_page(self, admin_client: TestClient):
        resp = admin_client.get("/portal/dc/dfw14")
        assert resp.status_code == 200
        assert "DFW14" in resp.text

    def test_admin_page(self, admin_client: TestClient):
        resp = admin_client.get("/portal/admin")
        assert resp.status_code == 200
        assert "Security" in resp.text

    def test_dc_sites_page_renders(self, admin_client: TestClient):
        resp = admin_client.get("/portal/admin/dcs")
        assert resp.status_code == 200
        assert "Data Center Sites" in resp.text

    def test_check_policy_pages(self, admin_client: TestClient):
        listing = admin_client.get("/portal/admin/check-policy")
        assert listing.status_code == 200
        assert "Check Policy per DC" in listing.text

        detail = admin_client.get("/portal/admin/check-policy/dfw14")
        assert detail.status_code == 200
        assert "Check Policy — DFW14" in detail.text
        # Site data is edited on DC Sites only; here it is shown, not edited.
        assert "edit on DC Sites" in detail.text

    def test_the_old_dc_config_address_forwards_to_check_policy(self, admin_client: TestClient):
        resp = admin_client.get("/portal/admin/dc/dfw14", follow_redirects=False)
        # Not 301: a permanently cached redirect would outlive a rollback.
        assert resp.status_code == 307
        assert resp.headers["location"] == "/portal/admin/check-policy/dfw14"

    def test_static_css(self, client: TestClient):
        resp = client.get("/portal/static/css/portal.css")
        assert resp.status_code == 200
        assert "--bg-deep" in resp.text

    def test_static_js(self, client: TestClient):
        resp = client.get("/portal/static/js/portal.js")
        assert resp.status_code == 200
        assert "Portal" in resp.text

    def test_insights_page(self, admin_client: TestClient):
        resp = admin_client.get("/portal/insights")
        assert resp.status_code == 200
        assert "Global Insights" in resp.text

    def test_probes_page(self, admin_client: TestClient):
        resp = admin_client.get("/portal/probes")
        assert resp.status_code == 200
        assert "Probe Management" in resp.text

    def test_profile_page(self, client: TestClient):
        resp = client.get("/portal/profile")
        assert resp.status_code == 200
        assert "Personal Profile" in resp.text

    def test_checks_page(self, admin_client: TestClient):
        resp = admin_client.get("/portal/checks")
        assert resp.status_code == 200
        assert "Check Definitions" in resp.text

    def test_static_dc_coordinates_js(self, client: TestClient):
        resp = client.get("/portal/static/js/dc_coordinates.js")
        assert resp.status_code == 200
        assert "DC_COORDINATES" in resp.text

    def test_static_world_map_js(self, client: TestClient):
        resp = client.get("/portal/static/js/world_map.js")
        assert resp.status_code == 200
        assert "WorldMap" in resp.text


class TestGridAPI:
    def test_list_snapshots_and_select_snapshot(self, client: TestClient, admin_token: str, store: SQLiteStore):
        _save_grid_snapshot(
            store,
            snapshot_id="snap-old",
            host="old.example.test",
            collected_at=datetime(2026, 4, 13, 5, 0, tzinfo=UTC),
        )
        _save_grid_snapshot(
            store,
            snapshot_id="snap-new",
            host="new.example.test",
            collected_at=datetime(2026, 4, 13, 6, 0, tzinfo=UTC),
        )

        resp = client.get("/api/grid/snapshots", headers=_auth(admin_token))
        assert resp.status_code == 200, resp.text
        rows = resp.json()
        assert [r["snapshot_id"] for r in rows[:2]] == ["snap-new", "snap-old"]

        latest = client.get("/api/grid/members?limit=10", headers=_auth(admin_token))
        assert latest.status_code == 200, latest.text
        assert latest.json()[0]["hostname"] == "new.example.test"

        specific = client.get("/api/grid/members?limit=10&snapshot_id=snap-old", headers=_auth(admin_token))
        assert specific.status_code == 200, specific.text
        assert specific.json()[0]["hostname"] == "old.example.test"

    def test_invalid_snapshot_id_returns_404(self, client: TestClient, admin_token: str):
        resp = client.get("/api/grid/overview?snapshot_id=missing-snapshot", headers=_auth(admin_token))
        assert resp.status_code == 404
        assert "snapshot not found" in resp.json()["detail"].lower()


# ── Status API ───────────────────────────────────────────────────────


class TestStatusAPI:
    def test_list_status_empty(self, client: TestClient, admin_token: str):
        resp = client.get("/api/status", headers=_auth(admin_token))
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 0
        assert data["statuses"] == []

    def test_list_status_with_data(self, client: TestClient, admin_token: str, store: SQLiteStore):
        store.dcs.save_dc(DCConfigRecord(dc_name="dfw14", roles={"ns": RoleConfig(role="ns")}))
        record = DCStatusRecord(
            dc_name="dfw14",
            health=DCHealth.HEALTHY,
            checks_total=3,
            checks_passed=3,
            checks_failed=0,
        )
        store.status.upsert_status(record)

        resp = client.get("/api/status", headers=_auth(admin_token))
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 1
        assert data["healthy"] == 1
        assert data["statuses"][0]["dc_name"] == "dfw14"

    def test_get_status(self, client: TestClient, admin_token: str, store: SQLiteStore):
        record = DCStatusRecord(
            dc_name="sjc11",
            health=DCHealth.DEGRADED,
            checks_total=2,
            checks_passed=1,
            checks_failed=1,
        )
        store.status.upsert_status(record)

        resp = client.get("/api/status/sjc11", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert resp.json()["health"] == "degraded"

    def test_get_status_not_found(self, client: TestClient, admin_token: str):
        resp = client.get("/api/status/nonexistent", headers=_auth(admin_token))
        assert resp.status_code == 404

    def test_get_status_history(self, client: TestClient, admin_token: str, store: SQLiteStore):
        from datetime import datetime

        record = DCStatusRecord(
            dc_name="ams11",
            health=DCHealth.HEALTHY,
            checks_total=1,
            checks_passed=1,
            last_check_at=datetime.now(UTC),
        )
        store.status.save_history(record)

        resp = client.get("/api/status/ams11/history?hours=1", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert len(resp.json()) >= 1

    def test_unauthenticated(self, client: TestClient):
        resp = client.get("/api/status")
        assert resp.status_code in (401, 403)


# ── Probes API ───────────────────────────────────────────────────────


class TestProbesAPI:
    def test_list_empty(self, client: TestClient, admin_token: str):
        resp = client.get("/api/probes", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert resp.json() == []

    def test_crud(self, client: TestClient, admin_token: str):
        resp = client.post(
            "/api/probes",
            headers=_auth(admin_token),
            json={"hostname": "probe-sjc11.test", "region": "us-west", "dc_name": "sjc11"},
        )
        assert resp.status_code == 201
        probe_id = resp.json()["probe_id"]

        resp = client.get("/api/probes", headers=_auth(admin_token))
        assert len(resp.json()) == 1

        resp = client.get(f"/api/probes/{probe_id}", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert resp.json()["hostname"] == "probe-sjc11.test"

        resp = client.patch(
            f"/api/probes/{probe_id}",
            headers=_auth(admin_token),
            json={"region": "us-east"},
        )
        assert resp.status_code == 200
        assert resp.json()["region"] == "us-east"

        resp = client.delete(f"/api/probes/{probe_id}", headers=_auth(admin_token))
        assert resp.status_code == 200

        resp = client.get("/api/probes", headers=_auth(admin_token))
        assert resp.json() == []

    def test_viewer_cannot_create(self, client: TestClient, store: SQLiteStore):
        viewer = UserRecord(
            email="probeviewer@test.com",
            display_name="V",
            role=UserRole.VIEWER,
            password_hash=hash_password("pass"),
        )
        store.users.save_user(viewer)
        resp = client.post("/api/auth/login", json={"email": "probeviewer@test.com", "password": "pass"})
        token = resp.json()["access_token"]

        resp = client.post(
            "/api/probes",
            headers=_auth(token),
            json={"hostname": "probe.test"},
        )
        assert resp.status_code == 403

    def test_filter_by_dc(self, client: TestClient, admin_token: str, store: SQLiteStore):
        store.probes.save_probe(ProbeRecord(hostname="p1.test", dc_name="dfw14"))
        store.probes.save_probe(ProbeRecord(hostname="p2.test", dc_name="sjc11"))

        resp = client.get("/api/probes?dc_name=dfw14", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert len(resp.json()) == 1
        assert resp.json()[0]["dc_name"] == "dfw14"


# ── Check Defs API ───────────────────────────────────────────────────


class TestCheckDefsAPI:
    def test_list_empty(self, client: TestClient, admin_token: str):
        resp = client.get("/api/check-defs", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert resp.json() == []

    def test_crud(self, client: TestClient, admin_token: str):
        resp = client.post(
            "/api/check-defs",
            headers=_auth(admin_token),
            json={"name": "dns_resolution", "category": "dns", "description": "Verify DNS resolves"},
        )
        assert resp.status_code == 201
        check_id = resp.json()["check_id"]

        resp = client.get("/api/check-defs", headers=_auth(admin_token))
        assert len(resp.json()) == 1

        resp = client.get(f"/api/check-defs/{check_id}", headers=_auth(admin_token))
        assert resp.status_code == 200
        assert resp.json()["name"] == "dns_resolution"

        resp = client.patch(
            f"/api/check-defs/{check_id}",
            headers=_auth(admin_token),
            json={"enabled": False},
        )
        assert resp.status_code == 200
        assert resp.json()["enabled"] is False

        resp = client.delete(f"/api/check-defs/{check_id}", headers=_auth(admin_token))
        assert resp.status_code == 200

        resp = client.get("/api/check-defs", headers=_auth(admin_token))
        assert resp.json() == []

    def test_viewer_cannot_create(self, client: TestClient, store: SQLiteStore):
        viewer = UserRecord(
            email="checkviewer@test.com",
            display_name="V",
            role=UserRole.VIEWER,
            password_hash=hash_password("pass"),
        )
        store.users.save_user(viewer)
        resp = client.post("/api/auth/login", json={"email": "checkviewer@test.com", "password": "pass"})
        token = resp.json()["access_token"]

        resp = client.post(
            "/api/check-defs",
            headers=_auth(token),
            json={"name": "test_check"},
        )
        assert resp.status_code == 403


class TestCheckTemplatesAPI:
    def test_create_from_copy(self, client: TestClient, admin_token: str):
        base = client.post(
            "/api/check-templates",
            headers=_auth(admin_token),
            json={
                "name": "base-template",
                "roles": {
                    "ns": {
                        "features": ["infoblox_status"],
                        "anycast": ["192.0.2.10"],
                        "options": {"infoblox_status": {"strict": True}},
                    }
                },
                "settings": {"probe_region": ["dfw"]},
            },
        )
        assert base.status_code == 201, base.text
        base_id = base.json()["template_id"]

        copied = client.post(
            "/api/check-templates",
            headers=_auth(admin_token),
            json={
                "name": "copied-template",
                "copy_from_template_id": base_id,
                "role_overrides": {"ns": {"options": {"infoblox_status": {"strict": False}}}},
                "settings_overrides": {"probe_region": ["nrt"]},
            },
        )
        assert copied.status_code == 201, copied.text
        body = copied.json()
        assert body["roles"]["ns"]["features"] == ["infoblox_status"]
        assert body["roles"]["ns"]["options"]["infoblox_status"]["strict"] is False
        assert body["settings"]["probe_region"] == ["nrt"]

    def test_create_by_composing_templates_with_partial_override(self, client: TestClient, admin_token: str):
        t1 = client.post(
            "/api/check-templates",
            headers=_auth(admin_token),
            json={
                "name": "tpl-a",
                "roles": {
                    "ns": {
                        "features": ["infoblox_status"],
                        "anycast": ["192.0.2.10"],
                        "options": {"infoblox_status": {"strict": True}},
                    }
                },
                "settings": {"probe_region": ["dfw"], "probe_concurrency": 2},
            },
        )
        assert t1.status_code == 201, t1.text
        t2 = client.post(
            "/api/check-templates",
            headers=_auth(admin_token),
            json={
                "name": "tpl-b",
                "roles": {
                    "ns": {
                        "features": ["infoblox_bgp"],
                        "anycast": ["192.0.2.10"],
                        "options": {"infoblox_bgp": {"expected_peers": 2}},
                    },
                    "ens": {"features": ["probe_dig_resolver_tcp"]},
                },
                "settings": {"output": {"format": "yaml"}},
            },
        )
        assert t2.status_code == 201, t2.text

        composed = client.post(
            "/api/check-templates",
            headers=_auth(admin_token),
            json={
                "name": "tpl-composed",
                "base_template_ids": [t1.json()["template_id"], t2.json()["template_id"]],
                "role_overrides": {"ns": {"options": {"infoblox_bgp": {"expected_peers": 3}}}},
                "settings_overrides": {"probe_concurrency": 5},
            },
        )
        assert composed.status_code == 201, composed.text
        body = composed.json()
        assert "infoblox_status" in body["roles"]["ns"]["features"]
        assert "infoblox_bgp" in body["roles"]["ns"]["features"]
        assert body["roles"]["ns"]["options"]["infoblox_bgp"]["expected_peers"] == 3
        assert body["roles"]["ens"]["features"] == ["probe_dig_resolver_tcp"]
        assert body["settings"]["probe_concurrency"] == 5
        assert body["settings"]["output"]["format"] == "yaml"


# ── Schedules / Anonymous view-only mode ─────────────────────────────


class TestSchedulesAnonymousViewOnly:
    def test_anonymous_view_only_when_login_disabled(self, cfg: DnsEyesConfig, store: SQLiteStore):
        cfg.auth.login_required = False
        app = create_app(config=cfg, store_override=store)
        with TestClient(app) as client:
            # Read-only endpoints remain accessible anonymously.
            resp = client.get("/api/schedules")
            assert resp.status_code == 200

            # Mutating job endpoints require authenticated operator/admin.
            resp = client.post("/api/schedules/probe/trigger", json={"anycast": "1.1.1.1"})
            assert resp.status_code == 403

            resp = client.post("/api/schedules/dfw14/trigger")
            assert resp.status_code == 403

    def test_authenticated_admin_can_trigger_when_login_disabled(
        self,
        cfg: DnsEyesConfig,
        store: SQLiteStore,
    ):
        cfg.auth.login_required = False
        app = create_app(config=cfg, store_override=store)
        with TestClient(app) as client:
            # Default admin is auto-created by app lifespan.
            login = client.post(
                "/api/auth/login",
                json={"email": cfg.auth.admin_email, "password": cfg.auth.admin_default_password},
            )
            assert login.status_code == 200
            token = login.json()["access_token"]

            # Auth works; route passes role checks then fails because scheduler isn't running in test setup.
            resp = client.post("/api/schedules/dfw14/trigger", headers=_auth(token))
            assert resp.status_code == 503


# ── Config / DB export ────────────────────────────────────────────────


class TestConfigDbExport:
    """Tests for GET /api/config/db-export."""

    def test_db_export_empty(self, client: TestClient, admin_token: str):
        resp = client.get("/api/config/db-export", headers=_auth(admin_token))
        assert resp.status_code == 200
        body = resp.json()
        assert "content" in body
        assert "count" in body
        assert isinstance(body["count"], int)
        # Header comment should always be present
        assert "# Check Templates" in body["content"]

    def test_db_export_with_templates(self, client: TestClient, store: SQLiteStore, admin_token: str):
        from datetime import datetime

        from dns_eyes.config.models import CheckTemplateRecord, CheckTemplateRole

        tpl = CheckTemplateRecord(
            name="base-ns-test-unique",
            description="Base NS template",
            roles={
                "ns": CheckTemplateRole(
                    features=["infoblox_status", "infoblox_bgp"],
                    anycast=["192.0.2.10"],
                    options={"infoblox_bgp": {"expected_peers": 2}},
                )
            },
            settings={"probe_concurrency": 4},
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        store.check_templates.save_template(tpl)

        resp = client.get("/api/config/db-export", headers=_auth(admin_token))
        assert resp.status_code == 200
        body = resp.json()
        assert body["count"] >= 1
        content = body["content"]
        assert "base-ns-test-unique" in content
        assert "infoblox_status" in content
        assert "infoblox_bgp" in content
        assert "expected_peers" in content

    def test_db_export_with_inheritance(self, client: TestClient, store: SQLiteStore, admin_token: str):
        from datetime import datetime

        from dns_eyes.config.models import CheckTemplateRecord, CheckTemplateRole

        now = datetime.now(UTC)
        base = CheckTemplateRecord(
            name="base-inherit-test",
            roles={"ns": CheckTemplateRole(features=["infoblox_status"])},
            created_at=now,
            updated_at=now,
        )
        child = CheckTemplateRecord(
            name="child-inherit-test",
            base_template_ids=[base.template_id],
            role_overrides={"ns": {"options": {"infoblox_bgp": {"expected_peers": 4}}}},
            created_at=now,
            updated_at=now,
        )
        store.check_templates.save_template(base)
        store.check_templates.save_template(child)

        resp = client.get("/api/config/db-export", headers=_auth(admin_token))
        assert resp.status_code == 200
        body = resp.json()
        assert body["count"] >= 2
        content = body["content"]
        assert "base-inherit-test" in content
        assert "child-inherit-test" in content
        assert "base_templates" in content

    def test_db_export_requires_admin(self, client: TestClient):
        resp = client.get("/api/config/db-export")
        assert resp.status_code in (401, 403)
