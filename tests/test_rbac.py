"""Tests for per-module RBAC: policy resolution, enforcement, and role CRUD."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from dns_eyes.api.app import create_app
from dns_eyes.api.auth import hash_password
from dns_eyes.api.rbac import (
    BUILTIN_ROLE_IDS,
    AccessLevel,
    Module,
    builtin_role_definitions,
    effective_permissions,
    is_exempt_path,
    landing_path,
    resolve_api_requirement,
    resolve_portal_requirement,
    role_names,
)
from dns_eyes.config.loader import DnsEyesConfig
from dns_eyes.config.models import AccessRole, AuthSource, UserRecord, UserRole
from dns_eyes.store.sqlite import SQLiteStore


@pytest.fixture()
def cfg(tmp_path) -> DnsEyesConfig:
    db = tmp_path / "rbac.db"
    return DnsEyesConfig.model_validate(
        {
            "store": {"backend": "sqlite", "sqlite": {"path": str(db)}},
            "portal": {"enabled": True, "secret_key": "test-secret-key-for-unit-tests-only"},
            "auth": {"admin_email": "admin@test.com"},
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


def _make_user(
    store: SQLiteStore,
    email: str,
    *,
    role: UserRole = UserRole.VIEWER,
    auth_source: AuthSource = AuthSource.LOCAL,
    groups: list[str] | None = None,
    password: str = "pw-for-tests",
) -> UserRecord:
    user = UserRecord(
        email=email,
        display_name=email,
        role=role,
        password_hash=hash_password(password),
        auth_source=auth_source,
        sso_groups=groups or [],
    )
    store.users.save_user(user)
    return user


def _login(client: TestClient, email: str, password: str = "pw-for-tests") -> str:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _sso_administrator(store: SQLiteStore, email: str, *, password: str = "pw-for-tests") -> UserRecord:
    """An SSO account whose group the builtin Administrator role is bound to.

    Its own ``role`` stays ``viewer``, as for every account SSO provisions.
    The roles must be seeded already, so call it once the app has started.
    """
    group = "dns-team"
    administrator = store.roles.get_role(BUILTIN_ROLE_IDS[UserRole.ADMIN])
    store.roles.save_role(administrator.model_copy(update={"sso_groups": [group]}))
    return _make_user(store, email, auth_source=AuthSource.SSO, groups=[group], password=password)


# ══════════════════════════════════════════════════════════════════════
# Policy table
# ══════════════════════════════════════════════════════════════════════


class TestPolicyTable:
    def test_method_decides_level(self):
        assert resolve_api_requirement("/api/probes", "GET").level == AccessLevel.READONLY
        assert resolve_api_requirement("/api/probes", "POST").level == AccessLevel.ADMIN
        assert resolve_api_requirement("/api/probes/x", "DELETE").level == AccessLevel.ADMIN

    def test_longest_prefix_wins(self):
        req = resolve_api_requirement("/api/check-templates", "GET")
        assert req is not None
        assert req.modules == (Module.CHECKS,)

    def test_unregistered_api_prefix_fails_closed(self):
        assert resolve_api_requirement("/api/brand-new-thing", "GET") is None

    def test_sibling_prefix_not_swallowed(self):
        """``/portal/probes`` must not match ``/portal/probe-console``."""
        assert resolve_portal_requirement("/portal/probe-console").modules == (Module.JOBS,)
        assert resolve_portal_requirement("/portal/probes").modules == (Module.PROBES,)

    def test_admin_pages_require_admin(self):
        for path, module in [
            ("/portal/admin/secrets", Module.SECRETS),
            ("/portal/admin/config", Module.CONFIG),
            ("/portal/admin/backup", Module.BACKUP),
            ("/portal/admin/dcs", Module.DATACENTERS),
            ("/portal/admin/check-policy", Module.DATACENTERS),
            ("/portal/admin/check-policy/dfw13", Module.DATACENTERS),
        ]:
            req = resolve_portal_requirement(path)
            assert req is not None, path
            assert req.modules == (module,), path
            assert req.level == AccessLevel.ADMIN, path

    def test_security_page_requires_readonly(self):
        req = resolve_portal_requirement("/portal/admin")
        assert req is not None
        assert req.modules == (Module.SECURITY,)
        assert req.level == AccessLevel.READONLY

    def test_auth_and_static_paths_exempt(self):
        for path in ("/health", "/api/auth/login", "/portal/login", "/portal/static/x.js"):
            assert is_exempt_path(path), path


class TestModuleTablesStayComplete:
    """Adding a Module means updating several tables spread across the code.

    Nothing in the type system enforces that, and the failure modes differ:
    a missing label is a 500 on the role editor, a missing landing page or
    builtin level just silently denies.  These assertions are the enforcement.
    """

    def test_every_module_has_a_label(self):
        from dns_eyes.api.routes.rbac_routes import _MODULE_LABELS

        assert set(_MODULE_LABELS) == set(Module)

    def test_every_module_has_a_landing_page(self):
        from dns_eyes.api.rbac import _MODULE_LANDING

        assert set(_MODULE_LANDING) == set(Module)

    def test_builtin_roles_state_a_level_for_every_module(self):
        for role in builtin_role_definitions():
            missing = set(Module) - set(role.permissions)
            assert not missing, f"{role.name} does not mention {missing}"

    def test_module_picker_endpoint_lists_them_all(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        """A missing label used to 500 here, taking the role editor with it."""
        _make_user(store, "root@test.com", role=UserRole.ADMIN)
        resp = client.get(
            "/api/rbac/modules",
            headers=_auth(_login(client, "root@test.com")),
        )
        assert resp.status_code == 200, resp.text
        assert {item["key"] for item in resp.json()} == {m.value for m in Module}
        assert not is_exempt_path("/api/secrets")


# ══════════════════════════════════════════════════════════════════════
# Effective permission resolution
# ══════════════════════════════════════════════════════════════════════


class TestEffectivePermissions:
    def test_local_admin_is_break_glass(self, store: SQLiteStore):
        """A local admin keeps full access with no roles in the table at all.

        This is the only way back in when the IdP is down or the group
        mapping is wrong, so it must not depend on role records.
        """
        user = _make_user(store, "root@test.com", role=UserRole.ADMIN)
        perms = effective_permissions(user, [])
        assert all(perms[m] == AccessLevel.ADMIN for m in Module)

    def test_local_viewer_resolves_through_builtin_role(self, store: SQLiteStore, client):  # noqa: ARG002
        user = _make_user(store, "viewer@test.com", role=UserRole.VIEWER)
        perms = effective_permissions(user, store.roles.list_roles())
        assert perms[Module.DASHBOARD] == AccessLevel.READONLY
        assert perms[Module.SECRETS] == AccessLevel.NONE

    def test_sso_user_takes_union_of_matching_roles(self, store: SQLiteStore):
        user = _make_user(
            store,
            "sso@test.com",
            auth_source=AuthSource.SSO,
            groups=["dns-ops", "probe-team"],
        )
        roles = [
            AccessRole(
                role_id="r-ops",
                name="Ops",
                permissions={Module.RUNS: AccessLevel.READONLY, Module.PROBES: AccessLevel.READONLY},
                sso_groups=["dns-ops"],
            ),
            AccessRole(
                role_id="r-probes",
                name="Probes",
                permissions={Module.PROBES: AccessLevel.ADMIN},
                sso_groups=["probe-team"],
            ),
            AccessRole(
                role_id="r-other",
                name="Other",
                permissions={Module.SECRETS: AccessLevel.ADMIN},
                sso_groups=["not-my-group"],
            ),
        ]
        perms = effective_permissions(user, roles)
        # Highest level wins where two roles overlap.
        assert perms[Module.PROBES] == AccessLevel.ADMIN
        assert perms[Module.RUNS] == AccessLevel.READONLY
        # A role the user's groups don't match grants nothing.
        assert perms[Module.SECRETS] == AccessLevel.NONE

    def test_sso_group_match_is_case_insensitive(self, store: SQLiteStore):
        user = _make_user(
            store,
            "case@test.com",
            auth_source=AuthSource.SSO,
            groups=["DNS-Ops"],
        )
        role = AccessRole(
            role_id="r",
            name="Ops",
            permissions={Module.RUNS: AccessLevel.ADMIN},
            sso_groups=["dns-ops"],
        )
        assert effective_permissions(user, [role])[Module.RUNS] == AccessLevel.ADMIN

    def test_a_role_for_every_sso_user_applies_whatever_their_groups(self, store: SQLiteStore):
        baseline = AccessRole(
            role_id="r-base",
            name="Baseline",
            permissions={Module.DASHBOARD: AccessLevel.READONLY, Module.PROBES: AccessLevel.READONLY},
            all_sso_users=True,
        )
        probes_role = AccessRole(
            role_id="r-probes",
            name="Probes",
            permissions={Module.PROBES: AccessLevel.ADMIN},
            sso_groups=["probe-team"],
        )
        nobody = _make_user(store, "nobody@test.com", auth_source=AuthSource.SSO)
        member = _make_user(store, "member@test.com", auth_source=AuthSource.SSO, groups=["probe-team"])
        local = _make_user(store, "local@test.com")

        perms = effective_permissions(nobody, [baseline, probes_role])
        assert (perms[Module.DASHBOARD], perms[Module.PROBES]) == (AccessLevel.READONLY, AccessLevel.READONLY)
        assert role_names(nobody, [baseline, probes_role]) == ["Baseline"]
        # On top of what the groups grant, the highest level winning.
        perms = effective_permissions(member, [baseline, probes_role])
        assert (perms[Module.DASHBOARD], perms[Module.PROBES]) == (AccessLevel.READONLY, AccessLevel.ADMIN)
        assert role_names(member, [baseline, probes_role]) == ["Baseline", "Probes"]
        # Local accounts resolve through their builtin role alone.
        assert effective_permissions(local, [baseline, probes_role])[Module.DASHBOARD] == AccessLevel.NONE

    def test_sso_user_with_no_matching_group_gets_nothing(self, store: SQLiteStore):
        user = _make_user(
            store,
            "orphan@test.com",
            auth_source=AuthSource.SSO,
            groups=["unknown"],
        )
        perms = effective_permissions(user, store.roles.list_roles())
        assert all(perms[m] == AccessLevel.NONE for m in Module)
        assert landing_path(perms) is None

    def test_sso_admin_role_column_is_ignored(self, store: SQLiteStore):
        """Break-glass is local-only: an SSO account cannot inherit it.

        Otherwise a stale ``role=admin`` column on an SSO account would
        silently outrank whatever its groups actually grant.
        """
        user = _make_user(
            store,
            "sso-admin@test.com",
            role=UserRole.ADMIN,
            auth_source=AuthSource.SSO,
            groups=["nothing-matches"],
        )
        perms = effective_permissions(user, store.roles.list_roles())
        assert all(perms[m] == AccessLevel.NONE for m in Module)

    def test_inactive_user_gets_nothing(self, store: SQLiteStore):
        user = _make_user(store, "gone@test.com", role=UserRole.ADMIN)
        user.active = False
        perms = effective_permissions(user, [])
        assert all(perms[m] == AccessLevel.NONE for m in Module)

    def test_landing_path_skips_unpermitted_modules(self):
        perms = {m: AccessLevel.NONE for m in Module}
        perms[Module.PROBES] = AccessLevel.READONLY
        assert landing_path(perms) == "/portal/probes"


# ══════════════════════════════════════════════════════════════════════
# Seeding
# ══════════════════════════════════════════════════════════════════════


class TestBuiltinRoles:
    def test_seeded_on_startup(self, client: TestClient, store: SQLiteStore):  # noqa: ARG002
        ids = {r.role_id for r in store.roles.list_roles()}
        assert set(BUILTIN_ROLE_IDS.values()) <= ids

    def test_seeding_does_not_clobber_edits(
        self,
        cfg: DnsEyesConfig,
        store: SQLiteStore,
    ):
        """A restart must not undo group bindings an admin added."""
        with TestClient(create_app(config=cfg, store_override=store)):
            pass
        role = store.roles.get_role(BUILTIN_ROLE_IDS[UserRole.OPERATOR])
        role.sso_groups = ["dns-team"]
        store.roles.save_role(role)

        with TestClient(create_app(config=cfg, store_override=store)):
            pass
        again = store.roles.get_role(BUILTIN_ROLE_IDS[UserRole.OPERATOR])
        assert again.sso_groups == ["dns-team"]


# ══════════════════════════════════════════════════════════════════════
# API enforcement
# ══════════════════════════════════════════════════════════════════════


class TestApiEnforcement:
    def test_unauthenticated_is_401(self, client: TestClient):
        resp = client.get("/api/probes")
        assert resp.status_code == 401

    def test_readonly_can_read_but_not_write(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _make_user(store, "viewer@test.com", role=UserRole.VIEWER)
        token = _login(client, "viewer@test.com")
        assert client.get("/api/probes", headers=_auth(token)).status_code == 200
        resp = client.post(
            "/api/probes",
            headers=_auth(token),
            json={"probe_name": "p1", "dc_name": "dc1", "ip": "192.0.2.10"},
        )
        assert resp.status_code == 403
        assert "readonly" not in resp.json()["detail"]  # the *required* level is admin
        assert "admin on probes" in resp.json()["detail"]

    def test_none_level_blocks_reads(self, client: TestClient, store: SQLiteStore):
        _make_user(store, "viewer@test.com", role=UserRole.VIEWER)
        token = _login(client, "viewer@test.com")
        # Viewer has secrets=none.
        assert client.get("/api/secrets", headers=_auth(token)).status_code == 403

    def test_admin_passes_everywhere(self, client: TestClient, store: SQLiteStore):
        _make_user(store, "root@test.com", role=UserRole.ADMIN)
        token = _login(client, "root@test.com")
        for path in ("/api/probes", "/api/secrets", "/api/users", "/api/rbac/roles"):
            assert client.get(path, headers=_auth(token)).status_code == 200, path

    def test_previously_unchecked_endpoints_now_require_admin(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        """These three only ever required a valid token before RBAC."""
        _make_user(store, "viewer@test.com", role=UserRole.VIEWER)
        token = _login(client, "viewer@test.com")
        assert client.delete("/api/runs/does-not-exist", headers=_auth(token)).status_code == 403
        assert client.delete("/api/latency/clear", headers=_auth(token)).status_code == 403
        assert client.post("/api/latency/backfill", headers=_auth(token), json={}).status_code == 403

    def test_cookie_alone_cannot_reach_the_api(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        """The session cookie is for HTML navigation only.

        Honouring it on ``/api/*`` would make every write endpoint reachable
        cross-site.
        """
        _make_user(store, "root@test.com", role=UserRole.ADMIN)
        _login(client, "root@test.com")  # populates the cookie jar
        assert client.cookies.get("dns_eyes_session")
        assert client.get("/api/users").status_code == 401

    def test_sso_role_edit_takes_effect_without_relogin(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _make_user(
            store,
            "sso@test.com",
            auth_source=AuthSource.SSO,
            groups=["probe-team"],
        )
        token = _login(client, "sso@test.com")
        assert client.get("/api/probes", headers=_auth(token)).status_code == 403

        store.roles.save_role(
            AccessRole(
                role_id="r-probes",
                name="Probes",
                permissions={Module.PROBES: AccessLevel.READONLY},
                sso_groups=["probe-team"],
            )
        )
        # Same token: permissions are resolved per request, not baked in.
        assert client.get("/api/probes", headers=_auth(token)).status_code == 200


# ══════════════════════════════════════════════════════════════════════
# Portal HTML enforcement
# ══════════════════════════════════════════════════════════════════════


class TestPortalEnforcement:
    def test_anonymous_html_redirects_to_login(self, client: TestClient):
        resp = client.get("/portal/admin/secrets", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["location"] == "/portal/login"

    def test_unpermitted_html_redirects_to_denied(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _make_user(store, "viewer@test.com", role=UserRole.VIEWER)
        _login(client, "viewer@test.com")
        resp = client.get("/portal/admin/secrets", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["location"].startswith("/portal/denied")
        assert "module=secrets" in resp.headers["location"]

    def test_permitted_html_is_served(self, client: TestClient, store: SQLiteStore):
        _make_user(store, "viewer@test.com", role=UserRole.VIEWER)
        _login(client, "viewer@test.com")
        assert client.get("/portal/runs").status_code == 200

    def test_security_readonly_can_open_security_page(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        store.roles.save_role(
            AccessRole(
                role_id="r-security-read",
                name="Security Read",
                permissions={Module.SECURITY: AccessLevel.READONLY},
                sso_groups=["security-readers"],
            )
        )
        _make_user(
            store,
            "security-reader@test.com",
            auth_source=AuthSource.SSO,
            groups=["security-readers"],
        )
        _login(client, "security-reader@test.com")

        assert client.get("/portal/admin").status_code == 200

    def test_denied_page_does_not_loop(self, client: TestClient, store: SQLiteStore):
        _make_user(store, "viewer@test.com", role=UserRole.VIEWER)
        _login(client, "viewer@test.com")
        assert client.get("/portal/denied?module=secrets&level=admin").status_code == 200


# ══════════════════════════════════════════════════════════════════════
# Role CRUD + permissions endpoint
# ══════════════════════════════════════════════════════════════════════


class TestRbacApi:
    @pytest.fixture()
    def admin_token(self, client: TestClient, store: SQLiteStore) -> str:
        _make_user(store, "root@test.com", role=UserRole.ADMIN)
        return _login(client, "root@test.com")

    def test_crud(self, client: TestClient, admin_token: str):
        resp = client.post(
            "/api/rbac/roles",
            headers=_auth(admin_token),
            json={
                "name": "Probe Ops",
                "description": "probes only",
                "permissions": {"probes": "admin", "runs": "readonly"},
                "sso_groups": [" dns-ops ", "dns-ops", ""],
            },
        )
        assert resp.status_code == 201, resp.text
        role = resp.json()
        # Blanks dropped, duplicates collapsed, whitespace trimmed.
        assert role["sso_groups"] == ["dns-ops"]
        role_id = role["role_id"]

        resp = client.patch(
            f"/api/rbac/roles/{role_id}",
            headers=_auth(admin_token),
            json={"permissions": {"probes": "readonly"}},
        )
        assert resp.status_code == 200
        assert resp.json()["permissions"] == {"probes": "readonly"}

        assert (
            client.delete(
                f"/api/rbac/roles/{role_id}",
                headers=_auth(admin_token),
            ).status_code
            == 200
        )
        assert (
            client.get(
                f"/api/rbac/roles/{role_id}",
                headers=_auth(admin_token),
            ).status_code
            == 404
        )

    def test_duplicate_name_rejected(self, client: TestClient, admin_token: str):
        body = {"name": "Dupe", "permissions": {}, "sso_groups": []}
        assert (
            client.post(
                "/api/rbac/roles",
                headers=_auth(admin_token),
                json=body,
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/api/rbac/roles",
                headers=_auth(admin_token),
                json=body,
            ).status_code
            == 409
        )

    def test_unknown_module_or_level_rejected(self, client: TestClient, admin_token: str):
        for permissions in ({"nope": "admin"}, {"probes": "superuser"}):
            resp = client.post(
                "/api/rbac/roles",
                headers=_auth(admin_token),
                json={"name": f"bad-{permissions}", "permissions": permissions, "sso_groups": []},
            )
            assert resp.status_code == 422, resp.text

    def test_builtin_roles_are_protected(self, client: TestClient, admin_token: str):
        role_id = BUILTIN_ROLE_IDS[UserRole.VIEWER]
        assert (
            client.delete(
                f"/api/rbac/roles/{role_id}",
                headers=_auth(admin_token),
            ).status_code
            == 409
        )
        assert (
            client.patch(
                f"/api/rbac/roles/{role_id}",
                headers=_auth(admin_token),
                json={"name": "Renamed"},
            ).status_code
            == 409
        )
        # Their group bindings stay editable — that's how SSO users get them.
        assert (
            client.patch(
                f"/api/rbac/roles/{role_id}",
                headers=_auth(admin_token),
                json={"sso_groups": ["everyone"]},
            ).status_code
            == 200
        )

    def test_a_role_every_sso_user_gets_grants_readonly_at_most(
        self,
        client: TestClient,
        admin_token: str,
    ):
        """Whoever the IdP lets in gets it, so admin there would make everyone an administrator."""
        created = client.post(
            "/api/rbac/roles",
            headers=_auth(admin_token),
            json={
                "name": "Everyone",
                "permissions": {"dashboard": "readonly"},
                "all_sso_users": True,
            },
        )
        assert created.status_code == 201, created.text
        assert created.json()["all_sso_users"] is True
        everyone = f"/api/rbac/roles/{created.json()['role_id']}"
        administrator = f"/api/rbac/roles/{BUILTIN_ROLE_IDS[UserRole.ADMIN]}"

        refused = [
            client.patch(everyone, headers=_auth(admin_token), json={"permissions": {"dashboard": "admin"}}),
            client.patch(administrator, headers=_auth(admin_token), json={"all_sso_users": True}),
            client.post(
                "/api/rbac/roles",
                headers=_auth(admin_token),
                json={
                    "name": "Everyone admin",
                    "permissions": {"jobs": "admin"},
                    "all_sso_users": True,
                },
            ),
        ]

        assert [r.status_code for r in refused] == [422, 422, 422]
        assert refused[0].json()["detail"] == (
            "A role every SSO user gets can grant readonly at most; it grants admin on dashboard"
        )
        assert client.get(everyone, headers=_auth(admin_token)).json()["permissions"] == {"dashboard": "readonly"}
        assert client.get(administrator, headers=_auth(admin_token)).json()["all_sso_users"] is False

    def test_viewer_for_every_sso_user_lets_an_unmapped_account_view(
        self,
        client: TestClient,
        store: SQLiteStore,
        admin_token: str,
    ):
        _make_user(store, "outsider@test.com", auth_source=AuthSource.SSO, groups=["unbound-group"])
        outsider = _auth(_login(client, "outsider@test.com"))
        before = client.get("/api/auth/permissions", headers=outsider).json()

        granted = client.patch(
            f"/api/rbac/roles/{BUILTIN_ROLE_IDS[UserRole.VIEWER]}",
            headers=_auth(admin_token),
            json={"all_sso_users": True},
        )
        after = client.get("/api/auth/permissions", headers=outsider).json()

        assert (before["roles"], before["landing_path"]) == ([], None)
        assert granted.status_code == 200, granted.text
        assert (after["roles"], after["landing_path"]) == (["Viewer"], "/portal/")
        assert (after["modules"]["dashboard"], after["modules"]["secrets"]) == ("readonly", "none")
        assert client.get("/api/status", headers=outsider).status_code == 200

    def test_non_admin_cannot_manage_roles(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _make_user(store, "viewer@test.com", role=UserRole.VIEWER)
        token = _login(client, "viewer@test.com")
        assert client.get("/api/rbac/roles", headers=_auth(token)).status_code == 403

    def test_security_readonly_can_read_roles_but_not_manage_security(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        store.roles.save_role(
            AccessRole(
                role_id="r-security-read",
                name="Security Read",
                permissions={Module.SECURITY: AccessLevel.READONLY},
                sso_groups=["security-readers"],
            )
        )
        _make_user(
            store,
            "security-reader@test.com",
            auth_source=AuthSource.SSO,
            groups=["security-readers"],
        )
        token = _login(client, "security-reader@test.com")

        roles = client.get("/api/rbac/roles", headers=_auth(token))
        assert roles.status_code == 200, roles.text
        assert any(r["name"] == "Security Read" for r in roles.json())
        assert (
            client.post(
                "/api/rbac/roles",
                headers=_auth(token),
                json={"name": "Nope", "permissions": {}, "sso_groups": []},
            ).status_code
            == 403
        )
        assert client.get("/api/users", headers=_auth(token)).status_code == 403

    def test_permissions_endpoint_reports_resolution(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        store.roles.save_role(
            AccessRole(
                role_id="r-probes",
                name="Probes",
                permissions={Module.PROBES: AccessLevel.ADMIN},
                sso_groups=["probe-team"],
            )
        )
        _make_user(
            store,
            "sso@test.com",
            auth_source=AuthSource.SSO,
            groups=["probe-team"],
        )
        token = _login(client, "sso@test.com")
        body = client.get("/api/auth/permissions", headers=_auth(token)).json()
        assert body["auth_source"] == "sso"
        assert body["modules"]["probes"] == "admin"
        assert body["modules"]["secrets"] == "none"
        assert body["roles"] == ["Probes"]
        assert body["landing_path"] == "/portal/probes"


# ══════════════════════════════════════════════════════════════════════
# Users API
# ══════════════════════════════════════════════════════════════════════


class TestUserApi:
    def test_the_list_names_the_roles_each_account_resolves_through(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        """An SSO account's own ``role`` is ``viewer`` whatever its groups grant."""
        _make_user(store, "root@test.com", role=UserRole.ADMIN)
        _make_user(store, "viewer@test.com")
        _sso_administrator(store, "sso-admin@test.com")
        _make_user(store, "outsider@test.com", auth_source=AuthSource.SSO, groups=["unbound-group"])
        token = _login(client, "root@test.com")

        resp = client.get("/api/users", headers=_auth(token))

        assert resp.status_code == 200, resp.text
        listed = {u["email"]: (u["role"], u["roles"]) for u in resp.json()}
        assert {
            email: listed[email]
            for email in (
                "root@test.com",
                "viewer@test.com",
                "sso-admin@test.com",
                "outsider@test.com",
            )
        } == {
            "root@test.com": ("admin", ["Administrator (break-glass local account)"]),
            "viewer@test.com": ("viewer", ["Viewer"]),
            "sso-admin@test.com": ("viewer", ["Administrator"]),
            "outsider@test.com": ("viewer", []),
        }

    def test_a_security_admin_through_an_sso_role_reads_other_accounts(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        _sso_administrator(store, "sso-admin@test.com")
        other = _make_user(store, "viewer@test.com")
        token = _login(client, "sso-admin@test.com")

        resp = client.get(f"/api/users/{other.user_id}", headers=_auth(token))

        assert resp.status_code == 200, resp.text
        assert (resp.json()["email"], resp.json()["roles"]) == ("viewer@test.com", ["Viewer"])

    def test_reading_another_account_takes_security_admin(
        self,
        client: TestClient,
        store: SQLiteStore,
    ):
        store.roles.save_role(
            AccessRole(
                role_id="r-security-read",
                name="Security Read",
                permissions={Module.SECURITY: AccessLevel.READONLY},
                sso_groups=["security-readers"],
            )
        )
        me = _make_user(store, "reader@test.com", auth_source=AuthSource.SSO, groups=["security-readers"])
        other = _make_user(store, "viewer@test.com")
        token = _login(client, "reader@test.com")

        assert client.get(f"/api/users/{me.user_id}", headers=_auth(token)).status_code == 200
        assert client.get(f"/api/users/{other.user_id}", headers=_auth(token)).status_code == 403
