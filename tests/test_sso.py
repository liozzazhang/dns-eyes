"""Tests for SAML SSO: group extraction, user provisioning, and code handoff.

py-duo is an optional internal dependency, so nothing here imports it.  The
SAML router is stubbed with a fake ACS endpoint that goes through the same
:class:`HandoffStore` the real callback uses, which is the part of the flow
that belongs to dns-eyes.
"""

from __future__ import annotations

import time

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from starlette.responses import RedirectResponse

from dns_eyes.api import app as app_module
from dns_eyes.api.app import create_app
from dns_eyes.api.auth import decode_access_token, hash_password
from dns_eyes.api.rbac import AccessLevel, Module
from dns_eyes.api.sso import (
    HANDOFF_COOKIE,
    HandoffStore,
    build_sso_router,
    extract_groups,
    upsert_sso_user,
)
from dns_eyes.config.loader import DnsEyesConfig, SsoConfig
from dns_eyes.config.models import AccessRole, AuthSource, UserRecord, UserRole
from dns_eyes.store.sqlite import SQLiteStore

SECRET = "test-secret-key-for-unit-tests-only"


@pytest.fixture()
def cfg(tmp_path) -> DnsEyesConfig:
    db = tmp_path / "sso.db"
    return DnsEyesConfig.model_validate(
        {
            "store": {"backend": "sqlite", "sqlite": {"path": str(db)}},
            "portal": {"enabled": True, "secret_key": SECRET},
            "auth": {
                "admin_email": "admin@test.com",
                "sso": {
                    "enabled": True,
                    "idp_metadata_url": "https://idp.example.com/metadata",
                    "domain": "https://dns-eyes.example.com",
                    "group_attribute": "member_of",
                },
            },
        }
    )


@pytest.fixture()
def store(cfg: DnsEyesConfig) -> SQLiteStore:
    s = SQLiteStore(cfg.store.sqlite.path)
    yield s
    s.close()


# ══════════════════════════════════════════════════════════════════════
# One-time handoff codes
# ══════════════════════════════════════════════════════════════════════


class TestHandoffStore:
    def test_code_works_exactly_once(self):
        store = HandoffStore(ttl_seconds=60)
        code = store.issue("jwt-value")
        assert store.consume(code) == "jwt-value"
        assert store.consume(code) is None

    def test_unknown_code_rejected(self):
        assert HandoffStore().consume("never-issued") is None

    def test_expired_code_rejected(self):
        # The floor is 5s, so this waits rather than fakes the clock.
        store = HandoffStore(ttl_seconds=1)
        code = store.issue("jwt-value")
        time.sleep(5.1)
        assert store.consume(code) is None

    def test_codes_are_unguessable(self):
        store = HandoffStore()
        codes = {store.issue("t") for _ in range(50)}
        assert len(codes) == 50
        assert all(len(c) >= 32 for c in codes)


# ══════════════════════════════════════════════════════════════════════
# Assertion parsing
# ══════════════════════════════════════════════════════════════════════


class TestExtractGroups:
    def test_exact_attribute_name(self):
        attrs = {"member_of": ["dns-ops", "sre"]}
        assert extract_groups(attrs, "member_of") == ["dns-ops", "sre"]

    def test_case_insensitive(self):
        assert extract_groups({"Member_Of": ["a"]}, "member_of") == ["a"]

    def test_fully_qualified_uri_form(self):
        """Some IdPs emit the claim URI rather than the bare name."""
        attrs = {"http://schemas.example.com/claims/member_of": ["dns-ops"]}
        assert extract_groups(attrs, "member_of") == ["dns-ops"]

    def test_values_trimmed_and_blanks_dropped(self):
        assert extract_groups({"member_of": [" a ", "", "b"]}, "member_of") == ["a", "b"]

    def test_missing_attribute_yields_no_groups(self):
        assert extract_groups({"email": ["x@y.com"]}, "member_of") == []

    def test_several_attributes_are_merged_in_order(self):
        """Some IdPs send each group filter as an attribute of its own."""
        attrs = {
            "member_of_ops": ["platform-sre"],
            "member_of": ["dns-team", "dns-admins"],
        }
        assert extract_groups(attrs, ["member_of", "member_of_ops"]) == [
            "dns-team",
            "dns-admins",
            "platform-sre",
        ]

    def test_an_absent_attribute_among_several_is_skipped(self):
        attrs = {"member_of": ["dns-team"]}
        assert extract_groups(attrs, ["member_of", "member_of_ops"]) == ["dns-team"]

    def test_a_group_sent_in_two_attributes_is_kept_once(self):
        attrs = {"member_of": ["dns-ops"], "member_of_ops": ["DNS-ops", "sre"]}
        assert extract_groups(attrs, ["member_of", "member_of_ops"]) == ["dns-ops", "sre"]


class TestGroupAttributeConfig:
    def test_defaults_to_member_of(self):
        assert SsoConfig().group_attribute == ["member_of"]

    def test_a_single_name_still_works(self):
        cfg = SsoConfig.model_validate({"group_attribute": "member_of"})
        assert cfg.group_attribute == ["member_of"]

    @pytest.mark.parametrize(
        "value",
        [
            "member_of, member_of_ops",
            ["member_of", " member_of_ops ", ""],
        ],
    )
    def test_takes_several_names(self, value):
        cfg = SsoConfig.model_validate({"group_attribute": value})
        assert cfg.group_attribute == ["member_of", "member_of_ops"]


# ══════════════════════════════════════════════════════════════════════
# User provisioning
# ══════════════════════════════════════════════════════════════════════


class TestUpsertSsoUser:
    def test_creates_non_admin_sso_account(self, store: SQLiteStore):
        user = upsert_sso_user(
            store,
            name_id="jane",
            email="jane@corp.com",
            groups=["dns-ops"],
        )
        assert user.auth_source == AuthSource.SSO
        assert user.sso_groups == ["dns-ops"]
        # Must not be ADMIN, or the local break-glass rule would hand every
        # SSO user full access.
        assert user.role == UserRole.VIEWER
        assert user.password_hash == ""

    def test_matches_existing_account_by_email(self, store: SQLiteStore):
        existing = UserRecord(
            email="jane@corp.com",
            display_name="Jane",
            role=UserRole.OPERATOR,
            password_hash=hash_password("local-pw"),
        )
        store.users.save_user(existing)

        user = upsert_sso_user(
            store,
            name_id="jane",
            email="jane@corp.com",
            groups=["dns-ops"],
        )
        assert user.user_id == existing.user_id
        assert user.auth_source == AuthSource.SSO
        assert user.sso_groups == ["dns-ops"]

    def test_groups_are_replaced_not_merged(self, store: SQLiteStore):
        """Stale membership must disappear when the IdP stops asserting it."""
        upsert_sso_user(store, name_id="j", email="j@corp.com", groups=["old"])
        user = upsert_sso_user(store, name_id="j", email="j@corp.com", groups=["new"])
        assert user.sso_groups == ["new"]

    def test_second_login_does_not_duplicate(self, store: SQLiteStore):
        upsert_sso_user(store, name_id="j", email="j@corp.com", groups=[])
        upsert_sso_user(store, name_id="j", email="j@corp.com", groups=[])
        assert len(store.users.list_users(active_only=False, limit=100)) == 1


# ══════════════════════════════════════════════════════════════════════
# Graceful degradation
# ══════════════════════════════════════════════════════════════════════


class TestSsoAvailability:
    def _build(self, sso_cfg: SsoConfig, store: SQLiteStore):
        return build_sso_router(
            sso_cfg,
            get_store=lambda: store,
            secret_key=SECRET,
            session_minutes=60,
            handoff=HandoffStore(),
        )

    def test_disabled_config_yields_no_router(self, store: SQLiteStore):
        assert self._build(SsoConfig(), store) is None

    def test_enabled_but_incomplete_config_yields_no_router(self, store: SQLiteStore):
        partial = SsoConfig(enabled=True, idp_metadata_url="https://idp/metadata")
        assert not partial.configured
        assert self._build(partial, store) is None

    def test_missing_py_duo_does_not_break_startup(
        self,
        cfg: DnsEyesConfig,
        store: SQLiteStore,
        monkeypatch,
    ):
        """A misconfigured or unavailable IdP must still leave local login working."""
        monkeypatch.setattr(
            app_module,
            "build_sso_router",
            lambda *a, **kw: None,  # noqa: ARG005
        )
        user = UserRecord(
            email="admin@test.com",
            role=UserRole.ADMIN,
            password_hash=hash_password("admin-pass"),
        )
        store.users.save_user(user)
        with TestClient(create_app(config=cfg, store_override=store)) as client:
            assert client.get("/api/auth/sso/status").json() == {"enabled": False}
            # The exchange endpoint exists but refuses to pretend SSO works.
            assert client.post("/api/auth/sso/exchange").status_code == 404
            resp = client.post(
                "/api/auth/login",
                json={"email": "admin@test.com", "password": "admin-pass"},
            )
            assert resp.status_code == 200


# ══════════════════════════════════════════════════════════════════════
# End-to-end handoff through the API
# ══════════════════════════════════════════════════════════════════════


@pytest.fixture()
def sso_client(cfg: DnsEyesConfig, store: SQLiteStore, monkeypatch) -> TestClient:
    """App with a stubbed SAML router exposing a fake ACS endpoint.

    ``/api/auth/saml/fake-acs`` does exactly what the real ``on_authenticated``
    callback does — upsert the user, mint a JWT, hand back a one-time code in
    an HttpOnly cookie — without needing py-duo or a live IdP.
    """
    from dns_eyes.api.auth import create_access_token

    def fake_build(sso_cfg, *, get_store, secret_key, session_minutes, handoff):  # noqa: ANN001
        router = APIRouter(prefix="/api/auth/saml", tags=["saml"])

        @router.get("/fake-acs")
        async def fake_acs(email: str = "jane@corp.com", groups: str = ""):
            record = upsert_sso_user(
                get_store(),
                name_id=email,
                email=email,
                groups=[g for g in groups.split(",") if g],
            )
            token = create_access_token(
                record,
                secret_key=secret_key,
                expires_minutes=session_minutes,
            )
            response = RedirectResponse(url="/portal/login?sso=1", status_code=302)
            response.set_cookie(
                HANDOFF_COOKIE,
                handoff.issue(token),
                httponly=True,
                path="/",
            )
            return response

        return router

    monkeypatch.setattr(app_module, "build_sso_router", fake_build)
    with TestClient(create_app(config=cfg, store_override=store)) as c:
        yield c


class TestSsoHandoffFlow:
    def test_status_reports_enabled(self, sso_client: TestClient):
        assert sso_client.get("/api/auth/sso/status").json() == {"enabled": True}

    def test_exchange_without_a_code_is_401(self, sso_client: TestClient):
        resp = sso_client.post("/api/auth/sso/exchange")
        assert resp.status_code == 401

    def test_code_is_single_use(self, sso_client: TestClient):
        resp = sso_client.get(
            "/api/auth/saml/fake-acs?email=jane@corp.com&groups=dns-ops",
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert resp.headers["location"] == "/portal/login?sso=1"
        assert sso_client.cookies.get(HANDOFF_COOKIE)

        first = sso_client.post("/api/auth/sso/exchange")
        assert first.status_code == 200, first.text
        token = first.json()["access_token"]
        claims = decode_access_token(token, secret_key=SECRET)
        assert claims["email"] == "jane@corp.com"

        # Replay: the cookie was cleared and the code burned.
        assert sso_client.post("/api/auth/sso/exchange").status_code == 401

    def test_token_never_appears_in_the_redirect_url(self, sso_client: TestClient):
        """The JWT must not reach browser history or a proxy access log."""
        resp = sso_client.get(
            "/api/auth/saml/fake-acs?email=jane@corp.com",
            follow_redirects=False,
        )
        location = resp.headers["location"]
        assert "." not in location.split("?", 1)[-1]  # no JWT-looking payload
        assert "token" not in location

    def test_exchanged_session_carries_group_permissions(
        self,
        sso_client: TestClient,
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
        sso_client.get(
            "/api/auth/saml/fake-acs?email=jane@corp.com&groups=probe-team",
            follow_redirects=False,
        )
        token = sso_client.post("/api/auth/sso/exchange").json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        perms = sso_client.get("/api/auth/permissions", headers=headers).json()
        assert perms["auth_source"] == "sso"
        assert perms["modules"]["probes"] == "admin"
        assert perms["sso_groups"] == ["probe-team"]

        assert (
            sso_client.get(
                "/api/probes",
                headers=headers,
            ).status_code
            == 200
        )
        # Nothing was granted on secrets, so it stays closed.
        assert sso_client.get("/api/secrets", headers=headers).status_code == 403

    def test_exchange_sets_the_portal_session_cookie(
        self,
        sso_client: TestClient,
        store: SQLiteStore,
    ):
        """HTML pages authorize from the cookie, not the Bearer token.

        Without it the user would land on a portal page and be bounced back to
        the login screen despite having just authenticated.
        """
        store.roles.save_role(
            AccessRole(
                role_id="r-runs",
                name="Runs",
                sso_groups=["everyone"],
                permissions={Module.RUNS: AccessLevel.READONLY},
            )
        )
        sso_client.get(
            "/api/auth/saml/fake-acs?email=jane@corp.com&groups=everyone",
            follow_redirects=False,
        )
        assert sso_client.post("/api/auth/sso/exchange").status_code == 200
        assert sso_client.cookies.get("dns_eyes_session")
        assert sso_client.get("/portal/runs").status_code == 200
