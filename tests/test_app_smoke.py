"""Every route answers without blowing up.

Thin coverage on purpose.  Routes keep lookup tables that must stay in step
with an enum somewhere else — the module label map behind the role editor is
one — and nothing in the type system enforces that.  Walking the real route
table catches the resulting 500 here instead of in the browser.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from dns_eyes.api.app import create_app
from dns_eyes.api.auth import hash_password
from dns_eyes.config.loader import DnsEyesConfig
from dns_eyes.config.models import AuthSource, UserRecord, UserRole
from dns_eyes.store.sqlite import SQLiteStore


@pytest.fixture()
def cfg(tmp_path) -> DnsEyesConfig:
    return DnsEyesConfig.model_validate(
        {
            "store": {"backend": "sqlite", "sqlite": {"path": str(tmp_path / "smoke.db")}},
            "portal": {"enabled": True, "secret_key": "test-secret-key-for-smoke-tests"},
            "auth": {"admin_email": "admin@test.com"},
        }
    )


@pytest.fixture()
def store(cfg: DnsEyesConfig) -> SQLiteStore:
    s = SQLiteStore(cfg.store.sqlite.path)
    yield s
    s.close()


def _paths(app, prefix: str) -> list[str]:
    """Routes reachable with no path parameters, so they need no fixtures."""
    return sorted(
        {
            route.path
            for route in app.routes
            if "GET" in (getattr(route, "methods", None) or ())
            and route.path.startswith(prefix)
            and "{" not in route.path
        }
    )


@pytest.fixture()
def admin_client(cfg: DnsEyesConfig, store: SQLiteStore):
    app = create_app(config=cfg, store_override=store)
    store.users.save_user(
        UserRecord(
            email="smoke@test.com",
            display_name="smoke",
            role=UserRole.ADMIN,
            password_hash=hash_password("smoke-password"),
            auth_source=AuthSource.LOCAL,
        )
    )
    with TestClient(app) as client:
        resp = client.post(
            "/api/auth/login",
            json={"email": "smoke@test.com", "password": "smoke-password"},
        )
        assert resp.status_code == 200, resp.text
        client.headers["Authorization"] = f"Bearer {resp.json()['access_token']}"
        yield client, app


def test_no_api_read_endpoint_returns_a_server_error(admin_client):
    client, app = admin_client
    paths = _paths(app, "/api/")
    assert len(paths) > 40, "route table looks truncated; the sweep proves nothing"

    broken = {path: resp.status_code for path in paths if (resp := client.get(path)).status_code >= 500}
    assert not broken


def test_no_portal_page_returns_a_server_error(admin_client):
    client, app = admin_client
    paths = _paths(app, "/portal")
    assert len(paths) > 20, "route table looks truncated; the sweep proves nothing"

    broken = {path: resp.status_code for path in paths if (resp := client.get(path)).status_code >= 500}
    assert not broken
