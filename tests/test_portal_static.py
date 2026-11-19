"""The portal's static files: its assets are served, the TLS material beside them is not."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from dns_eyes.api.app import _PORTAL_STATIC, create_app
from dns_eyes.api.static_files import HIDDEN, PortalStaticFiles
from dns_eyes.config.loader import DnsEyesConfig
from dns_eyes.store.sqlite import SQLiteStore

#: What the made-up key file holds, so a response can be checked for it.
FAKE_KEY = "not a key, only where one would be kept"


@pytest.fixture()
def static(tmp_path):
    root = tmp_path / "static"
    (root / "css").mkdir(parents=True)
    (root / "css" / "app.css").write_text("body {}", encoding="utf-8")
    (root / HIDDEN).mkdir()
    (root / HIDDEN / "site.key").write_text(FAKE_KEY, encoding="utf-8")
    (root / HIDDEN / "site.pem").write_text(FAKE_KEY, encoding="utf-8")
    app = FastAPI()
    app.mount("/static", PortalStaticFiles(directory=str(root)), name="static")
    return root, TestClient(app)


def test_the_assets_are_served(static):
    _, client = static
    response = client.get("/static/css/app.css")
    assert (response.status_code, response.text) == (200, "body {}")


@pytest.mark.parametrize(
    "path",
    [
        "/static/certs/site.key",
        "/static/certs/site.pem",
        "/static/certs/",
        "/static/certs",
        "/static/CERTS/site.key",
        "/static/Certs/site.pem",
        "/static/css/../certs/site.key",
        "/static/css/%2e%2e/certs/site.key",
        "/static/./certs//site.key",
        "/static/certs/./site.key",
    ],
)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_nothing_in_certs_is_served_however_it_is_spelled(static, path, method):
    _, client = static
    response = client.request(method, path)
    assert response.status_code == 404
    assert FAKE_KEY not in response.text


def test_a_link_into_certs_is_not_served_either(static):
    root, client = static
    os.symlink(root / HIDDEN / "site.key", root / "css" / "site.key")
    os.symlink(root / HIDDEN, root / "keys", target_is_directory=True)
    for path in ("/static/css/site.key", "/static/keys/site.key"):
        response = client.get(path)
        assert response.status_code == 404, path
        assert FAKE_KEY not in response.text


def test_without_a_certs_directory_everything_is_served(tmp_path):
    root = tmp_path / "static"
    root.mkdir()
    (root / "app.js").write_text("ok", encoding="utf-8")
    app = FastAPI()
    app.mount("/static", PortalStaticFiles(directory=str(root)), name="static")
    assert TestClient(app).get("/static/app.js").text == "ok"


def test_the_portal_serves_its_static_directory_through_it(tmp_path):
    cfg = DnsEyesConfig.model_validate(
        {
            "store": {"backend": "sqlite", "sqlite": {"path": str(tmp_path / "static.db")}},
            "portal": {"enabled": True, "secret_key": "test-secret-key-for-static-tests"},
            "auth": {"admin_email": "admin@test.com"},
        }
    )
    store = SQLiteStore(cfg.store.sqlite.path)
    try:
        app = create_app(config=cfg, store_override=store)
        mount = next(route for route in app.routes if getattr(route, "name", "") == "portal-static")
        assert isinstance(mount.app, PortalStaticFiles)
        assert Path(mount.app.directory) == _PORTAL_STATIC

        # HEAD only: it is answered from the file's metadata, so not even a
        # failing run of this test reads what is in those files.
        client = TestClient(app)
        certs = _PORTAL_STATIC / HIDDEN
        names = sorted(os.listdir(certs)) if certs.is_dir() else []
        for name in names:
            assert client.head(f"/portal/static/{HIDDEN}/{name}").status_code == 404, name
        assert client.head("/portal/static/js/portal.js").status_code == 200
    finally:
        store.close()
