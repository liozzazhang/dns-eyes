"""Zero-config start: first-start files, generated keys, editing config from the portal."""

from __future__ import annotations

import dataclasses
import stat
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from dns_eyes.api.app import create_app
from dns_eyes.api.auth import hash_password
from dns_eyes.config.bootstrap import STARTER_DNS_EYES, prepare_runtime, session_key_file
from dns_eyes.config.loader import DnsEyesConfig, load_config
from dns_eyes.config.models import AuthSource, UserRecord, UserRole
from dns_eyes.security.secret_box import load_secret_box
from dns_eyes.store.sqlite import SQLiteStore
from dns_eyes.targets.profiles import empty_ssh_profiles, load_ssh_profiles, set_secret_resolver

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture()
def data(monkeypatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("DNS_EYES_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("DNS_EYES_CONFIG", raising=False)
    monkeypatch.delenv("DNS_EYES_SECRET_KEY", raising=False)
    monkeypatch.delenv("DNS_EYES_SECRETS_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    return tmp_path / "data"


def test_prepare_runtime_creates_everything_once(data: Path):
    cfg = load_config()
    prepare_runtime(cfg)

    for name in ("verify.yaml", "ssh_profiles.yaml"):
        assert (data / name).is_file()
    for key in (data / ".secret" / "secrets.key", session_key_file(cfg)):
        assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert load_secret_box(key_file=data / ".secret" / "secrets.key") is not None

    (data / "verify.yaml").write_text("defaults: {}\ndcs: {}\n", encoding="utf-8")
    session = session_key_file(cfg).read_text()
    prepare_runtime(cfg)
    assert (data / "verify.yaml").read_text() == "defaults: {}\ndcs: {}\n"
    assert session_key_file(cfg).read_text() == session


def test_injected_keys_are_not_written(data: Path, monkeypatch):
    monkeypatch.setenv("DNS_EYES_SECRET_KEY", "from-env")
    monkeypatch.setenv("DNS_EYES_SECRETS_KEY", "A" * 43 + "=")
    cfg = load_config()
    prepare_runtime(cfg)
    assert not (data / ".secret").exists()


def test_starter_files_parse(data: Path):
    cfg = load_config()
    prepare_runtime(cfg)
    probe, bundle = load_ssh_profiles(data / "ssh_profiles.yaml")
    assert probe.user is None
    assert bundle.for_dc("any").password_secret_ref == "INFOBLOX_SSH_PASSWORD"
    verify = yaml.safe_load((data / "verify.yaml").read_text())
    assert verify["dcs"] == {}


def test_example_config_matches_starter():
    assert (REPO / "dns-eyes.example.yaml").read_text(encoding="utf-8") == STARTER_DNS_EYES
    DnsEyesConfig.model_validate(yaml.safe_load(STARTER_DNS_EYES))


def test_password_secret_ref_resolves_through_portal_secrets():
    _probe, bundle = empty_ssh_profiles()
    prof = dataclasses.replace(bundle.for_dc("dfw"), password_secret_ref="INFOBLOX_SSH_PASSWORD")
    set_secret_resolver(lambda name: "s3cret" if name == "INFOBLOX_SSH_PASSWORD" else None)
    try:
        assert prof.sshpass_secret() == "s3cret"
    finally:
        set_secret_resolver(None)


@pytest.fixture()
def admin_client(data: Path):
    cfg = load_config()
    prepare_runtime(cfg)
    store = SQLiteStore(cfg.store.sqlite.path)
    app = create_app(config=cfg, store_override=store)
    with TestClient(app) as client:
        store.users.save_user(
            UserRecord(
                email="cfg@test.com",
                display_name="cfg",
                role=UserRole.ADMIN,
                password_hash=hash_password("cfg-password"),
                auth_source=AuthSource.LOCAL,
            )
        )
        resp = client.post("/api/auth/login", json={"email": "cfg@test.com", "password": "cfg-password"})
        assert resp.status_code == 200, resp.text
        client.headers["Authorization"] = f"Bearer {resp.json()['access_token']}"
        yield client, store, cfg
    store.close()


def test_session_key_file_signs_tokens(admin_client):
    client, store, cfg = admin_client
    assert client.get("/api/auth/me").status_code == 200
    second = create_app(config=cfg, store_override=store)
    with TestClient(second) as other:
        other.headers["Authorization"] = client.headers["Authorization"]
        assert other.get("/api/auth/me").status_code == 200


def test_config_page_offers_starter_and_applies_infoblox_live(admin_client, data: Path):
    client, _app, cfg = admin_client
    files = {f["name"]: f for f in client.get("/api/config").json()}
    assert files["dns-eyes.yaml"]["exists"] is False
    assert files["dns-eyes.yaml"]["content"] == STARTER_DNS_EYES
    assert files["verify.yaml"]["exists"] is True

    content = STARTER_DNS_EYES.replace('base_url: ""', "base_url: https://gm.example.com/wapi")
    resp = client.put("/api/config/dns-eyes.yaml", json={"content": content})
    assert resp.status_code == 200, resp.text
    assert "applied" in resp.json()["note"]
    assert (data / "dns-eyes.yaml").read_text() == content
    assert cfg.infoblox.wapi.base_url == "https://gm.example.com/wapi"


def test_dc_added_in_verify_yaml_imports_with_its_own_anycast(admin_client):
    client, _store, cfg = admin_client
    starter = client.get("/api/config/verify.yaml").json()["content"]
    content = starter.replace("dcs: {}\n#  dfw1:", "dcs:\n  dfw1:").replace("\n#    ", "\n    ")
    assert client.put("/api/config/verify.yaml", json={"content": content}).status_code == 200

    assert [a["dc_name"] for a in client.get("/api/dcs/available").json()] == ["dfw1"]
    assert client.post("/api/dcs/dfw1/import").status_code == 200
    ns = client.get("/api/dcs/dfw1").json()["roles"]["ns"]
    assert ns["anycast_vips"] == ["192.0.2.53"]
    assert [i["hostname"] for i in ns["instances"]] == ["NS101", "NS102"]
    assert "infoblox_bgp" in ns["checks"]


def test_config_page_rejects_invalid_settings(admin_client, data: Path):
    client, _app, _cfg = admin_client
    resp = client.put("/api/config/dns-eyes.yaml", json={"content": "portal:\n  port: not-a-port\n"})
    assert resp.status_code == 422
    assert not (data / "dns-eyes.yaml").exists()
