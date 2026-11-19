"""Credential resolution for Infoblox Grid WAPI sync."""

from __future__ import annotations

import pytest

from dns_eyes.config.loader import DnsEyesConfig, InfobloxGmSshConfig
from dns_eyes.grid import license_ssh
from dns_eyes.grid import sync as grid_sync
from dns_eyes.grid.sync import GridSyncService


@pytest.fixture(autouse=True)
def _clear_resolver():
    grid_sync.set_secret_resolver(None)
    license_ssh.set_secret_resolver(None)
    yield
    grid_sync.set_secret_resolver(None)
    license_ssh.set_secret_resolver(None)


def _cfg(**wapi) -> DnsEyesConfig:
    base = {
        "base_url": "https://ddi.example.test",
        "username_env": "INFOBLOX_WAPI_USERNAME",
        "password_env": "INFOBLOX_WAPI_PASSWORD",
    }
    base.update(wapi)
    return DnsEyesConfig.model_validate(
        {
            "portal": {"enabled": False, "secret_key": "test-secret-key"},
            "infoblox": {"wapi": base},
        }
    )


def test_grid_wapi_secret_ref_takes_precedence_over_env(monkeypatch):
    monkeypatch.setenv("INFOBLOX_WAPI_USERNAME", "env-user")
    monkeypatch.setenv("INFOBLOX_WAPI_PASSWORD", "env-pass")
    grid_sync.set_secret_resolver(
        lambda name: {
            "grid-user": "db-user",
            "grid-pass": "db-pass",
        }.get(name)
    )

    service = GridSyncService.from_config(
        _cfg(
            username_secret_ref="grid-user",
            password_secret_ref="grid-pass",
        )
    )

    assert service._client._cfg.username == "db-user"
    assert service._client._cfg.password == "db-pass"


def test_grid_wapi_tries_env_names_as_secret_names(monkeypatch):
    monkeypatch.delenv("INFOBLOX_WAPI_USERNAME", raising=False)
    monkeypatch.delenv("INFOBLOX_WAPI_PASSWORD", raising=False)
    grid_sync.set_secret_resolver(
        lambda name: {
            "INFOBLOX_WAPI_USERNAME": "db-user",
            "INFOBLOX_WAPI_PASSWORD": "db-pass",
        }.get(name)
    )

    service = GridSyncService.from_config(_cfg())

    assert service._client._cfg.username == "db-user"
    assert service._client._cfg.password == "db-pass"


def test_grid_wapi_falls_back_to_env_when_secret_missing(monkeypatch):
    monkeypatch.setenv("INFOBLOX_WAPI_USERNAME", "env-user")
    monkeypatch.setenv("INFOBLOX_WAPI_PASSWORD", "env-pass")
    grid_sync.set_secret_resolver(lambda _name: None)

    service = GridSyncService.from_config(_cfg(password_secret_ref="missing"))

    assert service._client._cfg.username == "env-user"
    assert service._client._cfg.password == "env-pass"


def test_grid_wapi_missing_credentials_names_sources(monkeypatch):
    monkeypatch.delenv("INFOBLOX_WAPI_USERNAME", raising=False)
    monkeypatch.delenv("INFOBLOX_WAPI_PASSWORD", raising=False)
    grid_sync.set_secret_resolver(lambda _name: None)

    with pytest.raises(ValueError) as exc:
        GridSyncService.from_config(_cfg(password_secret_ref="grid-pass"))

    msg = str(exc.value)
    assert "WAPI username and password required" in msg
    assert "INFOBLOX_WAPI_USERNAME" in msg
    assert "grid-pass" in msg
    assert "INFOBLOX_WAPI_PASSWORD" in msg


def test_gm_ssh_password_tries_env_name_as_secret_name(monkeypatch):
    monkeypatch.delenv("INFOBLOX_GM_SSH_PASSWORD", raising=False)
    license_ssh.set_secret_resolver(
        lambda name: {
            "INFOBLOX_GM_SSH_PASSWORD": "db-gm-pass",
        }.get(name)
    )

    cfg = InfobloxGmSshConfig(host="gm.example.test")

    assert license_ssh._resolve_password(cfg) == "db-gm-pass"


def test_gm_ssh_password_falls_back_to_env_when_secret_missing(monkeypatch):
    monkeypatch.setenv("INFOBLOX_GM_SSH_PASSWORD", "env-gm-pass")
    license_ssh.set_secret_resolver(lambda _name: None)

    cfg = InfobloxGmSshConfig(
        host="gm.example.test",
        password_secret_ref="missing-gm-secret",
    )

    assert license_ssh._resolve_password(cfg) == "env-gm-pass"


def test_gm_ssh_args_accept_first_seen_host_key(monkeypatch):
    monkeypatch.delenv("INFOBLOX_GM_SSH_PASSWORD", raising=False)

    args, env = license_ssh._build_ssh_args(InfobloxGmSshConfig(host="gm.example.test"))

    assert env is None
    assert "StrictHostKeyChecking=accept-new" in args


def test_gm_ssh_failure_summary_decodes_sshpass_exit_6():
    msg = license_ssh._summarise_ssh_failure("", "", returncode=6)

    assert "host key" in msg
    assert "unknown" in msg
