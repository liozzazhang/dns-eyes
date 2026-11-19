"""Tests for the unified config loader."""

from __future__ import annotations

from pathlib import Path

from dns_eyes.config.loader import DnsEyesConfig, find_config, load_config


def test_default_config(monkeypatch):
    monkeypatch.delenv("DNS_EYES_DATA_DIR", raising=False)
    cfg = DnsEyesConfig()
    assert cfg.store.backend == "sqlite"
    assert cfg.store.sqlite.path == Path("data/dns_eyes.db")
    assert cfg.verification.config == Path("data/datacenters.yaml")
    assert cfg.verification.ssh_profiles == Path("data/ssh.yaml")
    assert cfg.portal.scheduler.enabled is True
    assert cfg.dc_root is None


def test_data_dir_env_moves_every_default(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("DNS_EYES_DATA_DIR", str(tmp_path))
    cfg = load_config(auto_discover=False)
    assert cfg.store.sqlite.path == tmp_path / "dns_eyes.db"
    assert cfg.verification.config == tmp_path / "datacenters.yaml"
    assert cfg.report.output_dir == tmp_path / "reports"
    assert cfg.source_path == tmp_path / "dns-eyes.yaml"


def test_data_dir_config_file_is_picked_up(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("DNS_EYES_DATA_DIR", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "dns-eyes.yaml").write_text("portal:\n  port: 9191\n", encoding="utf-8")
    cfg = load_config()
    assert cfg.portal.port == 9191
    assert cfg.source_path == tmp_path / "dns-eyes.yaml"


def test_load_from_yaml(tmp_path: Path):
    p = tmp_path / "dns-eyes.yaml"
    p.write_text(
        """\
store:
  backend: sqlite
  sqlite:
    path: /tmp/test.db

report:
  output_dir: my_docs
  layout: report

portal:
  port: 9090

dc_root: /some/external/dc
""",
        encoding="utf-8",
    )
    cfg = load_config(p)
    assert cfg.store.sqlite.path == Path("/tmp/test.db")
    assert cfg.report.output_dir == Path("my_docs")
    assert cfg.report.layout == "report"
    assert cfg.portal.port == 9090
    assert cfg.source_path == p
    assert cfg.dc_root == Path("/some/external/dc")


def test_load_missing_returns_defaults():
    cfg = load_config(Path("/nonexistent/dns-eyes.yaml"), auto_discover=False)
    assert cfg.store.backend == "sqlite"


def test_find_config(tmp_path: Path):
    (tmp_path / "dns-eyes.yaml").write_text("store:\n  backend: sqlite\n", encoding="utf-8")
    found = find_config(tmp_path)
    assert found is not None
    assert found.name == "dns-eyes.yaml"


def test_find_config_not_found(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("DNS_EYES_DATA_DIR", str(tmp_path / "data"))
    found = find_config(tmp_path)
    assert found is None
