"""Tests for the unified config loader."""

from __future__ import annotations

from pathlib import Path

from dns_eyes.config.loader import DnsEyesConfig, find_config, load_config


def test_default_config():
    cfg = DnsEyesConfig()
    assert cfg.store.backend == "sqlite"
    assert cfg.report.layout == "ghpages"
    assert cfg.portal.enabled is False
    assert cfg.dc_root is None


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
  enabled: true
  port: 9090

dc_root: /some/external/dc
""",
        encoding="utf-8",
    )
    cfg = load_config(p)
    assert cfg.store.sqlite.path == Path("/tmp/test.db")
    assert cfg.report.output_dir == Path("my_docs")
    assert cfg.report.layout == "report"
    assert cfg.portal.enabled is True
    assert cfg.portal.port == 9090
    assert cfg.dc_root == Path("/some/external/dc")


def test_load_missing_returns_defaults():
    cfg = load_config(Path("/nonexistent/dns-eyes.yaml"), auto_discover=False)
    assert cfg.store.backend == "sqlite"


def test_find_config(tmp_path: Path):
    (tmp_path / "dns-eyes.yaml").write_text("store:\n  backend: sqlite\n", encoding="utf-8")
    found = find_config(tmp_path)
    assert found is not None
    assert found.name == "dns-eyes.yaml"


def test_find_config_not_found(tmp_path: Path):
    found = find_config(tmp_path)
    assert found is None
