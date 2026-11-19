"""Smoke tests: the CLI only starts the portal."""

from __future__ import annotations

from typer.testing import CliRunner

from dns_eyes import __version__
from dns_eyes.cli.main import app

runner = CliRunner()


def test_root_help_lists_only_serve():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "serve" in result.output
    for removed in ("verify", "preflight", "probe", "report", "matrix", "grid"):
        assert f" {removed} " not in result.output


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_serve_help():
    result = runner.invoke(app, ["serve", "--help"])
    assert result.exit_code == 0
    assert "--port" in result.output
