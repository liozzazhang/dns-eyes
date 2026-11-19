"""Smoke tests: CLI import and --help."""

from __future__ import annotations

from typer.testing import CliRunner

from dns_eyes import __version__
from dns_eyes.cli.main import app

runner = CliRunner()


def test_root_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "dns-eyes" in result.output.lower() or "dns" in result.output.lower()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_verify_help():
    result = runner.invoke(app, ["verify", "--help"])
    assert result.exit_code == 0
    assert "verify" in result.output.lower()


def test_preflight_help():
    result = runner.invoke(app, ["preflight", "--help"])
    assert result.exit_code == 0
    assert "preflight" in result.output.lower()


def test_probe_help():
    result = runner.invoke(app, ["probe", "--help"])
    assert result.exit_code == 0
    assert "probe" in result.output.lower()


def test_infoblox_help():
    result = runner.invoke(app, ["infoblox", "--help"])
    assert result.exit_code == 0
    assert "infoblox" in result.output.lower()


def test_report_help():
    result = runner.invoke(app, ["report", "--help"])
    assert result.exit_code == 0
    assert "report" in result.output.lower()
