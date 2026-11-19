"""Tests for ``dns-eyes dc`` CLI subcommands."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from dns_eyes.cli.dc import app
from dns_eyes.store.sqlite import SQLiteStore

runner = CliRunner()

_SAMPLE_COMPUTE = {
    "region": "us-west",
    "probes": ["nrt-jump", "fra-jump"],
    "roles": {
        "ns": {
            "instances": [
                {"hostname": "ns101.example.com", "management_ip": "192.0.2.11"},
                {"hostname": "ns102.example.com", "management_ip": "192.0.2.12"},
            ],
            "anycast_vips": ["192.0.2.10"],
            "checks": ["infoblox_status", "infoblox_bgp"],
        }
    },
}


@pytest.fixture()
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "test.db"


@pytest.fixture()
def compute_yaml(tmp_path: Path) -> Path:
    p = tmp_path / "compute.yaml"
    p.write_text(yaml.dump(_SAMPLE_COMPUTE), encoding="utf-8")
    return p


def test_dc_import_and_list(compute_yaml: Path, db_path: Path) -> None:
    result = runner.invoke(app, ["import", "dfw14", "--compute", str(compute_yaml), "--db", str(db_path)])
    assert result.exit_code == 0
    assert "Imported DC" in result.output
    assert "2 instance" in result.output

    result = runner.invoke(app, ["list", "--db", str(db_path)])
    assert result.exit_code == 0
    assert "dfw14" in result.output


def test_dc_show(compute_yaml: Path, db_path: Path) -> None:
    runner.invoke(app, ["import", "dfw14", "--compute", str(compute_yaml), "--db", str(db_path)])
    result = runner.invoke(app, ["show", "dfw14", "--db", str(db_path)])
    assert result.exit_code == 0
    assert "ns101" in result.output


def test_dc_show_json(compute_yaml: Path, db_path: Path) -> None:
    runner.invoke(app, ["import", "dfw14", "--compute", str(compute_yaml), "--db", str(db_path)])
    result = runner.invoke(app, ["show", "dfw14", "--json", "--db", str(db_path)])
    assert result.exit_code == 0
    assert '"dc_name"' in result.output


def test_dc_enable_disable(compute_yaml: Path, db_path: Path) -> None:
    runner.invoke(app, ["import", "dfw14", "--compute", str(compute_yaml), "--db", str(db_path)])
    result = runner.invoke(app, ["disable", "dfw14", "--db", str(db_path)])
    assert result.exit_code == 0
    assert "disabled" in result.output

    with SQLiteStore(db_path) as store:
        dc = store.dcs.get_dc("dfw14")
        assert dc is not None
        assert not dc.enabled

    result = runner.invoke(app, ["enable", "dfw14", "--db", str(db_path)])
    assert result.exit_code == 0
    assert "enabled" in result.output


def test_dc_delete(compute_yaml: Path, db_path: Path) -> None:
    runner.invoke(app, ["import", "dfw14", "--compute", str(compute_yaml), "--db", str(db_path)])
    result = runner.invoke(app, ["delete", "dfw14", "--yes", "--db", str(db_path)])
    assert result.exit_code == 0
    assert "deleted" in result.output

    result = runner.invoke(app, ["list", "--db", str(db_path)])
    assert "dfw14" not in result.output


def test_dc_not_found(db_path: Path) -> None:
    result = runner.invoke(app, ["show", "nonexistent", "--db", str(db_path)])
    assert result.exit_code == 1


# ── import-all from verify.yaml ──────────────────────────────────────

_SAMPLE_VERIFY = {
    "defaults": {
        "probe_region": ["nrt"],
        "roles": {
            "ns": {"features": ["infoblox_status"], "anycast": ["192.0.2.10"]},
        },
    },
    "dcs": {
        "jfk12": {
            "roles": {
                "ns": {"features": ["infoblox_status"], "anycast": ["192.0.2.10"]},
            },
        },
        "sjc13": {
            "roles": {
                "ns": {"features": ["infoblox_status"], "anycast": ["192.0.2.10"]},
            },
        },
    },
}


@pytest.fixture()
def verify_yaml(tmp_path: Path) -> Path:
    p = tmp_path / "verify.yaml"
    p.write_text(yaml.dump(_SAMPLE_VERIFY), encoding="utf-8")
    return p


def test_dc_import_all(verify_yaml: Path, db_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "import-all",
            "--config",
            str(verify_yaml),
            "--db",
            str(db_path),
        ],
    )
    assert result.exit_code == 0
    assert "Imported 2 DC(s)" in result.output

    result = runner.invoke(app, ["list", "--db", str(db_path)])
    assert "jfk12" in result.output
    assert "sjc13" in result.output


def test_dc_import_all_skip_existing(
    verify_yaml: Path,
    compute_yaml: Path,
    db_path: Path,
) -> None:
    runner.invoke(app, ["import", "jfk12", "--compute", str(compute_yaml), "--db", str(db_path)])

    result = runner.invoke(
        app,
        [
            "import-all",
            "--config",
            str(verify_yaml),
            "--db",
            str(db_path),
        ],
    )
    assert result.exit_code == 0
    assert "Imported 1 DC(s)" in result.output
    assert "Skipped 1 existing" in result.output


def test_dc_import_all_overwrite(
    verify_yaml: Path,
    compute_yaml: Path,
    db_path: Path,
) -> None:
    runner.invoke(app, ["import", "jfk12", "--compute", str(compute_yaml), "--db", str(db_path)])

    result = runner.invoke(
        app,
        [
            "import-all",
            "--config",
            str(verify_yaml),
            "--overwrite",
            "--db",
            str(db_path),
        ],
    )
    assert result.exit_code == 0
    assert "Imported 2 DC(s)" in result.output


def test_dc_import_all_missing_file(db_path: Path, tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "import-all",
            "--config",
            str(tmp_path / "nope.yaml"),
            "--db",
            str(db_path),
        ],
    )
    assert result.exit_code == 1
    assert "not found" in result.output
