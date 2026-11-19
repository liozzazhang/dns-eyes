"""Tests for ``dns-eyes report import-all`` batch import command."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from dns_eyes.cli.report import app
from dns_eyes.store.sqlite import SQLiteStore

runner = CliRunner()

_SAMPLE_REPORT = {
    "status": "success",
    "dcs": {
        "dfw14": {
            "dc": "dfw14",
            "status": "success",
            "roles": {
                "ns": {
                    "status": "success",
                    "features": {
                        "infoblox_status": {
                            "feature_id": "infoblox_status",
                            "status": "success",
                            "message": "ok",
                            "subchecks": [],
                        }
                    },
                }
            },
        }
    },
}


@pytest.fixture()
def src_dir(tmp_path: Path) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    for ts in ("20260322T103607Z", "20260323T075510Z", "20260324T055249Z"):
        p = src / f"verify-dfw14-{ts}.yaml"
        p.write_text(yaml.dump(_SAMPLE_REPORT), encoding="utf-8")
    src_json = src / "verify-sjc13-20260324T070251Z.json"
    src_json.write_text(json.dumps(_SAMPLE_REPORT), encoding="utf-8")
    return src


@pytest.fixture()
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "test.db"


def test_import_all_yaml(src_dir: Path, db_path: Path) -> None:
    result = runner.invoke(app, ["import-all", str(src_dir), "--db", str(db_path)])
    assert result.exit_code == 0
    assert "3 imported" in result.output or "4 imported" in result.output

    with SQLiteStore(db_path) as store:
        assert store.runs.count() >= 3


def test_import_all_skip_existing(src_dir: Path, db_path: Path) -> None:
    runner.invoke(app, ["import-all", str(src_dir), "--db", str(db_path)])
    result2 = runner.invoke(app, ["import-all", str(src_dir), "--db", str(db_path)])
    assert result2.exit_code == 0
    assert "skipped" in result2.output


def test_import_all_overwrite(src_dir: Path, db_path: Path) -> None:
    runner.invoke(app, ["import-all", str(src_dir), "--db", str(db_path)])
    result = runner.invoke(app, ["import-all", str(src_dir), "--db", str(db_path), "--overwrite"])
    assert result.exit_code == 0
    assert "0 skipped" in result.output or "skipped" not in result.output


def test_import_all_empty_dir(tmp_path: Path, db_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    result = runner.invoke(app, ["import-all", str(empty), "--db", str(db_path)])
    assert result.exit_code == 0
    assert "No verify" in result.output


def test_import_all_missing_dir(db_path: Path) -> None:
    result = runner.invoke(app, ["import-all", "/nonexistent/path", "--db", str(db_path)])
    assert result.exit_code == 1
