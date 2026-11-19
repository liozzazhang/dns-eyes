"""Shared fixtures for dns-eyes tests."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture()
def project_root() -> Path:
    """Return the dns-eyes repository root."""
    return Path(__file__).resolve().parents[1]


@pytest.fixture()
def verify_config_path(project_root: Path) -> Path:
    return project_root / "verification" / "config" / "verify.yaml"


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear environment variables that could interfere with tests."""
    for key in (
        "VERIFICATION_VERIFY_CONFIG",
        "VERIFICATION_SSH_PROFILES",
        "VERIFICATION_DC_ROOT",
    ):
        monkeypatch.delenv(key, raising=False)
