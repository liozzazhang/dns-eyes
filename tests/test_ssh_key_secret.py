"""Tests for the SSH-key secret type feature.

Covers:
- ``dns_eyes.security.ssh_key`` validation + ephemeral 0600 materialisation.
- ``secret_type`` round-trip through the SQLite secret store, incl. the
  ALTER-TABLE migration from a pre-``secret_type`` schema.
- ``HealthMonitor._build_ssh_health_cmd`` identity_override branch (the
  runtime that turns a decrypted key into ``ssh -i`` pubkey-only auth).
"""

from __future__ import annotations

import os
import sqlite3
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from dns_eyes.config.models import SecretRecord
from dns_eyes.security import (
    InvalidPrivateKeyError,
    ephemeral_key_file,
    is_encrypted_private_key,
    looks_like_private_key,
    validate_private_key,
)
from dns_eyes.store.sqlite import SQLiteStore

# A minimal unencrypted OpenSSH key blob: the base64 contains the ``bm9uZQ``
# ("none") cipher token that marks the key as *not* passphrase-protected.
UNENCRYPTED_OPENSSH = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAA=\n"
    "-----END OPENSSH PRIVATE KEY-----"
)

PEM_ENCRYPTED = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "Proc-Type: 4,ENCRYPTED\n"
    "DEK-Info: AES-128-CBC,0123456789ABCDEF\n"
    "abcdef==\n"
    "-----END RSA PRIVATE KEY-----"
)

PKCS8_ENCRYPTED = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nabcdef==\n-----END ENCRYPTED PRIVATE KEY-----"


class TestValidatePrivateKey:
    def test_accepts_unencrypted_openssh(self):
        out = validate_private_key(UNENCRYPTED_OPENSSH)
        assert out.endswith("\n")
        assert "OPENSSH PRIVATE KEY" in out

    def test_rejects_empty(self):
        with pytest.raises(InvalidPrivateKeyError):
            validate_private_key("   \n  ")

    def test_rejects_non_key(self):
        with pytest.raises(InvalidPrivateKeyError):
            validate_private_key("just some random text")

    def test_rejects_pem_encrypted(self):
        with pytest.raises(InvalidPrivateKeyError):
            validate_private_key(PEM_ENCRYPTED)

    def test_rejects_pkcs8_encrypted(self):
        with pytest.raises(InvalidPrivateKeyError):
            validate_private_key(PKCS8_ENCRYPTED)

    def test_looks_like_private_key(self):
        assert looks_like_private_key(UNENCRYPTED_OPENSSH)
        assert not looks_like_private_key("nope")

    def test_is_encrypted_detection(self):
        assert is_encrypted_private_key(PEM_ENCRYPTED)
        assert is_encrypted_private_key(PKCS8_ENCRYPTED)
        assert not is_encrypted_private_key(UNENCRYPTED_OPENSSH)


class TestEphemeralKeyFile:
    def test_materialises_0600_and_cleans_up(self):
        with ephemeral_key_file(UNENCRYPTED_OPENSSH) as path:
            assert path.exists()
            mode = stat.S_IMODE(os.stat(path).st_mode)
            assert mode == 0o600
            assert path.read_text().endswith("\n")
        assert not path.exists()

    def test_cleans_up_on_exception(self):
        captured: Path | None = None
        with pytest.raises(RuntimeError):
            with ephemeral_key_file(UNENCRYPTED_OPENSSH) as path:
                captured = path
                assert path.exists()
                raise RuntimeError("boom")
        assert captured is not None
        assert not captured.exists()


def _now() -> datetime:
    return datetime.now(UTC)


class TestSecretTypeStorage:
    def test_roundtrip_ssh_key_type(self):
        with tempfile.TemporaryDirectory() as d:
            store = SQLiteStore(str(Path(d) / "t.db"))
            rec = SecretRecord(
                name="mykey",
                encrypted_blob=b"\x01\x02\x03",
                secret_type="ssh_key",
                source="db",
                created_at=_now(),
                updated_at=_now(),
                created_by="tester",
            )
            store.secrets.save_secret(rec)
            got = store.secrets.get_secret("mykey")
            assert got is not None
            assert got.secret_type == "ssh_key"
            assert got.encrypted_blob == b"\x01\x02\x03"
            listed = {s.name: s.secret_type for s in store.secrets.list_secrets()}
            assert listed == {"mykey": "ssh_key"}

    def test_default_type_is_password(self):
        with tempfile.TemporaryDirectory() as d:
            store = SQLiteStore(str(Path(d) / "t.db"))
            rec = SecretRecord(
                name="pw",
                encrypted_blob=b"z",
                source="db",
                created_at=_now(),
                updated_at=_now(),
                created_by="tester",
            )
            store.secrets.save_secret(rec)
            assert store.secrets.get_secret("pw").secret_type == "password"

    def test_migration_from_pre_secret_type_schema(self):
        with tempfile.TemporaryDirectory() as d:
            db = str(Path(d) / "old.db")
            conn = sqlite3.connect(db)
            conn.execute(
                "CREATE TABLE secrets ("
                "name TEXT PRIMARY KEY, encrypted_blob BLOB NOT NULL, "
                "source TEXT NOT NULL DEFAULT 'db', "
                "created_at TEXT NOT NULL, updated_at TEXT NOT NULL, "
                "created_by TEXT NOT NULL DEFAULT '')"
            )
            now = _now().isoformat()
            conn.execute(
                "INSERT INTO secrets VALUES (?,?,?,?,?,?)",
                ("legacy", b"blob", "db", now, now, "x"),
            )
            conn.commit()
            conn.close()

            store = SQLiteStore(db)  # triggers _migrate
            got = store.secrets.get_secret("legacy")
            assert got is not None
            assert got.secret_type == "password"


class TestBuildSshHealthCmdIdentityOverride:
    def test_no_profile_identity_override_adds_pubkey_only(self):
        from dns_eyes.engine.health_monitor import HealthMonitor

        cmd = HealthMonitor._build_ssh_health_cmd(
            "host1.example.com",
            None,
            identity_override="/tmp/ephemeral_key",
        )
        assert "-i" in cmd
        assert "/tmp/ephemeral_key" in cmd
        assert "IdentitiesOnly=yes" in cmd
        assert "PreferredAuthentications=publickey" in cmd

    def test_no_profile_without_override_has_no_identity(self):
        from dns_eyes.engine.health_monitor import HealthMonitor

        cmd = HealthMonitor._build_ssh_health_cmd("host1.example.com", None)
        assert "-i" not in cmd
        assert "IdentitiesOnly=yes" not in cmd
