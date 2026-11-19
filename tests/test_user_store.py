"""Tests for the user / RBAC store (SQLite)."""

from __future__ import annotations

from pathlib import Path

import pytest

from dns_eyes.config.models import UserRecord, UserRole
from dns_eyes.store.sqlite import SQLiteStore


def _make_user(
    email: str = "admin@example.com",
    role: UserRole = UserRole.ADMIN,
    display_name: str = "Admin",
) -> UserRecord:
    return UserRecord(
        email=email,
        display_name=display_name,
        role=role,
        password_hash="$argon2id$v=19$m=65536,t=3,p=4$fakesalt$fakehash",
    )


@pytest.fixture()
def store(tmp_path: Path) -> SQLiteStore:
    return SQLiteStore(tmp_path / "test.db")


def test_save_and_get(store: SQLiteStore):
    user = _make_user()
    uid = store.users.save_user(user)
    got = store.users.get_user(uid)
    assert got is not None
    assert got.email == "admin@example.com"
    assert got.role == UserRole.ADMIN
    assert got.password_hash.startswith("$argon2id$")


def test_get_by_email(store: SQLiteStore):
    store.users.save_user(_make_user())
    got = store.users.get_user_by_email("admin@example.com")
    assert got is not None
    assert got.display_name == "Admin"


def test_get_missing(store: SQLiteStore):
    assert store.users.get_user("nonexistent") is None
    assert store.users.get_user_by_email("no@one.com") is None


def test_list_users(store: SQLiteStore):
    store.users.save_user(_make_user("a@example.com"))
    store.users.save_user(_make_user("b@example.com", role=UserRole.VIEWER))
    inactive = _make_user("c@example.com")
    inactive.active = False
    store.users.save_user(inactive)

    active = store.users.list_users(active_only=True)
    assert len(active) == 2

    all_users = store.users.list_users(active_only=False)
    assert len(all_users) == 3


def test_delete_user(store: SQLiteStore):
    user = _make_user()
    uid = store.users.save_user(user)
    assert store.users.delete_user(uid)
    assert store.users.get_user(uid) is None
    assert not store.users.delete_user(uid)


def test_count(store: SQLiteStore):
    assert store.users.count_users() == 0
    store.users.save_user(_make_user("a@example.com"))
    store.users.save_user(_make_user("b@example.com"))
    assert store.users.count_users() == 2


def test_password_hash_excluded_from_json():
    user = _make_user()
    j = user.model_dump_json()
    assert "argon2id" not in j
    assert "fakehash" not in j


def test_user_roles():
    assert UserRole.ADMIN.value == "admin"
    assert UserRole.OPERATOR.value == "operator"
    assert UserRole.VIEWER.value == "viewer"
