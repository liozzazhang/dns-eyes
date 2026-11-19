"""Tests verifying SQLiteStore conforms to the store contracts."""

from __future__ import annotations

from pathlib import Path

from dns_eyes.store.base import (
    DCStoreBase,
    RunStoreBase,
    StoreBase,
    UserStoreBase,
)
from dns_eyes.store.sqlite import SQLiteRunStore, SQLiteStore


def test_sqlite_store_is_store_base():
    assert issubclass(SQLiteStore, StoreBase)


def test_sqlite_run_store_compat_is_run_store_base():
    assert issubclass(SQLiteRunStore, RunStoreBase)


def test_unified_sub_stores(tmp_path: Path):
    with SQLiteStore(tmp_path / "test.db") as store:
        assert isinstance(store, StoreBase)
        assert isinstance(store.runs, RunStoreBase)
        assert isinstance(store.dcs, DCStoreBase)
        assert isinstance(store.users, UserStoreBase)


def test_run_contract_methods_present():
    required = {
        "save",
        "get",
        "get_or_raise",
        "list_runs",
        "latest",
        "previous",
        "diff",
        "diff_latest",
        "delete",
        "prune",
        "count",
    }
    actual = {m for m in dir(RunStoreBase) if not m.startswith("_")}
    missing = required - actual
    assert not missing, f"Missing methods on RunStoreBase: {missing}"


def test_dc_contract_methods_present():
    required = {"save_dc", "get_dc", "get_dc_by_id", "list_dcs", "delete_dc", "count_dcs"}
    actual = {m for m in dir(DCStoreBase) if not m.startswith("_")}
    missing = required - actual
    assert not missing, f"Missing methods on DCStoreBase: {missing}"


def test_user_contract_methods_present():
    required = {"save_user", "get_user", "get_user_by_email", "list_users", "delete_user", "count_users"}
    actual = {m for m in dir(UserStoreBase) if not m.startswith("_")}
    missing = required - actual
    assert not missing, f"Missing methods on UserStoreBase: {missing}"


def test_context_manager_protocol(tmp_path: Path):
    with SQLiteStore(tmp_path / "test.db") as store:
        assert store.runs.count() == 0
        assert store.dcs.count_dcs() == 0
        assert store.users.count_users() == 0
