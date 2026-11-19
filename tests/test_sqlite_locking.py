"""How the store shares the database file with the other connections on it.

A write that times out on the lock must not leave its connection inside the
transaction. Left open, the transaction keeps the snapshot the write started on:
after any other connection commits, every write on it fails at once with
"database is locked", its reads stop seeing new rows, and the WAL cannot be
checkpointed.

Other processes (CLI runs, a second portal worker) open connections of their
own, which give up after waiting busy_timeout for the write lock: opening a
store must not take it, and no statement may hold it for long.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from dns_eyes.config.models import DCStatusRecord
from dns_eyes.store.sqlite import _WAL_SIZE_LIMIT, SQLiteStore


@pytest.fixture
def db(tmp_path) -> str:
    return str(tmp_path / "dns_eyes.db")


def _impatient(db: str) -> SQLiteStore:
    store = SQLiteStore(db)
    store.db_conn.execute("PRAGMA busy_timeout=50")
    return store


def test_a_write_that_timed_out_on_the_lock_leaves_no_transaction_behind(db):
    portal, other = _impatient(db), SQLiteStore(db)
    other.db_conn.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        portal.status.upsert_status(DCStatusRecord(dc_name="lhr15"))
    assert not portal.db_conn.in_transaction
    # A read inside a transaction left open would pin its snapshot.
    assert portal.status.list_status() == []

    other.status.upsert_status(DCStatusRecord(dc_name="man11"))
    portal.status.upsert_status(DCStatusRecord(dc_name="lhr15"))
    assert [s.dc_name for s in portal.status.list_status()] == ["lhr15", "man11"]


def test_a_batch_that_timed_out_on_the_lock_leaves_no_transaction_behind(db):
    portal, other = _impatient(db), SQLiteStore(db)
    portal.db_conn.execute("CREATE TABLE t (v TEXT)")
    other.db_conn.execute("BEGIN IMMEDIATE")

    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        portal.db_conn.executemany("INSERT INTO t VALUES (?)", [("a",), ("b",)])
    assert not portal.db_conn.in_transaction
    assert portal.db_conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 0

    other.db_conn.execute("INSERT INTO t VALUES ('img')")
    other.db_conn.commit()
    portal.db_conn.executemany("INSERT INTO t VALUES (?)", [("a",), ("b",)])
    portal.db_conn.commit()
    assert other.db_conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 3


def test_any_other_error_keeps_the_transaction_and_the_writes_already_in_it(db):
    conn = SQLiteStore(db).db_conn
    conn.execute("CREATE TABLE t (v TEXT)")
    conn.execute("INSERT INTO t VALUES ('kept')")

    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        conn.execute("SELECT * FROM missing")
    assert conn.in_transaction

    conn.commit()
    assert [row["v"] for row in conn.execute("SELECT v FROM t")] == ["kept"]


def test_the_wal_file_has_a_size_limit(db):
    assert SQLiteStore(db).db_conn.execute("PRAGMA journal_size_limit").fetchone()[0] == _WAL_SIZE_LIMIT


def test_a_store_opens_while_another_connection_holds_the_write_lock(db):
    SQLiteStore(db).close()
    holder = sqlite3.connect(db)
    holder.execute("BEGIN IMMEDIATE")
    try:
        SQLiteStore(db).close()
    finally:
        holder.close()


def _expired(store: SQLiteStore, dc_name: str, count: int = 1) -> None:
    old = datetime.now(UTC) - timedelta(days=100)
    for _ in range(count):
        store.status.save_history(DCStatusRecord(dc_name=dc_name, last_check_at=old))


def test_the_history_prune_finds_expired_rows_through_the_index(db):
    store = SQLiteStore(db)
    _expired(store, "lhr15")
    _expired(store, "man11")
    statements: list[str] = []
    store.db_conn.set_trace_callback(statements.append)
    assert store.status.prune_history(retention_days=90) == 2
    store.db_conn.set_trace_callback(None)

    plans = [
        row["detail"]
        for sql in statements
        if "dc_status_history" in sql
        for row in store.db_conn.execute("EXPLAIN QUERY PLAN " + sql)
    ]
    # A scan reads the whole table, gigabytes in production, while it holds the write lock.
    assert plans and not [p for p in plans if p.startswith("SCAN dc_status_history")]


def test_the_history_prune_deletes_in_batches_until_nothing_expired_is_left(db, monkeypatch):
    monkeypatch.setattr("dns_eyes.store.sqlite._PRUNE_BATCH", 2)
    store = SQLiteStore(db)
    _expired(store, "lhr15", count=5)
    _expired(store, "man11")
    store.status.save_history(DCStatusRecord(dc_name="lhr15", last_check_at=datetime.now(UTC)))

    assert store.status.prune_history(retention_days=90) == 6
    assert len(store.status.query_history("lhr15")) == 1
    assert store.status.query_history("man11") == []
