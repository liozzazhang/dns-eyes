"""Tests for SQLite RunStore."""

from __future__ import annotations

from datetime import UTC
from pathlib import Path

import pytest

from dns_eyes.config.models import (
    DCRecord,
    FeatureRecord,
    RoleRecord,
    RunRecord,
    SubcheckRecord,
)
from dns_eyes.store import RunStore


def _make_run(run_id: str, dc: str = "dfw14", status: str = "success") -> RunRecord:
    return RunRecord(
        run_id=run_id,
        status=status,
        dc_filter=dc,
        dcs={
            dc: DCRecord(
                dc=dc,
                status=status,
                roles={
                    "ns": RoleRecord(
                        role="ns",
                        status=status,
                        features={
                            "bgp": FeatureRecord(
                                feature_id="bgp",
                                status=status,
                                subchecks=[SubcheckRecord(name="peer1", status=status)],
                            )
                        },
                    )
                },
            )
        },
    )


@pytest.fixture()
def store(tmp_path: Path) -> RunStore:
    return RunStore(tmp_path / "test.db")


def test_save_and_get(store: RunStore):
    r = _make_run("run1")
    store.save(r)
    got = store.get("run1")
    assert got is not None
    assert got.run_id == "run1"
    assert got.dcs["dfw14"].roles["ns"].features["bgp"].status == "success"


def test_get_missing(store: RunStore):
    assert store.get("nonexistent") is None


def test_get_or_raise(store: RunStore):
    with pytest.raises(KeyError, match="nonexistent"):
        store.get_or_raise("nonexistent")


def test_list_runs(store: RunStore):
    from datetime import datetime, timedelta

    t1 = datetime(2025, 1, 1, tzinfo=UTC)
    t2 = t1 + timedelta(hours=1)
    r1 = _make_run("r1")
    r1.started_at = t1
    r2 = _make_run("r2", status="failure")
    r2.started_at = t2
    store.save(r1)
    store.save(r2)

    runs = store.list_runs()
    assert len(runs) == 2
    assert runs[0].run_id == "r2"

    runs_ok = store.list_runs(status="success")
    assert len(runs_ok) == 1
    assert runs_ok[0].run_id == "r1"


def test_list_filter_dc(store: RunStore):
    store.save(_make_run("r1", dc="dfw14"))
    store.save(_make_run("r2", dc="sjc12"))
    assert len(store.list_runs(dc="dfw14")) == 1
    assert len(store.list_runs(dc="sjc12")) == 1


def test_latest(store: RunStore):
    from datetime import datetime, timedelta

    t1 = datetime(2025, 1, 1, tzinfo=UTC)
    r1 = _make_run("r1")
    r1.started_at = t1
    r2 = _make_run("r2")
    r2.started_at = t1 + timedelta(hours=1)
    store.save(r1)
    store.save(r2)
    assert store.latest().run_id == "r2"


def test_previous(store: RunStore):
    from datetime import datetime, timedelta

    t1 = datetime(2025, 1, 1, tzinfo=UTC)
    r1 = _make_run("r1")
    r1.started_at = t1
    r2 = _make_run("r2")
    r2.started_at = t1 + timedelta(hours=1)
    store.save(r1)
    store.save(r2)
    prev = store.previous("r2")
    assert prev is not None
    assert prev.run_id == "r1"


def test_diff(store: RunStore):
    r1 = _make_run("r1", status="success")
    r2 = _make_run("r2", status="failure")
    r2.dcs["dfw14"].roles["ns"].features["bgp"].status = "failure"
    store.save(r1)
    store.save(r2)
    d = store.diff("r1", "r2")
    assert d.old_run_id == "r1"
    assert d.new_run_id == "r2"
    assert len(d.regressions) == 1


def test_delete(store: RunStore):
    store.save(_make_run("r1"))
    assert store.delete("r1")
    assert store.get("r1") is None
    assert not store.delete("r1")


def test_prune(store: RunStore):
    from datetime import datetime, timedelta

    base = datetime(2025, 1, 1, tzinfo=UTC)
    for i in range(5):
        r = _make_run(f"r{i}")
        r.started_at = base + timedelta(hours=i)
        store.save(r)
    assert store.count() == 5
    deleted = store.prune(keep=2)
    assert deleted == 3
    assert store.count() == 2
    remaining = store.list_runs()
    assert {r.run_id for r in remaining} == {"r3", "r4"}


def test_context_manager(tmp_path: Path):
    with RunStore(tmp_path / "ctx.db") as s:
        s.save(_make_run("r1"))
        assert s.count() == 1
