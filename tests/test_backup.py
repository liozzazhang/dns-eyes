"""Tests for the backup engine: compaction, pruning, and orphan sweeping."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from dns_eyes.engine.backup import _MIN_KEEP, _RETRY_AFTER_FAILURE, BackupManager, BackupScheduler, _fmt_bytes


class _FakeBackupStore:
    """In-memory stand-in for ``SQLiteStore._BackupStore``."""

    def __init__(self) -> None:
        self.records: dict[str, dict] = {}
        self.config: dict = {
            "enabled": True,
            "interval_hours": 24,
            "retention_days": 7,
            "next_backup_at": None,
        }

    def get_config(self) -> dict:
        return dict(self.config)

    def save_config(self, **kw) -> None:
        self.config.update(kw)

    def save_record(self, **kw) -> None:
        self.records[kw["backup_id"]] = dict(kw)

    def get_record(self, backup_id: str) -> dict | None:
        rec = self.records.get(backup_id)
        return dict(rec) if rec else None

    def delete_record(self, backup_id: str) -> bool:
        return self.records.pop(backup_id, None) is not None

    def list_records(self) -> list[dict]:
        return sorted(
            (dict(r) for r in self.records.values()),
            key=lambda r: r["created_at"],
            reverse=True,
        )


@pytest.fixture
def live_db(tmp_path: Path) -> Path:
    """A WAL-mode database carrying free pages, so compaction is observable."""
    db = tmp_path / "dns_eyes.db"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, blob TEXT)")
    conn.executemany("INSERT INTO t (blob) VALUES (?)", [("x" * 2000,) for _ in range(3000)])
    conn.commit()
    conn.execute("DELETE FROM t WHERE id % 2 = 0")
    conn.commit()
    conn.close()
    return db


@pytest.fixture
def mgr(live_db: Path) -> BackupManager:
    conn = sqlite3.connect(live_db)
    conn.row_factory = sqlite3.Row
    return BackupManager(conn=conn, backup_store=_FakeBackupStore(), db_path=live_db)


@pytest.fixture
def mgr_custom_backup_dir(live_db: Path, tmp_path: Path) -> BackupManager:
    conn = sqlite3.connect(live_db)
    conn.row_factory = sqlite3.Row
    backup_dir = tmp_path / "external-backups"
    return BackupManager(
        conn=conn,
        backup_store=_FakeBackupStore(),
        db_path=live_db,
        backup_dir=backup_dir,
    )


def _locked(**_kw) -> None:
    raise sqlite3.OperationalError("database is locked")


# ── Backup creation ───────────────────────────────────────────────────


def test_backup_honours_custom_backup_dir(mgr_custom_backup_dir: BackupManager, tmp_path: Path) -> None:
    backup_dir = tmp_path / "external-backups"
    rec = mgr_custom_backup_dir.create_backup(kind="manual")
    assert mgr_custom_backup_dir.backup_dir == backup_dir
    assert (backup_dir / rec["filename"]).is_file()


def test_backup_is_compacted(mgr: BackupManager, live_db: Path) -> None:
    """VACUUM INTO must drop the free pages left by the DELETE."""
    rec = mgr.create_backup(kind="manual")
    backup = mgr.backup_dir / rec["filename"]

    assert backup.exists()
    assert rec["file_size"] < live_db.stat().st_size, "backup should be smaller"
    assert rec["file_size"] == backup.stat().st_size


def test_backup_is_a_usable_database(mgr: BackupManager) -> None:
    rec = mgr.create_backup()
    backup = mgr.backup_dir / rec["filename"]

    conn = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 1500


def test_backup_has_no_wal_sidecar(mgr: BackupManager) -> None:
    """The snapshot must be self-contained: WAL folded in, nothing alongside."""
    rec = mgr.create_backup()
    backup = mgr.backup_dir / rec["filename"]

    assert not Path(f"{backup}-wal").exists()
    assert not Path(f"{backup}-shm").exists()


def test_restore_round_trip(mgr: BackupManager) -> None:
    rec = mgr.create_backup()
    mgr._conn.execute("DELETE FROM t")  # noqa: SLF001
    mgr._conn.commit()  # noqa: SLF001
    assert mgr._conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 0  # noqa: SLF001

    mgr.restore_backup(rec["backup_id"])
    assert mgr._conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 1500  # noqa: SLF001


def test_failed_backup_leaves_no_partial_file(mgr: BackupManager) -> None:
    """A pre-existing target makes VACUUM INTO fail; no orphan may survive."""
    mgr.backup_dir.mkdir(parents=True, exist_ok=True)
    # Force the collision by pointing the manager at an unwritable directory.
    mgr._db_path = Path("/nonexistent/missing.db")  # noqa: SLF001

    with pytest.raises(sqlite3.Error):
        mgr.create_backup()

    assert list(mgr.backup_dir.glob("*.db")) == []


def test_a_snapshot_that_failed_part_way_leaves_no_journal(mgr: BackupManager, monkeypatch) -> None:
    def disk_full(target: Path) -> None:
        target.write_bytes(b"partial")
        Path(f"{target}-journal").write_bytes(b"journal")
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(mgr, "_snapshot", disk_full)
    with pytest.raises(sqlite3.OperationalError):
        mgr.create_backup()

    assert list(mgr.backup_dir.iterdir()) == []


def test_a_backup_that_could_not_be_recorded_leaves_no_file(mgr: BackupManager, monkeypatch) -> None:
    """Unrecorded, a full copy of the database would sit on disk for the whole retention window."""
    monkeypatch.setattr(mgr._bs, "save_record", _locked)  # noqa: SLF001
    with pytest.raises(sqlite3.OperationalError):
        mgr.create_backup()

    assert list(mgr.backup_dir.iterdir()) == []


# ── Age-based pruning with a min-keep floor ───────────────────────────


def _seed(mgr: BackupManager, ages_days: list[int]) -> list[str]:
    """Register one backup record (and file) per entry in *ages_days*."""
    mgr.backup_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    ids: list[str] = []
    for i, age in enumerate(ages_days):
        backup_id = f"seed{i:02d}"
        filename = f"dns_eyes_backup_{backup_id}.db"
        (mgr.backup_dir / filename).write_bytes(b"x")
        mgr._bs.save_record(  # noqa: SLF001
            backup_id=backup_id,
            filename=filename,
            file_size=1,
            kind="scheduled",
            created_at=(now - timedelta(days=age)).isoformat(),
            notes="",
        )
        ids.append(backup_id)
    return ids


def test_prune_deletes_expired(mgr: BackupManager) -> None:
    _seed(mgr, [0, 1, 2, 30, 40])
    deleted = mgr.prune_old_backups(retention_days=7)

    assert len(deleted) == 2, "the two >7d backups beyond the floor should go"
    assert len(mgr._bs.list_records()) == 3  # noqa: SLF001


def test_min_keep_floor_protects_newest(mgr: BackupManager) -> None:
    """Every backup is expired, yet _MIN_KEEP must survive."""
    _seed(mgr, [30, 40, 50, 60, 70])
    mgr.prune_old_backups(retention_days=7)

    survivors = mgr._bs.list_records()  # noqa: SLF001
    assert len(survivors) == _MIN_KEEP
    # The newest ones are the keepers: ages 30, 40, 50.
    assert {r["backup_id"] for r in survivors} == {"seed00", "seed01", "seed02"}


def test_prune_is_noop_when_all_fresh(mgr: BackupManager) -> None:
    _seed(mgr, [0, 1, 2, 3])
    assert mgr.prune_old_backups(retention_days=7) == []
    assert len(mgr._bs.list_records()) == 4  # noqa: SLF001


def test_prune_removes_files_from_disk(mgr: BackupManager) -> None:
    _seed(mgr, [0, 1, 2, 99])
    mgr.prune_old_backups(retention_days=7)

    assert not (mgr.backup_dir / "dns_eyes_backup_seed03.db").exists()
    assert (mgr.backup_dir / "dns_eyes_backup_seed00.db").exists()


def test_prune_survives_missing_file(mgr: BackupManager) -> None:
    """A record whose file was deleted by hand must not raise."""
    _seed(mgr, [0, 1, 2, 99])
    (mgr.backup_dir / "dns_eyes_backup_seed03.db").unlink()

    assert mgr.prune_old_backups(retention_days=7) == ["seed03"]


def test_prune_ignores_unparseable_timestamps(mgr: BackupManager) -> None:
    _seed(mgr, [0, 1, 2, 99])
    mgr._bs.records["seed03"]["created_at"] = "not-a-date"  # noqa: SLF001

    assert mgr.prune_old_backups(retention_days=7) == []


# ── Orphan sweeping ───────────────────────────────────────────────────


def _age_file(path: Path, days: int) -> None:
    stamp = (datetime.now(UTC) - timedelta(days=days)).timestamp()
    import os

    os.utime(path, (stamp, stamp))


def test_orphan_file_is_swept(mgr: BackupManager) -> None:
    """A file with no record is exactly what record-driven pruning misses."""
    mgr.backup_dir.mkdir(parents=True, exist_ok=True)
    orphan = mgr.backup_dir / "dns_eyes_backup_20200101T000000Z_dead0000.db"
    orphan.write_bytes(b"x")
    _age_file(orphan, 99)

    assert mgr.prune_orphan_files(retention_days=7) == [orphan.name]
    assert not orphan.exists()


def test_orphan_within_retention_is_kept(mgr: BackupManager) -> None:
    mgr.backup_dir.mkdir(parents=True, exist_ok=True)
    orphan = mgr.backup_dir / "dns_eyes_backup_20200101T000000Z_dead0001.db"
    orphan.write_bytes(b"x")
    _age_file(orphan, 2)

    assert mgr.prune_orphan_files(retention_days=7) == []
    assert orphan.exists()


def test_fresh_orphan_is_kept_during_grace(mgr: BackupManager) -> None:
    """An in-flight backup has no record yet and must not be swept."""
    mgr.backup_dir.mkdir(parents=True, exist_ok=True)
    inflight = mgr.backup_dir / "dns_eyes_backup_20200101T000000Z_dead0002.db"
    inflight.write_bytes(b"x")  # mtime = now

    assert mgr.prune_orphan_files(retention_days=0) == []
    assert inflight.exists()


def test_recorded_file_is_never_swept_as_orphan(mgr: BackupManager) -> None:
    _seed(mgr, [99])
    tracked = mgr.backup_dir / "dns_eyes_backup_seed00.db"
    _age_file(tracked, 99)

    assert mgr.prune_orphan_files(retention_days=7) == []
    assert tracked.exists()


def test_orphan_sidecars_are_swept(mgr: BackupManager) -> None:
    """Readers leave -wal/-shm and a failed VACUUM INTO leaves -journal; they leak if only .db is considered."""
    mgr.backup_dir.mkdir(parents=True, exist_ok=True)
    base = mgr.backup_dir / "dns_eyes_backup_20200101T000000Z_dead0003.db"
    wal = Path(f"{base}-wal")
    shm = Path(f"{base}-shm")
    journal = Path(f"{base}-journal")
    wal.write_bytes(b"")
    shm.write_bytes(b"")
    journal.write_bytes(b"")

    deleted = mgr.prune_orphan_files(retention_days=7)
    assert set(deleted) == {wal.name, shm.name, journal.name}
    assert not wal.exists()
    assert not shm.exists()
    assert not journal.exists()


def test_prune_sweeps_orphans_too(mgr: BackupManager) -> None:
    """The scheduler only calls prune_old_backups, so it must cover both."""
    mgr.backup_dir.mkdir(parents=True, exist_ok=True)
    orphan = mgr.backup_dir / "dns_eyes_backup_20200101T000000Z_dead0004.db"
    orphan.write_bytes(b"x")
    _age_file(orphan, 99)

    mgr.prune_old_backups(retention_days=7)
    assert not orphan.exists()


def test_no_backup_dir_is_not_an_error(mgr: BackupManager) -> None:
    assert not mgr.backup_dir.exists()
    assert mgr.prune_orphan_files(retention_days=7) == []


# ── Scheduler ─────────────────────────────────────────────────────────


def _due(mgr: BackupManager) -> BackupScheduler:
    mgr._bs.config["next_backup_at"] = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()  # noqa: SLF001
    return BackupScheduler(mgr)


def test_a_failed_scheduled_backup_is_retried_in_an_hour_not_at_the_next_poll(mgr: BackupManager, monkeypatch) -> None:
    attempts: list[dict] = []

    def fail(**kw) -> dict:
        attempts.append(kw)
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(mgr, "create_backup", fail)
    scheduler = _due(mgr)
    scheduler._maybe_backup()  # noqa: SLF001
    scheduler._maybe_backup()  # noqa: SLF001

    assert len(attempts) == 1
    next_at = datetime.fromisoformat(mgr._bs.config["next_backup_at"])  # noqa: SLF001
    assert _RETRY_AFTER_FAILURE - timedelta(minutes=1) < next_at - datetime.now(UTC) <= _RETRY_AFTER_FAILURE


def test_the_scheduler_waits_even_when_it_cannot_save_the_schedule(mgr: BackupManager, monkeypatch) -> None:
    attempts: list[dict] = []
    monkeypatch.setattr(mgr, "create_backup", lambda **kw: attempts.append(kw))
    scheduler = _due(mgr)
    monkeypatch.setattr(mgr._bs, "save_config", _locked)  # noqa: SLF001

    with pytest.raises(sqlite3.OperationalError):
        scheduler._maybe_backup()  # noqa: SLF001
    scheduler._maybe_backup()  # noqa: SLF001

    assert len(attempts) == 1


# ── Size formatting ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("size", "expected"),
    [
        (0, "0.0 B"),
        (512, "512.0 B"),
        (1024, "1.0 KB"),
        (1_681_281_024, "1.6 GB"),  # regression: floor division reported "1.0 GB"
        (746_913_792, "712.3 MB"),
    ],
)
def test_fmt_bytes(size: int, expected: str) -> None:
    assert _fmt_bytes(size) == expected
