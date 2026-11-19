"""Backup and restore engine for dns-eyes.

Provides :class:`BackupManager` for creating/restoring SQLite backups and
:class:`BackupScheduler` for running automated periodic backups in the
background via asyncio.

Backup files are stored as plain SQLite databases in a ``backups/``
subdirectory next to the main database file.  Snapshots are taken with
``VACUUM INTO``, which yields a *compacted* copy: free pages left behind by
deletions are dropped and the WAL is folded in, so a backup is typically far
smaller than the live file.  It runs on a private read-only connection, so
the shared live connection stays free to serve requests, and WAL mode lets
writers proceed concurrently.

Restore is performed with ``backup_conn.backup(live_conn)``.  This rewrites
every page of the live database with pages from the backup file while the
server continues to run — no restart is required.
"""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

log = logging.getLogger(__name__)

_DEFAULT_BACKUP_SUBDIR = "backups"
_BACKUP_GLOB = "dns_eyes_backup_*.db"
# ``VACUUM INTO`` leaves a ``-journal`` behind when it fails part-way; a reader
# of a backup can leave ``-wal``/``-shm``.
_SIDECARS = ("-journal", "-wal", "-shm")

# A scheduled backup that failed is tried again after this long, not at the next
# poll: every attempt writes a full copy of the database.
_RETRY_AFTER_FAILURE = timedelta(hours=1)

# ``VACUUM INTO`` landed in SQLite 3.27.0; older runtimes fall back to the
# page-for-page online backup API.
_MIN_VACUUM_INTO = (3, 27, 0)

# Default retention.  Backups are full database copies, so a long window on a
# multi-GB database eats disk fast; a week of daily snapshots is the tradeoff.
_DEFAULT_RETENTION_DAYS = 7
_DEFAULT_INTERVAL_HOURS = 24

# Orphans younger than this are left alone: a backup in flight has no record
# until ``VACUUM INTO`` finishes, and must not be swept out from under itself.
_ORPHAN_GRACE = timedelta(hours=6)

# Floor on age-based pruning.  Backups only happen while the server is up, so a
# deployment that is offline longer than the retention window would otherwise
# expire its last surviving backup and leave nothing to restore from.  The N
# newest are always kept, however old they are.
_MIN_KEEP = 3


# ═══════════════════════════════════════════════════════════════════════
# BackupManager
# ═══════════════════════════════════════════════════════════════════════


class BackupManager:
    """Create, list, restore, and prune database backups.

    Parameters
    ----------
    conn:
        The live SQLite connection shared by :class:`~dns_eyes.store.sqlite.SQLiteStore`.
    backup_store:
        The ``_BackupStore`` sub-store for persisting config and records.
    db_path:
        Path to the main database file.
    backup_dir:
        Directory for backup ``.db`` files.  Defaults to ``<db-dir>/backups/``.
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        backup_store: object,
        db_path: Path,
        backup_dir: Path | None = None,
    ) -> None:
        self._conn = conn
        self._bs = backup_store
        self._db_path = Path(db_path)
        if backup_dir is not None:
            self._backup_dir = Path(backup_dir)
        else:
            self._backup_dir = self._db_path.parent / _DEFAULT_BACKUP_SUBDIR

    @property
    def backup_dir(self) -> Path:
        return self._backup_dir

    # ── Config ────────────────────────────────────────────────────────

    def get_config(self) -> dict:
        return self._bs.get_config()

    def save_config(self, enabled: bool, interval_hours: int, retention_days: int) -> None:
        cfg = self._bs.get_config()
        self._bs.save_config(
            enabled=enabled,
            interval_hours=interval_hours,
            retention_days=retention_days,
            next_backup_at=cfg.get("next_backup_at"),
        )

    # ── Backup ────────────────────────────────────────────────────────

    def create_backup(self, *, kind: str = "manual", notes: str = "") -> dict:
        """Create an online backup and persist a record.

        Returns the new backup record as a dict.
        """
        self._backup_dir.mkdir(parents=True, exist_ok=True)
        now = datetime.now(UTC)
        ts_str = now.strftime("%Y%m%dT%H%M%SZ")
        short_id = uuid.uuid4().hex[:8]
        backup_id = f"{ts_str}_{short_id}"
        filename = f"dns_eyes_backup_{backup_id}.db"
        backup_path = self._backup_dir / filename

        log.info("Backup starting: %s (kind=%s)", filename, kind)
        try:
            self._snapshot(backup_path)
        except Exception:
            # A partial file would otherwise linger as an untracked orphan and
            # block a retry on the same path.
            _remove_backup_file(backup_path)
            log.exception("Backup failed: %s", filename)
            raise

        file_size = backup_path.stat().st_size
        created_at = now.isoformat()

        try:
            self._bs.save_record(
                backup_id=backup_id,
                filename=filename,
                file_size=file_size,
                kind=kind,
                created_at=created_at,
                notes=notes,
            )
        except Exception:
            # Unrecorded, the copy is neither listed nor restorable, and the
            # orphan sweep leaves it on disk for the whole retention window.
            _remove_backup_file(backup_path)
            log.exception("Backup failed: could not record %s", filename)
            raise
        try:
            live_size = self._db_path.stat().st_size
            saved = f", {100 - file_size * 100 // max(live_size, 1)}% smaller than live"
        except OSError:
            saved = ""
        log.info(
            "Backup created: %s (%s%s, kind=%s)",
            filename,
            _fmt_bytes(file_size),
            saved,
            kind,
        )
        return {
            "backup_id": backup_id,
            "filename": filename,
            "file_size": file_size,
            "kind": kind,
            "created_at": created_at,
            "notes": notes,
        }

    def _snapshot(self, target: Path) -> None:
        """Write a consistent snapshot of the live database to *target*.

        Prefers ``VACUUM INTO`` on a private read-only connection: it compacts
        away free pages and leaves the shared live connection free to serve
        requests while the copy runs.  Falls back to the page-for-page online
        backup API on SQLite older than 3.27, which produces a larger file and
        holds the live connection for the duration.
        """
        if sqlite3.sqlite_version_info < _MIN_VACUUM_INTO:
            log.warning(
                "SQLite %s lacks VACUUM INTO; falling back to uncompacted backup",
                sqlite3.sqlite_version,
            )
            with sqlite3.connect(str(target)) as bconn:
                self._conn.backup(bconn, pages=-1)
            return

        ro = sqlite3.connect(f"file:{self._db_path}?mode=ro", uri=True)
        try:
            ro.execute("VACUUM INTO ?", (str(target),))
        finally:
            ro.close()

    # ── Restore ───────────────────────────────────────────────────────

    def restore_backup(self, backup_id: str) -> None:
        """Restore a backup into the live database connection.

        Uses :meth:`sqlite3.Connection.backup` in reverse direction so the
        running server does not need to be restarted.  All subsequent DB
        operations will use the restored data immediately.

        Raises
        ------
        FileNotFoundError
            If the backup file is not found on disk.
        KeyError
            If the backup_id is not in the records table.
        """
        record = self._bs.get_record(backup_id)
        if record is None:
            raise KeyError(f"Backup record not found: {backup_id}")

        backup_path = self._backup_dir / record["filename"]
        if not backup_path.exists():
            raise FileNotFoundError(f"Backup file missing: {backup_path}")

        log.warning("Restoring database from backup: %s", record["filename"])
        with sqlite3.connect(str(backup_path)) as bconn:
            bconn.backup(self._conn, pages=-1)
        log.info("Restore complete from: %s", record["filename"])

    # ── Delete ────────────────────────────────────────────────────────

    def delete_backup(self, backup_id: str) -> bool:
        """Delete a backup file and its record.  Returns True if found."""
        record = self._bs.get_record(backup_id)
        if record is None:
            return False

        path = self._backup_dir / record["filename"]
        if path.exists():
            path.unlink()

        self._bs.delete_record(backup_id)
        log.info("Deleted backup: %s", record["filename"])
        return True

    # ── Pruning ───────────────────────────────────────────────────────

    def prune_old_backups(self, retention_days: int) -> list[str]:
        """Delete backups older than *retention_days*.

        The ``_MIN_KEEP`` newest backups survive regardless of age, so a server
        that was offline longer than the retention window still has something to
        restore from.  Returns the list of deleted IDs.
        """
        cutoff = datetime.now(UTC) - timedelta(days=retention_days)

        # Sort here rather than trusting the store's ordering — the min-keep
        # floor is only correct if "newest" really is newest.
        dated: list[tuple[datetime, dict]] = []
        for rec in self._bs.list_records():
            try:
                created = datetime.fromisoformat(rec["created_at"])
            except (ValueError, TypeError):
                continue
            if created.tzinfo is None:
                created = created.replace(tzinfo=UTC)
            dated.append((created, rec))
        dated.sort(key=lambda pair: pair[0], reverse=True)

        deleted: list[str] = []
        for created, rec in dated[_MIN_KEEP:]:
            if created >= cutoff:
                continue
            deleted.append(rec["backup_id"])
            path = self._backup_dir / rec["filename"]
            path.unlink(missing_ok=True)
            self._bs.delete_record(rec["backup_id"])
            log.info("Pruned old backup: %s", rec["filename"])

        if kept := dated[:_MIN_KEEP]:
            expired_but_kept = sum(1 for created, _ in kept if created < cutoff)
            if expired_but_kept:
                log.info(
                    "Retained %d expired backup(s) to honour the %d-backup minimum",
                    expired_but_kept,
                    _MIN_KEEP,
                )

        self.prune_orphan_files(retention_days)
        return deleted

    def prune_orphan_files(self, retention_days: int) -> list[str]:
        """Delete backup files on disk that have no matching record.

        Record-driven pruning alone leaks disk: a file whose record was lost
        (crash between ``VACUUM INTO`` and the record insert, a manually
        deleted row, a restore from an older database) is never revisited and
        accumulates forever.  Sweep by directory listing to catch those, plus
        any sidecars (``-journal``, ``-wal``, ``-shm``) left behind.

        Returns the list of deleted filenames.
        """
        if not self._backup_dir.is_dir():
            return []

        now = datetime.now(UTC)
        cutoff = now - timedelta(days=retention_days)
        known = {rec["filename"] for rec in self._bs.list_records()}
        deleted: list[str] = []

        for path in sorted(self._backup_dir.glob(_BACKUP_GLOB)):
            if path.name in known:
                continue
            try:
                mtime = datetime.fromtimestamp(path.stat().st_mtime, UTC)
            except OSError:
                continue
            if now - mtime < _ORPHAN_GRACE:
                log.debug("Orphan backup within grace period, keeping: %s", path.name)
                continue
            if mtime >= cutoff:
                log.debug("Orphan backup within retention, keeping: %s", path.name)
                continue
            _remove_backup_file(path)
            deleted.append(path.name)
            log.info("Pruned orphan backup file (no record): %s", path.name)

        # Sidecars whose parent .db is already gone.
        for suffix in _SIDECARS:
            for stray in self._backup_dir.glob(f"{_BACKUP_GLOB}{suffix}"):
                if not Path(str(stray)[: -len(suffix)]).exists():
                    stray.unlink(missing_ok=True)
                    deleted.append(stray.name)
                    log.info("Removed stray backup sidecar: %s", stray.name)

        return deleted

    # ── Schedule helpers ──────────────────────────────────────────────

    def _persist_schedule(
        self,
        enabled: bool,
        interval_hours: int,
        retention_days: int,
        next_backup_at: str | None,
    ) -> None:
        """Update the full config row including next_backup_at."""
        self._bs.save_config(
            enabled=enabled,
            interval_hours=interval_hours,
            retention_days=retention_days,
            next_backup_at=next_backup_at,
        )

    # ── List ──────────────────────────────────────────────────────────

    def list_backups(self) -> list[dict]:
        """Return backup records, enriched with on-disk existence check."""
        records = self._bs.list_records()
        for rec in records:
            path = self._backup_dir / rec["filename"]
            rec["exists_on_disk"] = path.exists()
            rec["file_size_display"] = _fmt_bytes(rec.get("file_size", 0))
        return records


# ═══════════════════════════════════════════════════════════════════════
# BackupScheduler
# ═══════════════════════════════════════════════════════════════════════


class BackupScheduler:
    """Asyncio background task that triggers scheduled backups.

    Polls every 60 seconds; creates a backup when ``next_backup_at`` is
    reached.  Prunes old backups after each scheduled run.  A failed backup
    is tried again after ``_RETRY_AFTER_FAILURE`` (or the interval, if shorter).
    """

    POLL_INTERVAL = 60  # seconds

    def __init__(self, manager: BackupManager) -> None:
        self._mgr = manager
        self._task: asyncio.Task | None = None
        # The next run is held here as well as in the database: when the
        # schedule cannot be saved, the next poll must still wait for it.
        self._not_before: datetime | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._loop(), name="backup-scheduler")
        log.info("BackupScheduler started (poll every %ds)", self.POLL_INTERVAL)

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        log.info("BackupScheduler stopped")

    async def _loop(self) -> None:
        while True:
            try:
                await asyncio.sleep(self.POLL_INTERVAL)
                await asyncio.to_thread(self._maybe_backup)
            except asyncio.CancelledError:
                return
            except Exception:  # noqa: BLE001
                log.exception("BackupScheduler error")

    def _maybe_backup(self) -> None:
        cfg = self._mgr.get_config()
        if not cfg.get("enabled", True):
            return

        now = datetime.now(UTC)
        if self._not_before is not None and now < self._not_before:
            return
        next_at_str = cfg.get("next_backup_at")

        if next_at_str is None:
            # First start — schedule first backup at now + interval
            next_at = now + timedelta(hours=cfg.get("interval_hours", _DEFAULT_INTERVAL_HOURS))
            self._mgr._persist_schedule(  # noqa: SLF001
                enabled=cfg.get("enabled", True),
                interval_hours=cfg.get("interval_hours", _DEFAULT_INTERVAL_HOURS),
                retention_days=cfg.get("retention_days", _DEFAULT_RETENTION_DAYS),
                next_backup_at=next_at.isoformat(),
            )
            log.info("BackupScheduler: first backup scheduled at %s", next_at.isoformat())
            return

        try:
            next_at = datetime.fromisoformat(next_at_str)
        except ValueError:
            log.warning("BackupScheduler: invalid next_backup_at=%r, rescheduling", next_at_str)
            next_at = now

        if next_at.tzinfo is None:
            next_at = next_at.replace(tzinfo=UTC)

        if now < next_at:
            return

        # Run scheduled backup
        interval_hours = cfg.get("interval_hours", _DEFAULT_INTERVAL_HOURS)
        interval = timedelta(hours=interval_hours)
        try:
            self._mgr.create_backup(kind="scheduled")
            next_at = now + interval
        except Exception:  # noqa: BLE001
            log.exception("BackupScheduler: backup failed")
            next_at = now + min(interval, _RETRY_AFTER_FAILURE)
        self._not_before = next_at

        retention_days = cfg.get("retention_days", _DEFAULT_RETENTION_DAYS)
        pruned = self._mgr.prune_old_backups(retention_days)
        if pruned:
            log.info("BackupScheduler: pruned %d old backup(s)", len(pruned))

        # Schedule next backup
        self._mgr._persist_schedule(  # noqa: SLF001
            enabled=cfg.get("enabled", True),
            interval_hours=interval_hours,
            retention_days=retention_days,
            next_backup_at=next_at.isoformat(),
        )
        log.info("BackupScheduler: next backup at %s", next_at.isoformat())


# ═══════════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════════


def _remove_backup_file(path: Path) -> None:
    for leftover in (path, *(Path(f"{path}{suffix}") for suffix in _SIDECARS)):
        leftover.unlink(missing_ok=True)


def _fmt_bytes(size: float) -> str:
    # Float division throughout: integer floor division rounded 1.68 GB down to
    # a flat "1.0 GB", which made backup sizes unreadable in the UI.
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"
