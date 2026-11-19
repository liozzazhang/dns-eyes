"""``/api/backup`` — Backup management endpoints.

Admin-only API for creating, listing, restoring, and deleting database backups.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.config.models import UserRole

logger = logging.getLogger(__name__)


class BackupConfigUpdate(BaseModel):
    enabled: bool | None = None
    interval_hours: int | None = Field(default=None, ge=1, le=8760)
    retention_days: int | None = Field(default=None, ge=1, le=365)


class TriggerBackupRequest(BaseModel):
    notes: str = ""


def _make_router(get_backup_manager, get_token):  # noqa: ANN001, ARG001
    router = APIRouter(prefix="/api/backup", tags=["backup"])

    def _mgr():
        m = get_backup_manager()
        if m is None:
            raise HTTPException(
                status_code=503,
                detail="Backup service is unavailable (store is not SQLite-backed).",
            )
        return m

    # ── Config ────────────────────────────────────────────────────────

    @router.get("/config")
    async def get_config(
        _token: TokenPayload = Depends(require_role(UserRole.ADMIN)),
    ) -> dict[str, Any]:
        """Return current backup schedule configuration."""
        return _mgr().get_config()

    @router.patch("/config")
    async def update_config(
        body: BackupConfigUpdate,
        _token: TokenPayload = Depends(require_role(UserRole.ADMIN)),
    ) -> dict[str, Any]:
        """Update backup schedule settings."""
        mgr = _mgr()
        cfg = mgr.get_config()

        enabled = body.enabled if body.enabled is not None else cfg["enabled"]
        interval_hours = body.interval_hours or cfg["interval_hours"]
        retention_days = body.retention_days or cfg["retention_days"]

        mgr.save_config(
            enabled=enabled,
            interval_hours=interval_hours,
            retention_days=retention_days,
        )
        logger.info(
            "Backup config updated: enabled=%s interval_hours=%d retention_days=%d",
            enabled,
            interval_hours,
            retention_days,
        )
        return mgr.get_config()

    # ── List ──────────────────────────────────────────────────────────

    @router.get("")
    async def list_backups(
        _token: TokenPayload = Depends(require_role(UserRole.ADMIN)),
    ) -> list[dict[str, Any]]:
        """List all available backups, newest first."""
        return _mgr().list_backups()

    # ── Trigger ───────────────────────────────────────────────────────

    @router.post("", status_code=201)
    async def trigger_backup(
        body: TriggerBackupRequest = TriggerBackupRequest(),
        _token: TokenPayload = Depends(require_role(UserRole.ADMIN)),
    ) -> dict[str, Any]:
        """Manually trigger an immediate backup."""
        import asyncio

        mgr = _mgr()
        try:
            record = await asyncio.to_thread(mgr.create_backup, kind="manual", notes=body.notes)
        except Exception as exc:
            logger.exception("Manual backup failed")
            raise HTTPException(status_code=500, detail=f"Backup failed: {exc}") from exc

        return record

    # ── Restore ───────────────────────────────────────────────────────

    @router.post("/{backup_id}/restore")
    async def restore_backup(
        backup_id: str,
        _token: TokenPayload = Depends(require_role(UserRole.ADMIN)),
    ) -> dict[str, str]:
        """Restore the database from a backup.

        The restore is performed online using SQLite's backup API; no server
        restart is required.  All in-flight requests may transiently fail during
        the brief page-level copy (typically < 1 s for small databases).
        """
        import asyncio

        mgr = _mgr()
        try:
            await asyncio.to_thread(mgr.restore_backup, backup_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            logger.exception("Restore failed for backup_id=%s", backup_id)
            raise HTTPException(status_code=500, detail=f"Restore failed: {exc}") from exc

        logger.warning("Database restored from backup: %s", backup_id)
        return {"status": "ok", "message": f"Restored from backup {backup_id}"}

    # ── Delete ────────────────────────────────────────────────────────

    @router.delete("/{backup_id}")
    async def delete_backup(
        backup_id: str,
        _token: TokenPayload = Depends(require_role(UserRole.ADMIN)),
    ) -> dict[str, str]:
        """Delete a backup file and its metadata record."""
        import asyncio

        mgr = _mgr()
        found = await asyncio.to_thread(mgr.delete_backup, backup_id)
        if not found:
            raise HTTPException(status_code=404, detail=f"Backup not found: {backup_id}")

        return {"status": "ok", "message": f"Deleted backup {backup_id}"}

    return router
