"""``/api/status`` — real-time DC health status endpoints."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query

from dns_eyes.api.auth import TokenPayload
from dns_eyes.api.schemas import DCStatusDetail, DCStatusSummary, StatusOverview
from dns_eyes.config.models import DCHealth


def _make_router(get_store, get_token):
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/status", tags=["status"])

    @router.get("", response_model=StatusOverview)
    async def list_status(
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        known_dc_names = {dc.dc_name for dc in store.dcs.list_dcs(enabled_only=False)}
        records = [r for r in store.status.list_status() if r.dc_name in known_dc_names]
        counts = {h: 0 for h in DCHealth}
        for r in records:
            counts[r.health] = counts.get(r.health, 0) + 1
        return StatusOverview(
            total=len(records),
            healthy=counts[DCHealth.HEALTHY],
            degraded=counts[DCHealth.DEGRADED],
            critical=counts[DCHealth.CRITICAL],
            unknown=counts[DCHealth.UNKNOWN],
            disabled=counts[DCHealth.DISABLED],
            statuses=[
                DCStatusSummary(
                    dc_name=r.dc_name,
                    health=r.health,
                    checks_total=r.checks_total,
                    checks_passed=r.checks_passed,
                    checks_failed=r.checks_failed,
                    last_check_at=r.last_check_at,
                    response_time_ms=r.response_time_ms,
                    details=r.details,
                )
                for r in records
            ],
        )

    @router.get("/{dc_name}", response_model=DCStatusDetail)
    async def get_status(
        dc_name: str,
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        record = store.status.get_status(dc_name)
        if record is None:
            raise HTTPException(status_code=404, detail=f"No status for DC {dc_name!r}")
        return DCStatusDetail(
            dc_name=record.dc_name,
            health=record.health,
            checks_total=record.checks_total,
            checks_passed=record.checks_passed,
            checks_failed=record.checks_failed,
            last_check_at=record.last_check_at,
            response_time_ms=record.response_time_ms,
            details=record.details,
        )

    @router.get("/{dc_name}/history", response_model=list[DCStatusSummary])
    async def get_status_history(
        dc_name: str,
        hours: int = Query(24, ge=1, le=2160),
        limit: int = Query(500, ge=1, le=5000),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        since = datetime.now(UTC) - timedelta(hours=hours)
        records = store.status.query_history(dc_name, since=since, limit=limit)
        return [
            DCStatusSummary(
                dc_name=r.dc_name,
                health=r.health,
                checks_total=r.checks_total,
                checks_passed=r.checks_passed,
                checks_failed=r.checks_failed,
                last_check_at=r.last_check_at,
                response_time_ms=r.response_time_ms,
            )
            for r in records
        ]

    return router
