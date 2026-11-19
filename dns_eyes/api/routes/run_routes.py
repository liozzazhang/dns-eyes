"""``/api/runs`` — verification run history and details."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from dns_eyes.api.auth import TokenPayload, UserRole, require_role
from dns_eyes.api.schemas import PaginatedRuns, RunDetail, RunSummary

log = logging.getLogger(__name__)


class RetryRunRequest(BaseModel):
    """Optional overrides for a retry run — any omitted field keeps the stored value."""

    target_filter: list[str] | None = None
    roles: list[str] | None = None
    features: list[str] | None = None
    instance: str | None = None
    probe_region: str | None = None


def _make_router(get_store, get_token):
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/runs", tags=["runs"])

    @router.get("", response_model=PaginatedRuns)
    async def list_runs(
        dc: str | None = Query(None),
        status_filter: str | None = Query(None, alias="status"),
        page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=200),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        offset = (page - 1) * page_size
        total = store.runs.count_runs(dc=dc, status=status_filter)
        runs = store.runs.list_runs(
            dc=dc,
            status=status_filter,
            limit=page_size,
            offset=offset,
        )
        return PaginatedRuns(
            items=[
                RunSummary(
                    run_id=r.run_id,
                    status=r.status,
                    dc_filter=r.dc_filter,
                    started_at=r.started_at,
                    finished_at=r.finished_at,
                    dc_count=len(r.dcs),
                    metadata=r.metadata or {},
                )
                for r in runs
            ],
            total=total,
            page=page,
            page_size=page_size,
        )

    @router.get("/latest", response_model=RunDetail)
    async def latest_run(
        dc: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        run = store.runs.latest(dc=dc)
        if run is None:
            raise HTTPException(status_code=404, detail="No runs found")
        data = run.model_dump()
        return RunDetail(**data)

    @router.get("/{run_id}", response_model=RunDetail)
    async def get_run(
        run_id: str,
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        run = store.runs.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Run not found")
        data = run.model_dump()
        return RunDetail(**data)

    @router.post(
        "/{run_id}/retry",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def retry_run(
        run_id: str,
        request: Request,
        body: RetryRunRequest | None = Body(default=None),
        _token: TokenPayload = Depends(get_token),
    ):
        """Re-trigger a past run, optionally overriding any run parameters."""
        store = get_store()
        run = store.runs.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Run not found")
        scheduler = getattr(request.app.state, "verify_scheduler", None)
        if scheduler is None:
            raise HTTPException(status_code=503, detail="Scheduler is not running")
        dc_name = run.dc_filter
        if not dc_name:
            dcs = list((run.dcs or {}).keys())
            if len(dcs) == 1:
                dc_name = dcs[0]
        if not dc_name:
            raise HTTPException(status_code=422, detail="Run has no DC filter — cannot retry")

        # Start from the stored run_params and apply any overrides from the request body.
        run_params: dict = dict((run.metadata or {}).get("run_params") or {})
        if body is not None:
            if body.target_filter is not None:
                run_params["target_filter"] = body.target_filter
            if body.roles is not None:
                run_params["roles"] = body.roles
            if body.features is not None:
                if body.features:
                    run_params["features"] = body.features
                else:
                    # Empty list = explicitly clear any previously stored feature filter.
                    run_params.pop("features", None)
            if body.instance is not None:
                if body.instance.strip():
                    run_params["instance"] = body.instance.strip()
                else:
                    run_params.pop("instance", None)
            if body.probe_region is not None:
                if body.probe_region.strip():
                    run_params["probe_region"] = body.probe_region.strip()
                else:
                    run_params.pop("probe_region", None)
        run_params_out = run_params or None

        # Use a distinct source tag so the Runs list can show the right badge.
        # If a feature filter is applied it's a "retry failed" partial run;
        # otherwise it's a full re-run of the whole DC.
        has_feature_filter = bool(run_params_out and run_params_out.get("features"))
        source_tag = "retry_failed" if has_feature_filter else "retry"
        log.info(
            "retry_run: run_id=%s dc=%s source=%s run_params=%s",
            run_id,
            dc_name,
            source_tag,
            run_params_out,
        )
        ok = await scheduler.trigger(dc_name, run_params=run_params_out, source_tag=source_tag)
        if not ok:
            log.warning("retry_run: DC %s already has a run in progress, rejected run_id=%s", dc_name, run_id)
            raise HTTPException(status_code=429, detail=f"DC {dc_name} already has a run in progress")
        log.info("retry_run: triggered successfully for DC=%s run_id=%s", dc_name, run_id)
        return {"detail": f"Retry triggered for DC {dc_name}", "dc": dc_name, "run_params": run_params_out}

    @router.post(
        "/{run_id}/items/{dc_name}/{role_name}/{feature_id}/retry",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def retry_item(
        run_id: str,
        dc_name: str,
        role_name: str,
        feature_id: str,
        request: Request,
        _token: TokenPayload = Depends(get_token),
    ):
        """Re-run a single feature and merge the result into the existing run record."""
        scheduler = getattr(request.app.state, "verify_scheduler", None)
        if scheduler is None:
            raise HTTPException(status_code=503, detail="Scheduler is not running")
        log.info(
            "retry_item: run_id=%s dc=%s role=%s feature=%s",
            run_id,
            dc_name,
            role_name,
            feature_id,
        )
        try:
            result = await scheduler.retry_item(run_id, dc_name, role_name, feature_id)
        except KeyError as exc:
            log.warning(
                "retry_item: not found — run_id=%s dc=%s role=%s feature=%s: %s",
                run_id,
                dc_name,
                role_name,
                feature_id,
                exc,
            )
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            log.warning(
                "retry_item: invalid request — run_id=%s dc=%s role=%s feature=%s: %s",
                run_id,
                dc_name,
                role_name,
                feature_id,
                exc,
            )
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        log.info("retry_item: completed run_id=%s feature=%s status=%s", run_id, feature_id, result.get("status"))
        return result

    @router.delete("/{run_id}")
    async def delete_run(
        run_id: str,
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        log.info("delete_run: run_id=%s", run_id)
        if not store.runs.delete(run_id):
            log.warning("delete_run: run not found run_id=%s", run_id)
            raise HTTPException(status_code=404, detail="Run not found")
        log.info("delete_run: deleted run_id=%s", run_id)
        return {"detail": f"Run {run_id} deleted"}

    return router
