"""``/api/schedules`` — DC verification schedule management."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.api.schemas import (
    MessageResponse,
    ScheduleDetail,
    ScheduleOverview,
    ScheduleSummary,
    ScheduleUpdateRequest,
)
from dns_eyes.config.models import DCScheduleRecord, RunRecord, ScheduleStatus, UserRole

logger = logging.getLogger(__name__)


_last_probe_run: dict | None = None


def _make_router(get_store, get_token):  # noqa: ANN001
    router = APIRouter(prefix="/api/schedules", tags=["schedules"])

    def _summary(s: DCScheduleRecord, *, dc_enabled: bool = True) -> ScheduleSummary:
        return ScheduleSummary(
            dc_name=s.dc_name,
            dc_enabled=dc_enabled,
            schedule_enabled=s.schedule_enabled,
            interval_seconds=s.interval_seconds,
            next_run_at=s.next_run_at,
            last_run_at=s.last_run_at,
            last_run_id=s.last_run_id,
            last_run_status=s.last_run_status,
            status=s.status,
        )

    def _detail(s: DCScheduleRecord) -> ScheduleDetail:
        return ScheduleDetail(**s.model_dump())

    def _dc_enabled_map() -> dict[str, bool]:
        """Build a map of dc_name -> enabled from the DC config store."""
        store = get_store()
        try:
            return {dc.dc_name: dc.enabled for dc in store.dcs.list_dcs(enabled_only=False)}
        except Exception:
            return {}

    @router.get("", response_model=ScheduleOverview)
    async def list_schedules(
        request: Request,
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        all_scheds = store.schedules.list_schedules(enabled_only=False)
        dc_map = _dc_enabled_map()
        summaries = [_summary(s, dc_enabled=dc_map.get(s.dc_name, True)) for s in all_scheds]
        cfg = getattr(request.app.state, "cfg", None)
        sched_cfg = cfg.portal.scheduler if cfg is not None else None
        return ScheduleOverview(
            total=len(summaries),
            enabled=sum(1 for s in all_scheds if s.schedule_enabled),
            running=sum(1 for s in all_scheds if s.status == ScheduleStatus.RUNNING),
            idle=sum(1 for s in all_scheds if s.status == ScheduleStatus.IDLE),
            error=sum(1 for s in all_scheds if s.status == ScheduleStatus.ERROR),
            run_timeout=sched_cfg.run_timeout if sched_cfg else 1800,
            probe_run_timeout=sched_cfg.probe_run_timeout if sched_cfg else 900,
            schedules=summaries,
        )

    @router.post(
        "/probe/trigger",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def trigger_probe_run(request: Request):
        import asyncio
        import sys

        body = await request.json()
        anycast = body.get("anycast", "")
        if not anycast:
            raise HTTPException(status_code=422, detail="anycast VIPs required")

        region = body.get("region", "all")
        label = body.get("label", "anycast")
        features = body.get("features")
        queries = body.get("queries")

        cfg = getattr(request.app.state, "cfg", None)
        cmd = [
            sys.executable,
            "-m",
            "dns_eyes.engine.probe_run",
            "--anycast",
            anycast,
            "--region",
            region,
            "--label",
            label,
        ]
        if cfg is not None:
            cmd.extend(["--ssh-profiles", str(cfg.verification.ssh_profiles)])
            cmd.extend(["--verify-config", str(cfg.verification.config)])
            cmd.extend(["--store-db", str(cfg.store.sqlite.path)])
        else:
            cmd.extend(["--ssh-profiles", "ssh_profiles.yaml"])
        if features:
            cmd.extend(["--features", features])
        if queries:
            cmd.extend(["--queries", queries])

        probe_timeout = cfg.portal.scheduler.probe_run_timeout if cfg is not None else 900
        logger.info(
            "trigger_probe_run: starting anycast=%s region=%s features=%s",
            anycast,
            region,
            features,
        )
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=probe_timeout)
            output = stdout_bytes.decode("utf-8", errors="replace") if stdout_bytes else ""
            status = "success" if proc.returncode == 0 else "failure"
        except TimeoutError:
            status = "failure"
            output = f"Probe test timed out after {probe_timeout} seconds."
            logger.warning("trigger_probe_run: timed out after %ss for anycast=%s", probe_timeout, anycast)
        except Exception as exc:  # noqa: BLE001
            status = "failure"
            output = f"Failed to run probe test: {exc}"
            logger.warning("trigger_probe_run: failed for anycast=%s: %s", anycast, exc)

        finished_at = datetime.now(UTC).isoformat()

        global _last_probe_run  # noqa: PLW0603
        _last_probe_run = {
            "status": status,
            "output": output,
            "finished_at": finished_at,
            "params": {
                "anycast": anycast,
                "region": region,
                "features": features,
                "queries": queries,
            },
        }

        latency_count = _extract_probe_latency(output, finished_at, get_store)
        logger.info("trigger_probe_run: finished status=%s anycast=%s", status, anycast)
        return {"status": status, "output": output, "latency_extracted": latency_count}

    @router.get("/probe/last-run")
    async def get_last_probe_run(
        _token: TokenPayload = Depends(get_token),
    ):
        """Return the last probe test result (survives page navigation)."""
        if _last_probe_run is None:
            return {"status": "none"}
        return _last_probe_run

    @router.get("/{dc_name}", response_model=ScheduleDetail)
    async def get_schedule(
        dc_name: str,
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        sched = store.schedules.get_schedule(dc_name)
        if sched is None:
            raise HTTPException(status_code=404, detail="Schedule not found")
        return _detail(sched)

    @router.patch(
        "/{dc_name}",
        response_model=ScheduleDetail,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def update_schedule(
        dc_name: str,
        body: ScheduleUpdateRequest,
    ):
        store = get_store()
        sched = store.schedules.get_schedule(dc_name)
        if sched is None:
            now = datetime.now(UTC)
            sched = DCScheduleRecord(
                dc_name=dc_name,
                created_at=now,
                updated_at=now,
            )

        if body.schedule_enabled is not None:
            sched.schedule_enabled = body.schedule_enabled
            if body.schedule_enabled and sched.next_run_at is None:
                sched.next_run_at = datetime.now(UTC) + timedelta(seconds=sched.interval_seconds)
            if not body.schedule_enabled:
                sched.status = ScheduleStatus.IDLE
        if body.interval_seconds is not None:
            sched.interval_seconds = max(60, body.interval_seconds)
        if body.target_filter is not None:
            sched.target_filter = body.target_filter
        if body.run_preflight is not None:
            sched.run_preflight = body.run_preflight

        sched.updated_at = datetime.now(UTC)
        store.schedules.save_schedule(sched)
        logger.info(
            "update_schedule: dc=%s enabled=%s interval=%s", dc_name, sched.schedule_enabled, sched.interval_seconds
        )
        return _detail(sched)

    @router.post(
        "/{dc_name}/trigger",
        response_model=MessageResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def trigger_schedule(dc_name: str, request: Request):
        scheduler = getattr(request.app.state, "verify_scheduler", None)
        if scheduler is None:
            raise HTTPException(status_code=503, detail="Scheduler is not running")

        run_params: dict | None = None
        try:
            body = await request.json()
        except Exception:
            body = {}
        if body:
            run_params = {}
            if body.get("target_filter"):
                run_params["target_filter"] = body["target_filter"]
            if body.get("roles"):
                run_params["roles"] = body["roles"]
            if body.get("features"):
                run_params["features"] = body["features"]
            if body.get("instance"):
                run_params["instance"] = body["instance"]
            if body.get("probe_region"):
                run_params["probe_region"] = body["probe_region"]
            if not run_params:
                run_params = None

        logger.info("trigger_schedule: dc=%s run_params=%s", dc_name, run_params)
        ok = await scheduler.trigger(dc_name, run_params=run_params)
        if not ok:
            logger.warning("trigger_schedule: dc=%s already running, rejected", dc_name)
            raise HTTPException(status_code=409, detail=f"DC {dc_name} is already running")
        logger.info("trigger_schedule: triggered verification for dc=%s", dc_name)
        return MessageResponse(detail=f"Verification triggered for {dc_name}")

    @router.post(
        "/{dc_name}/cancel",
        response_model=MessageResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def cancel_schedule(dc_name: str, request: Request):
        scheduler = getattr(request.app.state, "verify_scheduler", None)
        if scheduler is not None:
            cancelled = await scheduler.cancel(dc_name)
            if cancelled:
                return MessageResponse(detail=f"Cancelled for {dc_name}")

        store = get_store()
        sched = store.schedules.get_schedule(dc_name)
        if sched is None:
            raise HTTPException(status_code=404, detail="Schedule not found")
        if sched.status == ScheduleStatus.IDLE:
            raise HTTPException(status_code=409, detail="Nothing to cancel")
        sched.status = ScheduleStatus.IDLE
        if not sched.schedule_enabled:
            sched.next_run_at = None
        sched.updated_at = datetime.now(UTC)
        store.schedules.save_schedule(sched)
        return MessageResponse(detail=f"Schedule reset for {dc_name}")

    @router.get("/{dc_name}/logs")
    async def get_schedule_logs(
        dc_name: str,
        request: Request,
        _token: TokenPayload = Depends(get_token),
    ):
        scheduler = getattr(request.app.state, "verify_scheduler", None)
        lines: list[str] = []
        if scheduler is not None:
            lines = scheduler.get_logs(dc_name)
        return {"dc_name": dc_name, "lines": lines}

    @router.delete(
        "/{dc_name}",
        response_model=MessageResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def delete_schedule(dc_name: str):
        store = get_store()
        logger.info("delete_schedule: dc=%s", dc_name)
        if not store.schedules.delete_schedule(dc_name):
            logger.warning("delete_schedule: not found dc=%s", dc_name)
            raise HTTPException(status_code=404, detail="Schedule not found")
        logger.info("delete_schedule: deleted dc=%s", dc_name)
        return MessageResponse(detail=f"Schedule deleted for {dc_name}")

    return router


def _extract_probe_latency(output: str, finished_at: str, get_store) -> int:
    """Parse probe run output for YAML report path, load it, extract latency."""
    try:
        yaml_match = re.search(r"^\s+(\S+\.yaml)\s*$", output, re.MULTILINE)
        if not yaml_match:
            return 0

        yaml_path = Path(yaml_match.group(1))
        if not yaml_path.is_file():
            logger.warning("Probe report YAML not found: %s", yaml_path)
            return 0

        import yaml

        with open(yaml_path, encoding="utf-8") as f:
            raw = yaml.safe_load(f)

        record = RunRecord.from_report(raw)

        from dns_eyes.api.routes.latency_routes import _extract_latency_rows

        rows = _extract_latency_rows(record)
        if not rows:
            return 0

        for row in rows:
            row["measured_at"] = finished_at

        store = get_store()
        count = store.latency.insert_batch(rows)
        logger.info("Extracted %d latency measurement(s) from probe run", count)
        return count
    except Exception:
        logger.exception("Failed to extract latency from probe run output")
        return 0
