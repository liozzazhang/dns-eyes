"""``/api/probes`` — probe endpoint CRUD."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Query

log = logging.getLogger(__name__)

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.api.routes.dc_source_routes import source_snapshot_or_502
from dns_eyes.api.schemas import (
    HealthCheckToggleRequest,
    ProbeCreateRequest,
    ProbeImportRequest,
    ProbeImportResponse,
    ProbeResponse,
    ProbeUpdateRequest,
)
from dns_eyes.config.models import ProbeRecord, UserRole
from dns_eyes.engine.health_monitor import (
    GLOBAL_HEALTH_SWITCH,
    PROTECTED_CONFIG_KEYS,
    clear_suspension,
    global_health_switch,
)

if TYPE_CHECKING:
    from dns_eyes.config.dc_source import DCSourceService
    from dns_eyes.engine.health_monitor import HealthMonitor


def _make_router(
    get_store,
    get_token,
    get_health_monitor: Callable[[], HealthMonitor | None] | None = None,
    *,
    app_cfg=None,
    dc_source: DCSourceService | None = None,
):
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/probes", tags=["probes"])

    async def _compute_dc_root():
        snapshot = await asyncio.to_thread(source_snapshot_or_502, dc_source, 0)
        return snapshot.dc_root if snapshot is not None else getattr(app_cfg, "dc_root", None)

    @router.get("", response_model=list[ProbeResponse])
    async def list_probes(
        dc_name: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        records = store.probes.list_probes(dc_name=dc_name)
        return [ProbeResponse(**r.model_dump()) for r in records]

    @router.get("/coordinates", response_model=dict)
    async def list_probe_coordinates(
        _token: TokenPayload = Depends(get_token),
    ):
        """Return {hostname: {lat, lon, label, region, dc_name, health}} for probes with coordinates."""
        store = get_store()
        probes = store.probes.list_probes()
        result: dict[str, dict] = {}
        for p in probes:
            lat = p.config.get("lat")
            lon = p.config.get("lon")
            if lat is None or lon is None:
                continue
            if p.hostname in result:
                continue
            result[p.hostname] = {
                "lat": lat,
                "lon": lon,
                "label": p.name or p.config.get("label", p.hostname.upper()),
                "region": p.region,
                "dc_name": p.dc_name,
                "health": p.config.get("health", p.status),
            }
        return result

    @router.get("/secret-refs")
    async def list_secret_refs(
        type: str = "password",
        _token: TokenPayload = Depends(get_token),
    ):
        """List names of secrets usable as a probe reference.

        ``type=password`` (default, → ``password_secret_ref``) merges
        DB-managed password secrets with yaml ``secrets:`` entries.
        ``type=ssh_key`` (→ ``key_secret_ref``) returns DB-managed SSH-key
        secrets only.  Returns ``{"names": ["ord01_eye", ...]}``.  Only names
        are exposed — secret values are never returned over the API.
        """
        secret_type = "ssh_key" if type == "ssh_key" else "password"
        if get_health_monitor is None:
            return {"names": []}
        monitor = get_health_monitor()
        if monitor is None:
            return {"names": []}
        return {"names": monitor.list_probe_secret_names(secret_type)}

    @router.post(
        "/health-check",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def trigger_health_check(
        _token: TokenPayload = Depends(get_token),
    ):
        """Manually trigger SSH health check for all probes."""
        if get_health_monitor is None:
            raise HTTPException(status_code=503, detail="Health monitor not available")
        monitor = get_health_monitor()
        if monitor is None:
            raise HTTPException(status_code=503, detail="Health monitor not started")
        log.info("trigger_health_check: starting manual health check for all probes")
        results = await monitor.trigger_probe_health_check()
        log.info(
            "trigger_health_check: completed, checked %d probe(s)",
            len(results) if isinstance(results, (list, dict)) else 0,
        )
        return {
            "detail": "Probe health check completed",
            "checked_at": datetime.now(UTC).isoformat(),
            "results": results,
        }

    @router.post(
        "/{probe_id}/health-check",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def trigger_single_health_check(
        probe_id: str,
        _token: TokenPayload = Depends(get_token),
    ):
        """Manually trigger SSH health check for a single probe."""
        if get_health_monitor is None:
            raise HTTPException(status_code=503, detail="Health monitor not available")
        monitor = get_health_monitor()
        if monitor is None:
            raise HTTPException(status_code=503, detail="Health monitor not started")
        result = await monitor.trigger_single_probe_health_check(probe_id)
        if result.get("health") == "not_found":
            raise HTTPException(status_code=404, detail="Probe not found")
        return {"probe_id": probe_id, **result}

    def _switch_state() -> dict:
        monitor = get_health_monitor() if get_health_monitor is not None else None
        return {
            **global_health_switch(get_store()),
            **(monitor.probe_health_settings if monitor is not None else {}),
        }

    # Registered before ``/{probe_id}``, which would otherwise claim the path.
    @router.get("/scheduled-health-checks")
    async def get_all_health_checks(_token: TokenPayload = Depends(get_token)):
        """The switch for every probe, and what the config file allows."""
        return _switch_state()

    @router.get("/{probe_id}", response_model=ProbeResponse)
    async def get_probe(
        probe_id: str,
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        record = store.probes.get_probe(probe_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Probe not found")
        return ProbeResponse(**record.model_dump())

    @router.post(
        "",
        response_model=ProbeResponse,
        status_code=201,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def create_probe(body: ProbeCreateRequest):
        store = get_store()
        now = datetime.now(UTC)
        log.info(
            "create_probe: hostname=%s dc=%s region=%s type=%s",
            body.hostname,
            body.dc_name,
            body.region,
            body.probe_type,
        )
        record = ProbeRecord(
            hostname=body.hostname,
            name=body.name,
            region=body.region,
            dc_name=body.dc_name,
            probe_type=body.probe_type,
            config=body.config,
            created_at=now,
            updated_at=now,
        )
        store.probes.save_probe(record)
        log.info("create_probe: saved probe_id=%s hostname=%s", record.probe_id, record.hostname)
        return ProbeResponse(**record.model_dump())

    @router.patch(
        "/{probe_id}",
        response_model=ProbeResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def update_probe(probe_id: str, body: ProbeUpdateRequest):
        store = get_store()
        existing = store.probes.get_probe(probe_id)
        if existing is None:
            log.warning("update_probe: probe not found probe_id=%s", probe_id)
            raise HTTPException(status_code=404, detail="Probe not found")
        update_data = body.model_dump(exclude_unset=True)
        if update_data.get("config") is not None:
            incoming = dict(update_data["config"])
            current = existing.config or {}
            for key in PROTECTED_CONFIG_KEYS:
                if key in current:
                    incoming[key] = current[key]
                else:
                    incoming.pop(key, None)
            update_data["config"] = incoming
        log.info("update_probe: probe_id=%s fields=%s", probe_id, list(update_data))
        for key, val in update_data.items():
            setattr(existing, key, val)
        existing.updated_at = datetime.now(UTC)
        store.probes.save_probe(existing)
        log.info("update_probe: updated probe_id=%s hostname=%s", probe_id, existing.hostname)
        return ProbeResponse(**existing.model_dump())

    # ------------------------------------------------------------------
    #  Health-check switches
    #
    #  Separate from ``status="disabled"``: these stop the periodic SSH
    #  logins without taking the probe out of verification runs.  Failed
    #  logins repeated against a live account are what trip lockout
    #  policies, so being able to stop them quickly — for one probe or all
    #  of them — is the point.
    # ------------------------------------------------------------------

    def _set_health_checks(record, enabled: bool):
        meta = dict(record.config or {})
        meta["health_check_enabled"] = enabled
        if enabled:
            # Turning it back on is also the operator saying "I fixed it",
            # so the failure streak should not immediately re-suspend.
            clear_suspension(meta)
        record.config = meta
        record.updated_at = datetime.now(UTC)
        return record

    @router.post(
        "/scheduled-health-checks",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def set_all_health_checks(
        body: HealthCheckToggleRequest,
        token: TokenPayload = Depends(get_token),
    ):
        """Switch health-check logins off for every probe, or back on.

        One stored switch rather than a flag written onto each probe: off
        has to cover probes created or re-imported later too, and on must
        give each probe back its own setting instead of overwriting it.
        """
        store = get_store()
        store.probes.save_setting(
            GLOBAL_HEALTH_SWITCH,
            {
                "enabled": body.enabled,
                "changed_by": token.email or token.user_id,
                "changed_at": datetime.now(UTC).isoformat(),
            },
        )
        log.warning(
            "probe health checks switched %s for all probes by %s",
            "on" if body.enabled else "off",
            token.email or token.user_id,
        )
        return {
            "detail": f"health checks switched {'on' if body.enabled else 'off'} for all probes",
            **_switch_state(),
        }

    @router.post(
        "/{probe_id}/scheduled-health-checks",
        response_model=ProbeResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def set_probe_health_checks(probe_id: str, body: HealthCheckToggleRequest):
        store = get_store()
        record = store.probes.get_probe(probe_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Probe not found")
        store.probes.save_probe(_set_health_checks(record, body.enabled))
        log.info(
            "probe %s health checks %s",
            record.hostname,
            "enabled" if body.enabled else "disabled",
        )
        return ProbeResponse(**record.model_dump())

    @router.post(
        "/{probe_id}/scheduled-health-checks/resume",
        response_model=ProbeResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def resume_probe_health_checks(probe_id: str):
        """Clear a suspension after fixing the credential or the host."""
        store = get_store()
        record = store.probes.get_probe(probe_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Probe not found")
        meta = clear_suspension(dict(record.config or {}))
        meta["health_reason"] = "suspension cleared by operator"
        record.config = meta
        record.updated_at = datetime.now(UTC)
        store.probes.save_probe(record)
        log.info("probe %s suspension cleared", record.hostname)
        return ProbeResponse(**record.model_dump())

    @router.delete(
        "/{probe_id}",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def delete_probe(probe_id: str):
        store = get_store()
        log.info("delete_probe: probe_id=%s", probe_id)
        if not store.probes.delete_probe(probe_id):
            log.warning("delete_probe: probe not found probe_id=%s", probe_id)
            raise HTTPException(status_code=404, detail="Probe not found")
        log.info("delete_probe: deleted probe_id=%s", probe_id)
        return {"detail": f"Probe {probe_id} deleted"}

    @router.post(
        "/import",
        response_model=ProbeImportResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def import_probes(
        body: ProbeImportRequest,
        _token: TokenPayload = Depends(get_token),
    ):
        """Import probes from config sources by selected type."""
        if app_cfg is None:
            raise HTTPException(status_code=503, detail="App config not available")
        from pathlib import Path

        from dns_eyes.config.portal_seed import seed_infoblox_probes, seed_probes

        import_type = (body.import_type or "").strip().lower()
        store = get_store()
        verify_path = Path(app_cfg.verification.config)
        ssh_path = Path(app_cfg.verification.ssh_profiles)

        log.info("import_probes: starting import_type=%s", import_type)
        if import_type == "infoblox":
            count = seed_infoblox_probes(store, verify_path, dc_root=await _compute_dc_root())
            log.info("import_probes: imported %d Infoblox probe(s)", count)
            return ProbeImportResponse(
                detail=f"Imported {count} Infoblox probe(s)",
                import_type="infoblox",
                imported=count,
                source="verify.yaml dcs + dc/<dc>/compute.yaml instances management IP",
            )

        if import_type == "ssh":
            count = seed_probes(store, ssh_path)
            log.info("import_probes: imported %d SSH probe(s)", count)
            return ProbeImportResponse(
                detail=f"Imported {count} SSH probe(s)",
                import_type="ssh",
                imported=count,
                source="ssh_profiles.yaml probe.regions hosts",
            )

        log.warning("import_probes: unsupported import_type=%r", import_type)
        raise HTTPException(status_code=400, detail="Unsupported import_type; use 'ssh' or 'infoblox'")

    @router.post(
        "/import-infoblox",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def import_infoblox_probes(
        _token: TokenPayload = Depends(get_token),
    ):
        """Import Infoblox probes from DC compute.yaml management IPs.

        Reads ``<dc_root>/<dc>/compute.yaml`` for each DC and creates
        ``ProbeRecord(probe_type="infoblox")`` for every management IP that is
        not already registered.  Returns the count of newly added probes.
        """
        if app_cfg is None:
            raise HTTPException(status_code=503, detail="App config not available")
        from pathlib import Path

        from dns_eyes.config.portal_seed import seed_infoblox_probes

        store = get_store()
        verify_path = Path(app_cfg.verification.config)
        count = seed_infoblox_probes(store, verify_path, dc_root=await _compute_dc_root())
        # Backward-compatible endpoint retained; use /api/probes/import for new UI
        return {"detail": f"Imported {count} Infoblox probe(s)", "imported": count}

    return router
