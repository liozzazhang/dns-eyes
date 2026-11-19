"""``/api/dcs`` — data-center configuration CRUD."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.api.routes.dc_source_routes import source_snapshot_or_502
from dns_eyes.api.schemas import DCDetail, DCSummary, DCUpdateRequest, MessageResponse
from dns_eyes.config.dc_source import DCSourceService, Snapshot, local_provenance
from dns_eyes.config.models import (
    CheckTemplateRecord,
    DCConfigRecord,
    UserRole,
    resolve_dc_with_template,
    resolve_template_inheritance,
)

logger = logging.getLogger(__name__)


def _lookup_template(store, dc: DCConfigRecord) -> CheckTemplateRecord | None:
    """Return the linked template for *dc*, or ``None``."""
    tid = (dc.metadata or {}).get("check_template_id")
    templates = store.check_templates.list_templates()
    template_map = {t.template_id: t for t in templates}
    if tid:
        tpl = template_map.get(tid)
        if tpl:
            return resolve_template_inheritance(tpl, template_map)
    tname = (dc.metadata or {}).get("template")
    if tname:
        for t in templates:
            if t.name == tname:
                return resolve_template_inheritance(t, template_map)
    return None


def import_warnings(snapshot: Snapshot | None, dc_name: str, repo_root: Path | None) -> list[str]:
    """What an admin should know about the compute.yaml an import used."""
    if snapshot is None:
        if repo_root is None:
            return [
                "No DC source is configured and the local dc_root was not found, "
                "so instances come only from datacenters.yaml instance_overrides"
            ]
        return []
    warnings = []
    if snapshot.stale:
        warnings.append(
            f"The remote check failed ({snapshot.error}); used {snapshot.short} synced at {snapshot.synced_at}"
        )
    if snapshot.dc_file(dc_name) is None:
        warnings.append(
            f"{snapshot.path}/{dc_name.lower()}/compute.yaml is not in {snapshot.repo} at "
            f"{snapshot.short}, so instances come only from datacenters.yaml instance_overrides"
        )
    return warnings


def _make_router(get_store, get_token, *, app_cfg=None, dc_source: DCSourceService | None = None):
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/dcs", tags=["dcs"])

    # ------------------------------------------------------------------
    #  Import helpers (shared by single-DC import + available list)
    # ------------------------------------------------------------------

    def _load_verify():
        """Return (raw, defaults, named_templates, dcs_section, repo_root)."""
        if app_cfg is None:
            raise HTTPException(status_code=500, detail="Server configuration unavailable")

        from dns_eyes.config.dc_seed import (
            _extract_named_templates,
            _resolve_repo_root,
            load_verify_yaml,
        )

        verify_path = Path(app_cfg.verification.config)
        raw = load_verify_yaml(verify_path) if verify_path.is_file() else {}
        defaults = raw.get("defaults") or {}
        named_templates = _extract_named_templates(raw, defaults)
        dcs_section = raw.get("dcs") or {}
        if not isinstance(dcs_section, dict):
            raise HTTPException(status_code=500, detail="No DCs section in datacenters.yaml")

        repo_root = _resolve_repo_root(None, defaults)
        return raw, defaults, named_templates, dcs_section, repo_root

    def _smart_merge(existing: DCConfigRecord, fresh: DCConfigRecord) -> DCConfigRecord:
        """Merge *fresh* into *existing* respecting override markers.

        * Identity fields (dc_id, created_at, enabled, region) → preserved.
        * Probes → preserved if ``_probes_override`` is set.
        * Per-role: overridden fields (checks / anycast_vips / options)
          → keep existing.  Non-overridden fields → take from *fresh*.
        * Instances → **always** refreshed from compute.yaml.
        * Metadata keys (template assoc, overrides tracking) → preserved.
        """
        fresh.dc_id = existing.dc_id
        fresh.created_at = existing.created_at
        fresh.enabled = existing.enabled
        if existing.region and not fresh.region:
            fresh.region = existing.region

        meta = dict(existing.metadata or {})
        for k, v in (fresh.metadata or {}).items():
            if k not in meta:
                meta[k] = v
        fresh.metadata = meta

        probes_override = meta.get("_probes_override")
        if probes_override:
            fresh.probes = existing.probes
        elif not fresh.probes:
            fresh.probes = existing.probes

        role_overrides: dict = meta.get("_role_overrides", {})
        for rname, fresh_role in fresh.roles.items():
            old_role = existing.roles.get(rname)
            if old_role is None:
                continue
            ovr = role_overrides.get(rname, {})
            if ovr.get("checks"):
                fresh_role.checks = old_role.checks
            if ovr.get("anycast_vips"):
                fresh_role.anycast_vips = old_role.anycast_vips
            if ovr.get("options"):
                fresh_role.options = old_role.options

        return fresh

    # ------------------------------------------------------------------
    #  Endpoints
    # ------------------------------------------------------------------

    @router.get("", response_model=list[DCSummary])
    async def list_dcs(
        all_dcs: bool = False,
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        dcs = store.dcs.list_dcs(enabled_only=not all_dcs)
        return [
            DCSummary(
                dc_id=dc.dc_id,
                dc_name=dc.dc_name,
                region=dc.region,
                enabled=dc.enabled,
                role_count=len(dc.roles),
                instance_count=sum(len(r.instances) for r in dc.roles.values()),
                lat=dc.metadata.get("lat"),
                lon=dc.metadata.get("lon"),
                map_label=dc.metadata.get("label", ""),
            )
            for dc in dcs
        ]

    @router.get("/coordinates", response_model=dict)
    async def list_dc_coordinates(
        _token: TokenPayload = Depends(get_token),
    ):
        """Return {dc_name: {lat, lon, label, region}} for all enabled DCs with coordinates."""
        store = get_store()
        dcs = store.dcs.list_dcs(enabled_only=True)
        result = {}
        for dc in dcs:
            lat = dc.metadata.get("lat")
            lon = dc.metadata.get("lon")
            if lat is not None and lon is not None:
                result[dc.dc_name] = {
                    "lat": lat,
                    "lon": lon,
                    "label": dc.metadata.get("label", dc.dc_name.upper()),
                    "region": dc.region,
                }
        return result

    # ------------------------------------------------------------------
    #  GET /available — DCs defined in datacenters.yaml (for "Add DC" UI)
    #  Must be registered before /{dc_name} to avoid path capture.
    # ------------------------------------------------------------------

    @router.get(
        "/available",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def list_available_dcs():
        """Return DCs defined in datacenters.yaml with their import status."""
        _raw, _defaults, _named_templates, dcs_section, _repo_root = _load_verify()

        store = get_store()
        existing_names = {dc.dc_name for dc in store.dcs.list_dcs(enabled_only=False)}
        snapshot = dc_source.current() if dc_source is not None else None
        in_source = set(snapshot.dc_names()) if snapshot is not None else None

        result = []
        for name in sorted(dcs_section.keys()):
            dc_data = dcs_section[name]
            template = dc_data.get("template", "default") if isinstance(dc_data, dict) else "default"
            result.append(
                {
                    "dc_name": name,
                    "template": template,
                    "imported": name in existing_names,
                    "in_source": None if in_source is None else name.lower() in in_source,
                }
            )
        return result

    @router.get("/{dc_name}", response_model=DCDetail)
    async def get_dc(
        dc_name: str,
        raw: bool = False,
        _token: TokenPayload = Depends(get_token),
    ):
        """Return resolved DC config (template merged + auto-region probe).

        Pass ``?raw=true`` to skip template resolution and return the
        stored record as-is (useful for admin override inspection).
        """
        store = get_store()
        dc = store.dcs.get_dc(dc_name)
        if dc is None:
            raise HTTPException(status_code=404, detail="DC not found")
        if not raw:
            tpl = _lookup_template(store, dc)
            dc = resolve_dc_with_template(dc, tpl)
        data = dc.model_dump()
        return DCDetail(**data)

    @router.patch(
        "/{dc_name}",
        response_model=DCDetail,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def update_dc(
        dc_name: str,
        body: DCUpdateRequest,
        token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        dc = store.dcs.get_dc(dc_name)
        if dc is None:
            raise HTTPException(status_code=404, detail="DC not found")

        if body.region is not None:
            dc.region = body.region
        if body.enabled is not None:
            dc.enabled = body.enabled
        if body.probes is not None:
            dc.probes = body.probes
        if body.metadata is not None:
            roles_update = body.metadata.pop("_roles_update", None)
            reset_overrides = body.metadata.pop("_reset_overrides", None)

            if roles_update and isinstance(roles_update, dict):
                from dns_eyes.config.models import RoleConfig

                role_overrides: dict = dict(dc.metadata.get("_role_overrides", {}))
                for rname, rdata in roles_update.items():
                    if rname in dc.roles:
                        rc = dc.roles[rname]
                        ovr = dict(role_overrides.get(rname, {}))
                        if "anycast_vips" in rdata:
                            rc.anycast_vips = rdata["anycast_vips"]
                            ovr["anycast_vips"] = True
                        if "checks" in rdata:
                            rc.checks = rdata["checks"]
                            ovr["checks"] = True
                        if "options" in rdata:
                            rc.options = rdata["options"]
                            ovr["options"] = True
                        role_overrides[rname] = ovr
                    else:
                        dc.roles[rname] = RoleConfig(
                            role=rdata.get("role", rname), **{k: v for k, v in rdata.items() if k != "role"}
                        )
                        role_overrides[rname] = {
                            "checks": True,
                            "anycast_vips": True,
                            "options": True,
                        }
                dc.metadata["_role_overrides"] = role_overrides

            if reset_overrides and isinstance(reset_overrides, dict):
                role_overrides = dict(dc.metadata.get("_role_overrides", {}))
                for rname, fields in reset_overrides.items():
                    if rname in role_overrides and isinstance(fields, list):
                        for f in fields:
                            role_overrides[rname].pop(f, None)
                        if not role_overrides[rname]:
                            del role_overrides[rname]
                dc.metadata["_role_overrides"] = role_overrides

            if body.metadata:
                dc.metadata.update(body.metadata)
        dc.updated_at = datetime.now(UTC)

        store.dcs.save_dc(dc)
        tpl = _lookup_template(store, dc)
        resolved = resolve_dc_with_template(dc, tpl)
        data = resolved.model_dump()
        return DCDetail(**data)

    @router.delete(
        "/{dc_name}",
        response_model=MessageResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def delete_dc(dc_name: str):
        store = get_store()
        if not store.dcs.delete_dc(dc_name):
            raise HTTPException(status_code=404, detail="DC not found")
        store.status.delete_status(dc_name)
        return MessageResponse(detail=f"DC {dc_name!r} deleted")

    # ------------------------------------------------------------------
    #  POST /{dc_name}/import — single DC import
    # ------------------------------------------------------------------

    @router.post(
        "/{dc_name}/import",
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def import_dc(dc_name: str, overwrite: bool = False):
        """Re-import a DC from datacenters.yaml + compute.yaml.

        Default (smart merge):
        - Overridden role fields are preserved; non-overridden are refreshed.
        - Instances are always refreshed from compute.yaml.
        - Identity / enabled / probes (if overridden) / metadata preserved.

        ``overwrite=true``: full replacement (only dc_id and created_at kept).
        """
        from dns_eyes.config.dc_seed import _build_dc_record, role_overrides_from_verify

        _raw, defaults, named_templates, dcs_section, repo_root = _load_verify()

        dc_data = dcs_section.get(dc_name) or dcs_section.get(dc_name.lower())
        if dc_data is None:
            raise HTTPException(
                status_code=404,
                detail=f"DC {dc_name!r} not defined in datacenters.yaml",
            )

        snapshot = await asyncio.to_thread(source_snapshot_or_502, dc_source, 0)
        if snapshot is not None:
            repo_root = snapshot.repo_root
            broken = snapshot.yaml_errors.get(f"{dc_name.lower()}/compute.yaml")
            if broken:
                raise HTTPException(
                    status_code=422,
                    detail=f"{snapshot.path}/{dc_name.lower()}/compute.yaml at {snapshot.short} is {broken}; "
                    f"fix it in {snapshot.repo}",
                )

        rec = _build_dc_record(
            dc_name,
            dc_data,
            defaults,
            repo_root=repo_root,
            named_templates=named_templates,
        )

        store = get_store()
        existing = store.dcs.get_dc(dc_name)

        if existing and not overwrite:
            rec = _smart_merge(existing, rec)
        elif existing:
            rec.dc_id = existing.dc_id
            rec.created_at = existing.created_at
        rec.metadata.setdefault("_role_overrides", role_overrides_from_verify(dc_data))

        source: dict[str, Any] = snapshot.provenance(dc_name) if snapshot is not None else local_provenance(repo_root)
        rec.metadata["compute_source"] = source
        rec.updated_at = datetime.now(UTC)
        store.dcs.save_dc(rec)

        from dns_eyes.config.portal_seed import enrich_dc_regions

        enrich_dc_regions(store)

        n_roles = len(rec.roles)
        n_inst = sum(len(r.instances) for r in rec.roles.values())
        action = "updated" if existing else "imported"
        mode = "overwrite" if overwrite else "smart-merge"
        logger.info(
            "%s DC %r via API (%s): %d role(s), %d instance(s)",
            action,
            dc_name,
            mode,
            n_roles,
            n_inst,
        )

        tpl = _lookup_template(store, rec)
        resolved = resolve_dc_with_template(rec, tpl)
        data = resolved.model_dump()
        return {
            "action": action,
            "mode": mode,
            "dc_name": dc_name,
            "roles": n_roles,
            "instances": n_inst,
            "source": source,
            "warnings": import_warnings(snapshot, dc_name, repo_root),
            "detail": DCDetail(**data).model_dump(),
        }

    return router
