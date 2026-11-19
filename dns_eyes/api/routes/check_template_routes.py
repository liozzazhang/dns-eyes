"""`/api/check-templates` — check template CRUD."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

log = logging.getLogger(__name__)

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.api.schemas import (
    CheckTemplateCreateRequest,
    CheckTemplateResponse,
    CheckTemplateUpdateRequest,
)
from dns_eyes.config.models import (
    CheckTemplateRecord,
    CheckTemplateRole,
    UserRole,
    resolve_template_inheritance,
)


def _merge_unique(existing: list[str], incoming: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in existing + incoming:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _deep_merge_dict(base: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in incoming.items():
        if isinstance(merged.get(key), dict) and isinstance(val, dict):
            merged[key] = _deep_merge_dict(merged[key], val)
        else:
            merged[key] = val
    return merged


def _compose_templates(templates: list[CheckTemplateRecord]) -> tuple[dict[str, CheckTemplateRole], dict[str, Any]]:
    roles: dict[str, CheckTemplateRole] = {}
    settings: dict[str, Any] = {}
    for tpl in templates:
        for role_name, role in tpl.roles.items():
            if role_name not in roles:
                roles[role_name] = role.model_copy(deep=True)
                continue
            existing = roles[role_name]
            existing.features = _merge_unique(existing.features, role.features)
            existing.anycast = _merge_unique(existing.anycast, role.anycast)
            existing.options = _deep_merge_dict(existing.options, role.options)
        settings = _deep_merge_dict(settings, tpl.settings)
    return roles, settings


def _to_role_override_payload(role_overrides: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for role_name, patch in (role_overrides or {}).items():
        data = patch.model_dump(exclude_none=True) if hasattr(patch, "model_dump") else dict(patch or {})
        if data:
            out[role_name] = data
    return out


def _template_response_payload(
    raw_template: CheckTemplateRecord,
    resolved_template: CheckTemplateRecord,
) -> dict[str, Any]:
    payload = raw_template.model_dump()
    payload["roles"] = {k: v.model_dump() for k, v in resolved_template.roles.items()}
    payload["settings"] = resolved_template.settings
    return payload


def _make_router(get_store, get_token):
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/check-templates", tags=["check-templates"])

    @router.get("", response_model=list[CheckTemplateResponse])
    async def list_templates(
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        records = store.check_templates.list_templates()
        template_map = {r.template_id: r for r in records}
        out: list[CheckTemplateResponse] = []
        for r in records:
            resolved = resolve_template_inheritance(r, template_map)
            payload = _template_response_payload(r, resolved)
            out.append(CheckTemplateResponse(**payload))
        return out

    @router.get("/{template_id}", response_model=CheckTemplateResponse)
    async def get_template(
        template_id: str,
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        record = store.check_templates.get_template(template_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Check template not found")
        template_map = {r.template_id: r for r in store.check_templates.list_templates()}
        resolved = resolve_template_inheritance(record, template_map)
        payload = _template_response_payload(record, resolved)
        return CheckTemplateResponse(**payload)

    @router.post(
        "",
        response_model=CheckTemplateResponse,
        status_code=201,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def create_template(body: CheckTemplateCreateRequest):
        store = get_store()
        now = datetime.now(UTC)
        log.info(
            "create_template: name=%s copy_from=%s base_ids=%s",
            body.name,
            body.copy_from_template_id,
            body.base_template_ids,
        )
        existing_templates = store.check_templates.list_templates()
        template_map = {r.template_id: r for r in existing_templates}
        has_copy_source = bool(body.copy_from_template_id)
        has_compose_source = bool(body.base_template_ids)
        if has_copy_source and has_compose_source:
            raise HTTPException(
                status_code=422,
                detail="Use either copy_from_template_id or base_template_ids, not both",
            )

        roles: dict[str, CheckTemplateRole] = {}
        settings: dict[str, Any] = {}
        base_template_ids: list[str] = []
        role_override_payload: dict[str, dict[str, Any]] = {}
        settings_override_payload: dict[str, Any] = {}

        if has_copy_source:
            base_tpl = store.check_templates.get_template(body.copy_from_template_id)
            if base_tpl is None:
                raise HTTPException(status_code=404, detail="Source template not found")
            resolved_base = resolve_template_inheritance(base_tpl, template_map)
            # Copy mode = materialize full snapshot (non-inheritance).
            roles = {k: v.model_copy(deep=True) for k, v in resolved_base.roles.items()}
            settings = dict(resolved_base.settings)
        elif has_compose_source:
            for tpl_id in body.base_template_ids:
                tpl = store.check_templates.get_template(tpl_id)
                if tpl is None:
                    raise HTTPException(status_code=404, detail=f"Base template not found: {tpl_id}")
            base_template_ids = list(body.base_template_ids)

        # Full role definitions are concrete values on this template.
        for role_name, role_data in body.roles.items():
            roles[role_name] = CheckTemplateRole(**role_data.model_dump())

        # Concrete settings are direct values on this template.
        settings = _deep_merge_dict(settings, body.settings)

        if has_copy_source:
            # In copy mode, partial overrides are applied onto full copied content.
            for role_name, patch in _to_role_override_payload(body.role_overrides).items():
                cur = roles.get(role_name, CheckTemplateRole())
                if "features" in patch:
                    cur.features = list(patch.get("features") or [])
                if "anycast" in patch:
                    cur.anycast = list(patch.get("anycast") or [])
                if "options" in patch:
                    opts = patch.get("options") or {}
                    cur.options = _deep_merge_dict(cur.options, opts) if isinstance(opts, dict) else cur.options
                roles[role_name] = cur
            settings = _deep_merge_dict(settings, dict(body.settings_overrides))
        else:
            role_override_payload = _to_role_override_payload(body.role_overrides)
            settings_override_payload = dict(body.settings_overrides)

        record = CheckTemplateRecord(
            name=body.name,
            description=body.description,
            base_template_ids=base_template_ids,
            roles=roles,
            settings=settings,
            role_overrides=role_override_payload,
            settings_overrides=settings_override_payload,
            created_at=now,
            updated_at=now,
        )
        template_map[record.template_id] = record
        try:
            resolve_template_inheritance(record, template_map)
        except ValueError as exc:
            log.warning("create_template: inheritance validation failed for name=%s: %s", body.name, exc)
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        store.check_templates.save_template(record)
        log.info("create_template: saved template_id=%s name=%s", record.template_id, record.name)
        resolved = resolve_template_inheritance(record, template_map)
        payload = _template_response_payload(record, resolved)
        return CheckTemplateResponse(**payload)

    @router.patch(
        "/{template_id}",
        response_model=CheckTemplateResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def update_template(template_id: str, body: CheckTemplateUpdateRequest):
        store = get_store()
        existing = store.check_templates.get_template(template_id)
        if existing is None:
            log.warning("update_template: not found template_id=%s", template_id)
            raise HTTPException(status_code=404, detail="Check template not found")
        log.info("update_template: template_id=%s", template_id)
        if body.name is not None:
            existing.name = body.name
        if body.description is not None:
            existing.description = body.description
        if body.base_template_ids is not None:
            existing.base_template_ids = body.base_template_ids
        if body.roles is not None:
            existing.roles = {rname: CheckTemplateRole(**rdata.model_dump()) for rname, rdata in body.roles.items()}
        if body.settings is not None:
            existing.settings = body.settings
        if body.role_overrides is not None:
            existing.role_overrides = _to_role_override_payload(body.role_overrides)
        if body.settings_overrides is not None:
            existing.settings_overrides = dict(body.settings_overrides)
        existing.updated_at = datetime.now(UTC)
        template_map = {r.template_id: r for r in store.check_templates.list_templates()}
        template_map[existing.template_id] = existing
        try:
            resolve_template_inheritance(existing, template_map)
        except ValueError as exc:
            log.warning("update_template: inheritance validation failed for template_id=%s: %s", template_id, exc)
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        store.check_templates.save_template(existing)
        log.info("update_template: updated template_id=%s name=%s", template_id, existing.name)
        resolved = resolve_template_inheritance(existing, template_map)
        payload = _template_response_payload(existing, resolved)
        return CheckTemplateResponse(**payload)

    @router.delete(
        "/{template_id}",
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def delete_template(template_id: str):
        store = get_store()
        log.info("delete_template: template_id=%s", template_id)
        if not store.check_templates.delete_template(template_id):
            log.warning("delete_template: not found template_id=%s", template_id)
            raise HTTPException(status_code=404, detail="Check template not found")
        log.info("delete_template: deleted template_id=%s", template_id)
        return {"detail": f"Check template {template_id} deleted"}

    return router
