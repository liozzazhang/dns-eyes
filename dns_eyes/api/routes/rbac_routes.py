"""``/api/rbac`` — per-module roles and their SSO group bindings (admin only).

A role is a named map of module → access level, plus the list of IdP group
values that grant it.  Effective permissions for a user are the union of every
role matching one of their groups, so roles compose rather than override.  A
role can also be granted to every SSO user, as a readonly baseline.

Builtin roles (Administrator / Operator / Viewer) carry the pre-RBAC global
roles forward.  Their permissions and group bindings stay editable, but they
cannot be deleted: local accounts resolve through them, so deleting one would
strand every existing operator or viewer with no access at all.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.api.rbac import Module
from dns_eyes.api.schemas import (
    MessageResponse,
    ModuleDescriptor,
    RoleCreateRequest,
    RoleResponse,
    RoleUpdateRequest,
)
from dns_eyes.config.models import AccessLevel, AccessRole, UserRole

log = logging.getLogger(__name__)

#: Human labels for the module picker, matching the sidebar wording.
_MODULE_LABELS: dict[Module, str] = {
    Module.DASHBOARD: "Dashboard (Overview + Global Insights)",
    Module.RUNS: "Runs",
    Module.JOBS: "Jobs (DC + Probe consoles)",
    Module.DATACENTERS: "Data Centers (+ DC Sites, Check Policy)",
    Module.PROBES: "Probes",
    Module.GRID: "Infoblox Grid",
    Module.CHECKS: "Health Checks (+ Check Definitions)",
    Module.SECRETS: "Secrets",
    Module.CONFIG: "Configuration",
    Module.BACKUP: "Backup",
    Module.SECURITY: "Security (users, roles, SSO)",
}


def _to_response(record: AccessRole) -> RoleResponse:
    return RoleResponse(
        role_id=record.role_id,
        name=record.name,
        description=record.description,
        permissions={m.value: lvl.value for m, lvl in record.permissions.items()},
        sso_groups=list(record.sso_groups),
        all_sso_users=record.all_sso_users,
        builtin=record.builtin,
        created_at=record.created_at,
        updated_at=record.updated_at,
        created_by=record.created_by,
    )


def _parse_permissions(raw: dict[str, str]) -> dict[Module, AccessLevel]:
    """Validate a module → level mapping, rejecting unknown keys.

    Silently dropping an unrecognised module would let a typo look like a
    successful grant, so both sides are validated strictly.
    """
    parsed: dict[Module, AccessLevel] = {}
    for key, value in raw.items():
        try:
            module = Module(key)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown module {key!r}",
            ) from exc
        try:
            level = AccessLevel(value)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown access level {value!r} for module {key!r}",
            ) from exc
        parsed[module] = level
    return parsed


def _check_all_sso_users(record: AccessRole) -> None:
    """Refuse a role every SSO user gets when it grants admin anywhere.

    Whoever the IdP lets in gets such a role, so admin there would make
    everyone an administrator of that module.
    """
    if not record.all_sso_users:
        return
    admin = [m.value for m in Module if record.level_for(m) == AccessLevel.ADMIN]
    if admin:
        raise HTTPException(
            status_code=422,
            detail=f"A role every SSO user gets can grant readonly at most; it grants admin on {', '.join(admin)}",
        )


def _clean_groups(groups: list[str]) -> list[str]:
    """Trim, drop blanks, and de-duplicate case-insensitively (order kept)."""
    seen: set[str] = set()
    out: list[str] = []
    for group in groups:
        value = group.strip()
        if not value:
            continue
        key = value.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(value)
    return out


def _make_router(get_store, get_token):  # noqa: ANN001
    router = APIRouter(prefix="/api/rbac", tags=["rbac"])

    @router.get("/modules", response_model=list[ModuleDescriptor])
    async def list_modules():
        """Modules a role can grant, for the permission picker."""
        return [ModuleDescriptor(key=module.value, label=_MODULE_LABELS[module]) for module in Module]

    @router.get("/levels", response_model=list[str])
    async def list_levels():
        return [level.value for level in AccessLevel]

    @router.get("/roles", response_model=list[RoleResponse])
    async def list_roles():
        return [_to_response(r) for r in get_store().roles.list_roles()]

    @router.post(
        "/roles",
        response_model=RoleResponse,
        status_code=201,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def create_role(
        body: RoleCreateRequest,
        token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        name = body.name.strip()
        if store.roles.get_role_by_name(name) is not None:
            raise HTTPException(status_code=409, detail=f"Role {name!r} already exists")
        now = datetime.now(UTC)
        record = AccessRole(
            name=name,
            description=body.description.strip(),
            permissions=_parse_permissions(body.permissions),
            sso_groups=_clean_groups(body.sso_groups),
            all_sso_users=body.all_sso_users,
            builtin=False,
            created_at=now,
            updated_at=now,
            created_by=token.email or token.user_id,
        )
        _check_all_sso_users(record)
        store.roles.save_role(record)
        log.info(
            "create_role: %r modules=%d groups=%d all_sso_users=%s by=%s",
            name,
            len(record.permissions),
            len(record.sso_groups),
            record.all_sso_users,
            record.created_by,
        )
        return _to_response(record)

    @router.get("/roles/{role_id}", response_model=RoleResponse)
    async def get_role(role_id: str):
        record = get_store().roles.get_role(role_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Role {role_id!r} not found")
        return _to_response(record)

    @router.patch(
        "/roles/{role_id}",
        response_model=RoleResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def update_role(role_id: str, body: RoleUpdateRequest):
        store = get_store()
        record = store.roles.get_role(role_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Role {role_id!r} not found")

        if body.name is not None:
            new_name = body.name.strip()
            if record.builtin and new_name != record.name:
                raise HTTPException(
                    status_code=409,
                    detail="Builtin roles cannot be renamed",
                )
            clash = store.roles.get_role_by_name(new_name)
            if clash is not None and clash.role_id != role_id:
                raise HTTPException(
                    status_code=409,
                    detail=f"Role {new_name!r} already exists",
                )
            record.name = new_name
        if body.description is not None:
            record.description = body.description.strip()
        if body.permissions is not None:
            record.permissions = _parse_permissions(body.permissions)
        if body.sso_groups is not None:
            record.sso_groups = _clean_groups(body.sso_groups)
        if body.all_sso_users is not None:
            record.all_sso_users = body.all_sso_users
        _check_all_sso_users(record)
        record.updated_at = datetime.now(UTC)
        store.roles.save_role(record)
        log.info("update_role: %r (%s) all_sso_users=%s", record.name, role_id, record.all_sso_users)
        return _to_response(record)

    @router.delete(
        "/roles/{role_id}",
        response_model=MessageResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def delete_role(role_id: str):
        store = get_store()
        record = store.roles.get_role(role_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Role {role_id!r} not found")
        if record.builtin:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Builtin roles cannot be deleted — local accounts resolve "
                    "their permissions through them. Clear its SSO groups "
                    "instead to stop it granting access."
                ),
            )
        store.roles.delete_role(role_id)
        log.warning("delete_role: removed %r (%s)", record.name, role_id)
        return MessageResponse(detail=f"Role {record.name!r} deleted")

    return router
