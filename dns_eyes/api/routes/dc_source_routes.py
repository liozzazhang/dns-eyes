"""``/api/dc-source`` — where the ``dc/`` tree (``compute.yaml``) is read from."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.api.rbac import AccessLevel, Module, RouteRequirement, satisfies
from dns_eyes.config.dc_source import DCSourceConfig, DCSourceError, DCSourceService, Snapshot
from dns_eyes.config.models import UserRole

log = logging.getLogger(__name__)

_SECRETS_ADMIN = RouteRequirement((Module.SECRETS,), AccessLevel.ADMIN)


class DCSourceUpdate(BaseModel):
    repo_url: str
    ref: str = "master"
    path: str = "dc"
    token_secret_ref: str


def _can_change_source(request: Request, token: TokenPayload) -> bool:
    """Whoever sets the host and the secret decides where that secret is sent."""
    permissions = getattr(request.state, "permissions", None)
    if permissions is None:
        return token.role == UserRole.ADMIN
    return satisfies(permissions, _SECRETS_ADMIN)


def source_snapshot_or_502(dc_source: DCSourceService | None, max_age: float | None) -> Snapshot | None:
    """The DC source snapshot, ``None`` when no source is configured.

    An import from a configured source that has nothing installed must not
    fall back to an empty instance list, so that is a 502.
    """
    if dc_source is None:
        return None
    try:
        return dc_source.snapshot(max_age=max_age)
    except DCSourceError as exc:
        raise HTTPException(status_code=502, detail=f"DC source unavailable: {exc}") from None


def _changes(before: Snapshot | None, after: Snapshot) -> dict[str, Any]:
    same_tree = before is not None and (before.repo, before.path) == (after.repo, after.path)
    old = before.files if same_tree else {}
    new = after.files
    return {
        "from": before.commit if before is not None else None,
        "to": after.commit,
        "added": sorted(set(new) - set(old)),
        "changed": sorted(p for p in set(new) & set(old) if new[p].get("blob") != old[p].get("blob")),
        "removed": sorted(set(old) - set(new)),
    }


def _make_router(get_store, get_token, dc_source: DCSourceService, *, app_cfg=None) -> APIRouter:
    router = APIRouter(prefix="/api/dc-source", tags=["dc-source"])

    def _verify_dc_names() -> list[str]:
        if app_cfg is None:
            return []
        from dns_eyes.config.dc_seed import load_verify_yaml

        path = Path(app_cfg.verification.config)
        try:
            dcs = load_verify_yaml(path).get("dcs") if path.is_file() else None
        except (OSError, ValueError, yaml.YAMLError):
            return []
        return list(dcs) if isinstance(dcs, dict) else []

    def _status(can_edit: bool) -> dict[str, Any]:
        records = get_store().dcs.list_dcs(enabled_only=False)
        return {**dc_source.status(records, _verify_dc_names()), "can_edit": can_edit}

    def _require_change(request: Request, token: TokenPayload) -> None:
        if not _can_change_source(request, token):
            raise HTTPException(
                status_code=403,
                detail="Changing the DC source takes admin on secrets as well as datacenters: "
                "it decides which host a stored secret is sent to",
            )

    @router.get("")
    async def get_source(request: Request, token: TokenPayload = Depends(get_token)):
        """The configured source, the installed snapshot, and how each DC compares to it."""
        return await asyncio.to_thread(_status, _can_change_source(request, token))

    @router.put("", dependencies=[Depends(require_role(UserRole.ADMIN))])
    async def put_source(body: DCSourceUpdate, request: Request, token: TokenPayload = Depends(get_token)):
        """Switch to a source.  Nothing changes unless a sync from it succeeds first."""
        _require_change(request, token)
        try:
            candidate = DCSourceConfig.parse(body.model_dump())
        except DCSourceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if get_store().secrets.get_secret(candidate.token_secret_ref) is None:
            raise HTTPException(
                status_code=400,
                detail=f"No secret named {candidate.token_secret_ref!r} in the Secret Store",
            )
        before = await asyncio.to_thread(dc_source.current)
        try:
            after = await asyncio.to_thread(dc_source.replace_config, candidate.model_dump())
        except DCSourceError as exc:
            raise HTTPException(status_code=502, detail=f"Not saved: {exc}") from None
        log.info(
            "DC source set to %s@%s path=%s (token secret %r) by %s; installed %s",
            candidate.repo.slug,
            candidate.ref,
            candidate.path,
            candidate.token_secret_ref,
            token.email,
            after.short,
        )
        return {**await asyncio.to_thread(_status, True), "changes": _changes(before, after)}

    @router.delete("", dependencies=[Depends(require_role(UserRole.ADMIN))])
    async def delete_source(request: Request, token: TokenPayload = Depends(get_token)):
        _require_change(request, token)
        await asyncio.to_thread(dc_source.clear_config)
        log.info("DC source removed by %s", token.email)
        return {"detail": "DC source removed; compute.yaml is read from the local dc_root again"}

    @router.post("/sync", dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))])
    async def sync_source(
        request: Request,
        max_age: float = Query(0, ge=0, le=86400, description="Skip the remote when it was checked this recently (s)."),
        token: TokenPayload = Depends(get_token),
    ):
        """Install the branch head.  A failed check is a 502 even when an older snapshot stays in use."""
        before = await asyncio.to_thread(dc_source.current)
        try:
            after = await asyncio.to_thread(dc_source.snapshot, max_age=max_age)
        except DCSourceError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from None
        if after is None:
            raise HTTPException(status_code=409, detail="No DC source is configured")
        if after.stale:
            raise HTTPException(
                status_code=502,
                detail=f"{after.error}; still using {after.short} from {after.synced_at}",
            )
        return {
            **await asyncio.to_thread(_status, _can_change_source(request, token)),
            "changes": _changes(before, after),
        }

    @router.get("/secret-refs")
    async def list_secret_refs(request: Request, token: TokenPayload = Depends(get_token)):
        """Secret Store names for the token picker.  Names only; values never leave the server."""
        _require_change(request, token)
        return {"names": get_store().secrets.list_secret_names()}

    return router
