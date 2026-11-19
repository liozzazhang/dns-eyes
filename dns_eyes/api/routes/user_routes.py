"""``/api/users`` — user management (admin only)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request

from dns_eyes.api.auth import TokenPayload, holds_admin, require_role
from dns_eyes.api.rbac import role_names
from dns_eyes.api.schemas import MessageResponse, UserSummary, UserUpdateRequest
from dns_eyes.config.models import AccessRole, Module, UserRecord, UserRole

log = logging.getLogger(__name__)


def _summary(user: UserRecord, roles: list[AccessRole]) -> UserSummary:
    return UserSummary(
        user_id=user.user_id,
        username=user.username,
        email=user.email,
        display_name=user.display_name,
        role=user.role,
        active=user.active,
        auth_source=user.auth_source.value,
        sso_groups=list(user.sso_groups),
        roles=role_names(user, roles),
    )


def _make_router(get_store, get_token):
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/users", tags=["users"])

    @router.get(
        "",
        response_model=list[UserSummary],
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def list_users(active_only: bool = True, limit: int = 100):
        store = get_store()
        users = store.users.list_users(active_only=active_only, limit=limit)
        roles = store.roles.list_roles()
        return [_summary(u, roles) for u in users]

    @router.get("/{user_id}", response_model=UserSummary)
    async def get_user(
        user_id: str,
        request: Request,
        token: TokenPayload = Depends(get_token),
    ):
        if token.user_id != user_id and not holds_admin(request, token, Module.SECURITY):
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        store = get_store()
        user = store.users.get_user(user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        return _summary(user, store.roles.list_roles())

    @router.patch(
        "/{user_id}",
        response_model=UserSummary,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def update_user(user_id: str, body: UserUpdateRequest):
        store = get_store()
        user = store.users.get_user(user_id)
        if user is None:
            log.warning("update_user: not found user_id=%s", user_id)
            raise HTTPException(status_code=404, detail="User not found")

        changes = {k: v for k, v in body.model_dump(exclude_unset=True).items() if v is not None}
        log.info("update_user: user_id=%s fields=%s", user_id, list(changes))
        if body.display_name is not None:
            user.display_name = body.display_name
        if body.role is not None:
            user.role = body.role
        if body.active is not None:
            user.active = body.active
        user.updated_at = datetime.now(UTC)

        store.users.save_user(user)
        log.info("update_user: updated user_id=%s username=%s", user_id, user.username)
        return _summary(user, store.roles.list_roles())

    @router.delete(
        "/{user_id}",
        response_model=MessageResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def delete_user(user_id: str):
        store = get_store()
        log.info("delete_user: user_id=%s", user_id)
        if not store.users.delete_user(user_id):
            log.warning("delete_user: not found user_id=%s", user_id)
            raise HTTPException(status_code=404, detail="User not found")
        store.personal_tokens.delete_tokens_for_user(user_id)
        log.info("delete_user: deleted user_id=%s", user_id)
        return MessageResponse(detail=f"User {user_id} deleted")

    # ── Site settings (admin-only) ────────────────────────────────────

    settings_router = APIRouter(prefix="/api/settings", tags=["settings"])

    _SETTINGS_DEFAULTS: dict[str, str] = {
        "session_timeout_hours": "168",
    }

    @settings_router.get(
        "",
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def get_settings():
        store = get_store()
        saved = store.get_all_settings()
        merged = {**_SETTINGS_DEFAULTS, **saved}
        return merged

    @settings_router.put(
        "",
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def update_settings(body: dict):
        store = get_store()
        allowed_keys = set(_SETTINGS_DEFAULTS.keys())
        applied = {k: v for k, v in body.items() if k in allowed_keys}
        log.info("update_settings: applying keys=%s", list(applied))
        for key, value in body.items():
            if key not in allowed_keys:
                continue
            store.set_setting(key, str(value))
        saved = store.get_all_settings()
        log.info("update_settings: settings updated")
        return {**_SETTINGS_DEFAULTS, **saved}

    return router, settings_router
