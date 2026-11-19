"""Central permission enforcement for API and portal requests.

One middleware decides every request instead of relying on the ~80
``require_role`` decorations scattered across ``dns_eyes/api/routes``.  That
closes the three endpoints that only ever checked for a valid token
(``DELETE /api/runs/{id}``, ``DELETE /api/latency/clear``,
``POST /api/latency/backfill``) and, more importantly, guards the portal's
HTML routes, which had no server-side check at all.

Two credential sources, deliberately kept apart:

* ``/api/*`` accepts only ``Authorization: Bearer`` — never the cookie, so
  no state-changing endpoint is reachable by a cross-site request.
* ``/portal/*`` accepts only the HttpOnly session cookie, because the browser
  navigates to those URLs directly and cannot attach a header.  These routes
  render HTML shells and change no state, so honouring a cookie there carries
  no CSRF risk.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from fastapi.responses import JSONResponse, RedirectResponse
from jose import JWTError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from dns_eyes.api.auth import decode_access_token
from dns_eyes.api.rbac import (
    SESSION_COOKIE,
    RouteRequirement,
    effective_permissions,
    is_exempt_path,
    resolve_api_requirement,
    resolve_portal_requirement,
    satisfies,
)
from dns_eyes.config.models import UserRecord
from dns_eyes.store.base import StoreBase

log = logging.getLogger(__name__)


class PermissionMiddleware(BaseHTTPMiddleware):
    """Resolve the caller's per-module permissions and enforce them."""

    def __init__(
        self,
        app,  # noqa: ANN001  — Starlette passes the ASGI app positionally
        *,
        secret_key: str,
        get_store: Callable[[], StoreBase | None],
        login_required: bool = True,
        personal_token_resolver: Callable[[str], dict[str, Any] | None] | None = None,
    ) -> None:
        super().__init__(app)
        self._secret_key = secret_key
        self._get_store = get_store
        self._login_required = login_required
        self._personal_token_resolver = personal_token_resolver

    async def dispatch(self, request: Request, call_next) -> Response:  # noqa: ANN001
        path = request.url.path

        if request.method == "OPTIONS" or is_exempt_path(path):
            return await call_next(request)

        is_api = path.startswith("/api/")
        is_portal = path == "/portal" or path.startswith("/portal")
        if not (is_api or is_portal):
            return await call_next(request)

        store = self._get_store()
        if store is None:
            # Requests arriving before lifespan startup finished.  Deny API
            # calls rather than serving them unchecked; let HTML through so
            # the browser gets the page and its later API calls decide.
            if is_api:
                return JSONResponse({"detail": "Service starting"}, status_code=503)
            return await call_next(request)

        token = _bearer_token(request) if is_api else request.cookies.get(SESSION_COOKIE)
        user, claims = self._resolve_user(token, store, allow_personal_token=is_api)
        if claims is not None:
            request.state.auth_claims = claims

        if user is None and self._login_required:
            # Preserve the pre-RBAC contract: unauthenticated is 401 (the
            # portal JS redirects to the login page on 401), never 403.
            if is_api:
                return JSONResponse(
                    {"detail": "Not authenticated"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            return RedirectResponse(url="/portal/login", status_code=302)

        try:
            roles = store.roles.list_roles()
        except Exception:  # noqa: BLE001
            log.exception("PermissionMiddleware: cannot read roles")
            roles = []

        permissions = effective_permissions(
            user,
            roles,
            login_required=self._login_required,
        )
        # Handed to require_role() and GET /api/auth/permissions so neither
        # has to hit the store again for the same request.
        request.state.permissions = permissions
        request.state.rbac_user = user

        requirement = resolve_api_requirement(path, request.method) if is_api else resolve_portal_requirement(path)

        if requirement is None:
            if is_api:
                # Fail closed.  An unregistered API prefix is a policy gap,
                # not a licence to serve the endpoint unchecked.
                log.error(
                    "PermissionMiddleware: %s is not registered in the module "
                    "policy table — denying. Add it to _API_RULES in rbac.py.",
                    path,
                )
                return JSONResponse(
                    {"detail": "Endpoint not covered by an access policy"},
                    status_code=403,
                )
            # Unregistered portal path: let the router answer (usually 404)
            # instead of masking a missing page as a permission problem.
            return await call_next(request)

        if not satisfies(permissions, requirement):
            return self._deny(request, requirement, is_api=is_api)

        return await call_next(request)

    def _resolve_user(
        self,
        token: str | None,
        store: StoreBase,
        *,
        allow_personal_token: bool,
    ) -> tuple[UserRecord | None, dict[str, Any] | None]:
        if not token:
            return None, None
        try:
            claims = decode_access_token(token, secret_key=self._secret_key)
        except (JWTError, KeyError, ValueError):
            if not allow_personal_token or self._personal_token_resolver is None:
                return None, None
            claims = self._personal_token_resolver(token)
            if claims is None:
                return None, None
        user_id = claims.get("sub", "")
        if not user_id or user_id == "anonymous":
            return None, None
        try:
            return store.users.get_user(user_id), claims
        except Exception:  # noqa: BLE001
            log.exception("PermissionMiddleware: cannot load user %s", user_id)
            return None, None

    @staticmethod
    def _deny(
        request: Request,
        requirement: RouteRequirement,
        *,
        is_api: bool,
    ) -> Response:
        modules = "/".join(m.value for m in requirement.modules)
        if is_api:
            return JSONResponse(
                {
                    "detail": (f"Insufficient permissions: requires {requirement.level.value} on {modules}"),
                },
                status_code=403,
            )
        return RedirectResponse(
            url=f"/portal/denied?module={modules}&level={requirement.level.value}",
            status_code=302,
        )


def _bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()
