"""Authentication service for the dns-eyes website portal.

Responsibilities:
  - Password hashing (bcrypt directly — passlib removed; incompatible with bcrypt>=4.0)
  - JWT access-token creation and verification
  - FastAPI dependency for extracting the current user from a request
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import bcrypt

# Imported at module level, not inside the dependency factories below: this
# module uses ``from __future__ import annotations``, so FastAPI resolves
# parameter annotations against the module globals.  A function-local import
# leaves ``Request`` unresolvable and FastAPI silently degrades it to a query
# parameter, which surfaces as a 422 on every decorated route.
from fastapi import Request
from jose import JWTError, jwt

from dns_eyes.config.models import Module, UserRecord, UserRole

_ALGORITHM = "HS256"
_PERSONAL_TOKEN_PREFIX = "depat"


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode(), hashed.encode())
    except (ValueError, TypeError):
        return False


def create_access_token(
    user: UserRecord,
    *,
    secret_key: str,
    expires_minutes: int = 10080,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": user.user_id,
        "username": user.username,
        "email": user.email,
        "role": user.role.value,
        "iat": now,
        "exp": now + timedelta(minutes=expires_minutes),
        "jti": secrets.token_hex(16),
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, secret_key, algorithm=_ALGORITHM)


def decode_access_token(token: str, *, secret_key: str) -> dict[str, Any]:
    """Decode and validate a JWT.  Raises ``JWTError`` on failure."""
    return jwt.decode(token, secret_key, algorithms=[_ALGORITHM])


def create_personal_token_value(token_id: str) -> str:
    """Return a new plaintext personal token for ``token_id``.

    The caller must hash and persist the returned value.  It is intentionally
    opaque to clients, but the id segment lets the server look up one row
    before doing constant-time hash comparison.
    """

    return f"{_PERSONAL_TOKEN_PREFIX}_{token_id}_{secrets.token_urlsafe(32)}"


def personal_token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def personal_token_id(token: str) -> str | None:
    parts = token.split("_", 2)
    if len(parts) != 3 or parts[0] != _PERSONAL_TOKEN_PREFIX or not parts[1]:
        return None
    return parts[1]


def token_display_prefix(token: str) -> str:
    return token[:18]


def _claims_from_personal_token(
    token: str,
    resolver: Callable[[str], dict[str, Any] | None] | None,
) -> dict[str, Any] | None:
    if resolver is None or personal_token_id(token) is None:
        return None
    return resolver(token)


class TokenPayload:
    """Parsed JWT claims — convenience wrapper."""

    __slots__ = ("user_id", "email", "role", "exp", "jti")

    def __init__(self, claims: dict[str, Any]) -> None:
        self.user_id: str = claims["sub"]
        self.email: str = claims.get("email", "")
        self.role: UserRole = UserRole(claims.get("role", "viewer"))
        exp = claims["exp"]
        if isinstance(exp, datetime):
            self.exp = exp if exp.tzinfo else exp.replace(tzinfo=UTC)
        elif isinstance(exp, str):
            parsed = datetime.fromisoformat(exp)
            self.exp = parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        else:
            self.exp = datetime.fromtimestamp(exp, tz=UTC)
        self.jti: str = claims.get("jti", "")


def require_role(*allowed: UserRole):
    """FastAPI dependency asserting admin rights on the route's own module.

    Every existing call site gates an admin-or-operator action, and the
    per-module model has no operator tier — a module granted ``admin`` allows
    both triggering work and changing configuration.  So *allowed* is no
    longer consulted for the decision; what matters is holding ``admin`` on
    the module that owns the request path.

    Kept as a dependency (rather than deleted in favour of
    :class:`~dns_eyes.api.rbac_middleware.PermissionMiddleware`) for two
    reasons: it preserves the deliberately admin-only ``GET`` endpoints that
    the middleware's method-based rule would otherwise treat as reads, and it
    keeps defence in depth if a path ever escapes the policy table.

    Usage in a route (unchanged)::

        @router.delete("/users/{uid}", dependencies=[Depends(require_role(UserRole.ADMIN))])
        async def delete_user(uid: str): ...
    """
    from fastapi import Depends, HTTPException, status

    from dns_eyes.api.rbac import AccessLevel, resolve_api_requirement, satisfies

    async def _check(
        request: Request,
        current: TokenPayload = Depends(_get_current_token),
    ):
        permissions = getattr(request.state, "permissions", None)
        if permissions is None:
            # Middleware not installed — routers built directly in unit tests.
            # Fall back to the legacy global-role check so those keep working.
            if current.role not in allowed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permissions",
                )
            return current

        requirement = resolve_api_requirement(request.url.path, "POST")
        if requirement is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Endpoint not covered by an access policy",
            )
        if not satisfies(permissions, requirement):
            modules = "/".join(m.value for m in requirement.modules)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions: requires {AccessLevel.ADMIN.value} on {modules}",
            )
        return current

    return _check


def holds_admin(request: Request, token: TokenPayload, module: Module) -> bool:
    """Whether the caller holds ``admin`` on *module*.

    Decided by what PermissionMiddleware resolved for the request.  The token's
    ``role`` is the legacy global role, ``viewer`` for every SSO account, so it
    only decides where the middleware is not installed (routers built directly
    in unit tests).
    """
    from dns_eyes.api.rbac import AccessLevel, RouteRequirement, satisfies

    permissions = getattr(request.state, "permissions", None)
    if permissions is None:
        return token.role == UserRole.ADMIN
    return satisfies(permissions, RouteRequirement((module,), AccessLevel.ADMIN))


def manages_all_credentials(request: Request, token: TokenPayload) -> bool:
    """Whether the caller may see, use and hand over other users' credentials.

    That decides where a credential's secret goes, so it takes Secrets admin,
    as choosing the DC source or the Grid join settings does.
    """
    return holds_admin(request, token, Module.SECRETS)


# ── FastAPI dependency: extract current user from Authorization header ──


def get_token_dependency(
    secret_key: str,
    *,
    login_required: bool = True,
    personal_token_resolver: Callable[[str], dict[str, Any] | None] | None = None,
):
    """Build a FastAPI dependency that reads ``Authorization: Bearer <token>``.

    When *login_required* is ``False``, the dependency returns a synthetic
    viewer payload when no token is provided. If a token is provided, it is
    still validated and the caller gets the real role from JWT claims.
    """
    from fastapi import Depends, HTTPException, status
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

    _bearer = HTTPBearer(auto_error=login_required)

    if not login_required:

        async def _optional_dep(
            request: Request,
            creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
        ) -> TokenPayload:
            state_claims = getattr(request.state, "auth_claims", None)
            if state_claims:
                return TokenPayload(state_claims)
            if creds is None:
                return TokenPayload(
                    {
                        "sub": "anonymous",
                        "email": "",
                        "role": "viewer",
                        "exp": 9999999999,
                        "jti": "anonymous",
                    }
                )
            try:
                claims = decode_access_token(creds.credentials, secret_key=secret_key)
                return TokenPayload(claims)
            except (JWTError, KeyError, ValueError) as exc:
                claims = _claims_from_personal_token(
                    creds.credentials,
                    personal_token_resolver,
                )
                if claims is not None:
                    return TokenPayload(claims)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"Invalid or expired token: {exc}",
                    headers={"WWW-Authenticate": "Bearer"},
                ) from exc

        return _optional_dep

    async def _dep(
        request: Request,
        creds: HTTPAuthorizationCredentials = Depends(_bearer),
    ) -> TokenPayload:
        state_claims = getattr(request.state, "auth_claims", None)
        if state_claims:
            return TokenPayload(state_claims)
        try:
            claims = decode_access_token(creds.credentials, secret_key=secret_key)
            return TokenPayload(claims)
        except (JWTError, KeyError, ValueError) as exc:
            claims = _claims_from_personal_token(creds.credentials, personal_token_resolver)
            if claims is not None:
                return TokenPayload(claims)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or expired token: {exc}",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

    return _dep


_get_current_token = None  # set at app startup


# ── Session cookie (portal HTML navigation only) ───────────────────────


def set_session_cookie(response, token: str, *, max_age_seconds: int, secure: bool) -> None:
    """Attach the HttpOnly session cookie carrying *token*.

    The portal's JavaScript keeps using the Bearer token for ``/api/*``; this
    cookie exists solely so the server can authorize ``/portal/*`` HTML
    navigation, which the browser issues without any header.  It is never
    accepted on ``/api/*`` (see
    :class:`~dns_eyes.api.rbac_middleware.PermissionMiddleware`), so it cannot
    be used to drive a state-changing request cross-site.
    """
    from dns_eyes.api.rbac import SESSION_COOKIE

    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=max_age_seconds,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response) -> None:
    from dns_eyes.api.rbac import SESSION_COOKIE

    response.delete_cookie(SESSION_COOKIE, path="/")
