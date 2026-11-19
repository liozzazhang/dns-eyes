"""``/api/auth`` — login, register, profile, effective permissions."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from dns_eyes.api.auth import (
    TokenPayload,
    clear_session_cookie,
    create_access_token,
    create_personal_token_value,
    hash_password,
    personal_token_hash,
    set_session_cookie,
    token_display_prefix,
    verify_password,
)
from dns_eyes.api.rbac import (
    effective_permissions,
    landing_path,
    role_names,
)
from dns_eyes.api.schemas import (
    LoginRequest,
    MessageResponse,
    PermissionsResponse,
    PersonalTokenCreateRequest,
    PersonalTokenCreateResponse,
    PersonalTokenResponse,
    RegisterRequest,
    SelfProfileUpdateRequest,
    SsoStatusResponse,
    TokenResponse,
    UserSummary,
)
from dns_eyes.api.sso import HANDOFF_COOKIE, HandoffStore
from dns_eyes.config.models import AuthSource, PersonalTokenRecord, UserRecord, UserRole


def _make_router(
    get_store,
    get_token,
    secret_key: str,
    auth_cfg,
    *,
    handoff: HandoffStore | None = None,
    sso_enabled: Callable[[], bool] = lambda: False,
):
    """Wire dependencies into route closures and return the router.

    Parameters
    ----------
    handoff:
        Single-use code store shared with the SAML router; ``None`` when SSO
        is not configured, which makes the exchange endpoint 404.
    sso_enabled:
        Read at request time rather than captured as a bool, because SSO can
        end up disabled during startup (missing dependency, unreachable IdP).
    """
    router = APIRouter(prefix="/api/auth", tags=["auth"])

    def _session_timeout_minutes() -> int:
        """Return session timeout in minutes, preferring DB setting over config."""
        store = get_store()
        db_hours = store.get_setting("session_timeout_hours")
        if db_hours is not None:
            try:
                return int(float(db_hours) * 60)
            except (ValueError, TypeError):
                pass
        return auth_cfg.session_timeout_minutes

    def _normalise_expiry(value: datetime) -> datetime:
        expires_at = value if value.tzinfo else value.replace(tzinfo=UTC)
        return expires_at.astimezone(UTC)

    def _token_response(record: PersonalTokenRecord) -> PersonalTokenResponse:
        return PersonalTokenResponse(
            token_id=record.token_id,
            name=record.name,
            token_prefix=record.token_prefix,
            created_at=record.created_at,
            expires_at=record.expires_at,
            last_used_at=record.last_used_at,
            revoked_at=record.revoked_at,
            active=record.is_active(),
        )

    @router.post("/login", response_model=TokenResponse)
    async def login(body: LoginRequest, request: Request, response: Response):
        store = get_store()
        user = None
        if body.username:
            user = store.users.get_user_by_username(body.username)
        if user is None and body.email:
            user = store.users.get_user_by_email(body.email)
        if user is None or not verify_password(body.password, user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
            )
        if not user.active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is deactivated",
            )
        timeout_min = _session_timeout_minutes()
        token = create_access_token(
            user,
            secret_key=secret_key,
            expires_minutes=timeout_min,
        )
        # The token is returned for the JS to use as a Bearer on /api/*, and
        # mirrored into an HttpOnly cookie so the server can authorize
        # /portal/* page loads (a browser navigation carries no header).
        set_session_cookie(
            response,
            token,
            max_age_seconds=timeout_min * 60,
            secure=request.url.scheme == "https",
        )
        return TokenResponse(
            access_token=token,
            expires_in=timeout_min * 60,
        )

    @router.get("/sso/status", response_model=SsoStatusResponse)
    async def sso_status():
        """Whether the login page should offer an SSO button."""
        return SsoStatusResponse(enabled=sso_enabled())

    @router.post("/sso/exchange", response_model=TokenResponse)
    async def sso_exchange(request: Request, response: Response):
        """Trade the one-time handoff code for a JWT.

        The code arrives in a short-lived HttpOnly cookie set by the SAML ACS
        endpoint, so the token never appears in a URL (and therefore never in
        browser history or a proxy access log).  Codes are single-use: a
        replayed one is rejected.
        """
        if handoff is None:
            raise HTTPException(status_code=404, detail="SSO is not enabled")
        code = request.cookies.get(HANDOFF_COOKIE)
        # Clear the cookie regardless of the outcome — a code that failed to
        # exchange must not linger for a retry.
        response.delete_cookie(HANDOFF_COOKIE, path="/")
        if not code:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="No SSO handoff in progress",
            )
        token = handoff.consume(code)
        if token is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="SSO handoff code is invalid or expired",
            )
        timeout_min = _session_timeout_minutes()
        set_session_cookie(
            response,
            token,
            max_age_seconds=timeout_min * 60,
            secure=request.url.scheme == "https",
        )
        return TokenResponse(access_token=token, expires_in=timeout_min * 60)

    @router.post("/logout", response_model=MessageResponse)
    async def logout(response: Response):
        """Drop the session cookie.

        The JWT itself stays valid until it expires — there is no server-side
        revocation list — so the client must also discard its copy.
        """
        clear_session_cookie(response)
        return MessageResponse(detail="Logged out")

    @router.post("/register", response_model=UserSummary, status_code=201)
    async def register(body: RegisterRequest):
        if not auth_cfg.allow_registration:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Registration is disabled",
            )
        store = get_store()
        if store.users.get_user_by_email(body.email):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email already registered",
            )
        now = datetime.now(UTC)
        user = UserRecord(
            email=body.email,
            display_name=body.display_name or body.email.split("@")[0],
            role=UserRole.VIEWER,
            password_hash=hash_password(body.password),
            created_at=now,
            updated_at=now,
        )
        store.users.save_user(user)
        return UserSummary(
            user_id=user.user_id,
            username=user.username,
            email=user.email,
            display_name=user.display_name,
            role=user.role,
            active=user.active,
        )

    @router.get("/me", response_model=UserSummary)
    async def me(token: TokenPayload = Depends(get_token)):
        store = get_store()
        user = store.users.get_user(token.user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        return UserSummary(
            user_id=user.user_id,
            username=user.username,
            email=user.email,
            display_name=user.display_name,
            role=user.role,
            active=user.active,
        )

    @router.get("/permissions", response_model=PermissionsResponse)
    async def permissions(request: Request, token: TokenPayload = Depends(get_token)):
        """The caller's own effective per-module permissions.

        Drives nav visibility and in-page action gating.  This is a
        convenience for the UI, not a security boundary — every decision is
        re-made server-side on the actual request.
        """
        store = get_store()
        user = store.users.get_user(token.user_id)

        # PermissionMiddleware already resolved this for the request; reuse it
        # so the answer cannot disagree with what enforcement actually used.
        resolved = getattr(request.state, "permissions", None)
        roles = store.roles.list_roles()
        if resolved is None:
            resolved = effective_permissions(
                user,
                roles,
                login_required=auth_cfg.login_required,
            )

        if user is None:
            matched_names: list[str] = []
            groups: list[str] = []
            source = AuthSource.LOCAL.value
        else:
            groups = list(user.sso_groups)
            source = user.auth_source.value
            matched_names = role_names(user, roles)

        return PermissionsResponse(
            modules={m.value: lvl.value for m, lvl in resolved.items()},
            auth_source=source,
            roles=matched_names,
            sso_groups=groups,
            landing_path=landing_path(resolved),
        )

    @router.get("/tokens", response_model=list[PersonalTokenResponse])
    async def list_personal_tokens(token: TokenPayload = Depends(get_token)):
        store = get_store()
        return [_token_response(record) for record in store.personal_tokens.list_tokens_for_user(token.user_id)]

    @router.post("/tokens", response_model=PersonalTokenCreateResponse, status_code=201)
    async def create_personal_token(
        body: PersonalTokenCreateRequest,
        token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        user = store.users.get_user(token.user_id)
        if user is None or not user.active:
            raise HTTPException(status_code=404, detail="User not found")
        expires_at = _normalise_expiry(body.expires_at)
        now = datetime.now(UTC)
        if expires_at <= now:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Token expiry must be in the future",
            )
        name = body.name.strip()
        if not name:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Token name is required",
            )
        record = PersonalTokenRecord(
            user_id=user.user_id,
            name=name,
            expires_at=expires_at,
            created_at=now,
        )
        plaintext = create_personal_token_value(record.token_id)
        record.token_hash = personal_token_hash(plaintext)
        record.token_prefix = token_display_prefix(plaintext)
        store.personal_tokens.save_token(record)
        base = _token_response(record).model_dump()
        return PersonalTokenCreateResponse(**base, access_token=plaintext)

    @router.delete("/tokens/{token_id}", response_model=MessageResponse)
    async def revoke_personal_token(
        token_id: str,
        token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        ok = store.personal_tokens.revoke_token(
            token_id,
            token.user_id,
            revoked_at=datetime.now(UTC),
        )
        if not ok:
            raise HTTPException(status_code=404, detail="Token not found")
        return MessageResponse(detail="Token revoked")

    @router.patch("/me", response_model=UserSummary)
    async def update_me(
        body: SelfProfileUpdateRequest,
        token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        user = store.users.get_user(token.user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        if body.display_name is not None:
            user.display_name = body.display_name.strip()
        user.updated_at = datetime.now(UTC)
        store.users.save_user(user)
        return UserSummary(
            user_id=user.user_id,
            username=user.username,
            email=user.email,
            display_name=user.display_name,
            role=user.role,
            active=user.active,
        )

    return router
