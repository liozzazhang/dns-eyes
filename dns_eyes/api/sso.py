"""SAML single sign-on, built on the ``py-duo`` SP client.

py-duo validates the assertion and hands back an ``AuthenticatedUser``;
everything after that — provisioning the account, recording group membership,
minting the JWT — belongs to dns-eyes and lives here.

The token handoff needs care.  The IdP delivers its assertion as a browser
form POST to the ACS endpoint, while the portal front-end authenticates with a
Bearer token it keeps in ``localStorage``.  Putting the JWT in a redirect URL
fragment would write it into browser history, so instead the ACS response
stores the token server-side under a single-use code, hands the browser that
code in a short-lived HttpOnly cookie, and the login page exchanges it via
``POST /api/auth/sso/exchange``.

py-duo is an optional dependency, installed from GitHub rather than PyPI.
When it is missing or the IdP metadata cannot be fetched, :func:`build_sso_router` returns ``None``
and the portal keeps offering local password login.
"""

from __future__ import annotations

import logging
import secrets
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta

from dns_eyes.config.loader import SsoConfig
from dns_eyes.config.models import AuthSource, UserRecord, UserRole
from dns_eyes.store.base import StoreBase

log = logging.getLogger(__name__)

#: Cookie carrying the one-time handoff code (never the JWT itself).
HANDOFF_COOKIE = "dns_eyes_sso_code"


class HandoffStore:
    """Single-use, short-lived code → JWT mapping.

    In-process by design: the codes live for seconds and are consumed by the
    very next request from the same browser.  A multi-replica deployment must
    therefore pin the SSO login to one replica or move this into shared
    storage — noted in ``deploy/README.md``.
    """

    def __init__(self, ttl_seconds: int = 60) -> None:
        self._ttl = timedelta(seconds=max(5, ttl_seconds))
        self._entries: dict[str, tuple[str, datetime]] = {}
        self._lock = threading.Lock()

    def issue(self, token: str) -> str:
        code = secrets.token_urlsafe(32)
        expires = datetime.now(UTC) + self._ttl
        with self._lock:
            self._purge()
            self._entries[code] = (token, expires)
        return code

    def consume(self, code: str) -> str | None:
        """Return the token for *code* and invalidate it. ``None`` if unusable."""
        with self._lock:
            self._purge()
            entry = self._entries.pop(code, None)
        if entry is None:
            return None
        token, expires = entry
        if expires < datetime.now(UTC):
            return None
        return token

    def _purge(self) -> None:
        now = datetime.now(UTC)
        for code in [c for c, (_, exp) in self._entries.items() if exp < now]:
            del self._entries[code]


def extract_groups(
    attributes: dict[str, list[str]],
    group_attribute: str | Sequence[str],
) -> list[str]:
    """Pull group values out of a SAML assertion's attributes.

    With several attribute names the values of all of them are merged, in the
    order given and without duplicates.  One that is absent is skipped, since
    an IdP may leave out an attribute whose filter matched none of the user's
    groups.

    Matching is case-insensitive on the attribute name and also accepts the
    fully-qualified OID/URI form some IdPs emit, because a mismatch here looks
    exactly like "user has no groups" and is otherwise painful to diagnose.
    """
    names = [group_attribute] if isinstance(group_attribute, str) else list(group_attribute)
    groups: dict[str, str] = {}
    found = False
    for name in names:
        wanted = name.strip().casefold()
        for key, values in attributes.items():
            candidate = key.strip().casefold()
            if candidate == wanted or candidate.rsplit("/", 1)[-1] == wanted:
                found = True
                for value in values:
                    group = str(value).strip()
                    if group:
                        groups.setdefault(group.casefold(), group)
    if not found:
        log.warning(
            "SSO: assertion has none of the group attributes %s (present: %s) — "
            "only roles granted to every SSO user apply until the attribute "
            "name is corrected",
            names,
            sorted(attributes),
        )
    return list(groups.values())


def upsert_sso_user(
    store: StoreBase,
    *,
    name_id: str,
    email: str | None,
    groups: list[str],
) -> UserRecord:
    """Find or create the local record mirroring an SSO identity.

    The record exists so permissions can be resolved from stored groups on
    every request: editing a role takes effect at once instead of waiting for
    the user's next login.
    """
    identifier = (email or name_id or "").strip()
    now = datetime.now(UTC)

    user = None
    if email:
        user = store.users.get_user_by_email(email)
    if user is None and identifier:
        user = store.users.get_user_by_username(identifier)

    if user is None:
        user = UserRecord(
            username=identifier,
            email=(email or "").strip(),
            display_name=(email or name_id or "").split("@")[0],
            # Global role is unused for SSO accounts — permissions come from
            # group-matched roles — but must not be ADMIN, or the break-glass
            # rule would hand every SSO user full access.
            role=UserRole.VIEWER,
            password_hash="",
            auth_source=AuthSource.SSO,
            sso_groups=groups,
            created_at=now,
            updated_at=now,
        )
        log.info("SSO: provisioned new user %r with %d group(s)", identifier, len(groups))
    else:
        user.auth_source = AuthSource.SSO
        user.sso_groups = groups
        if email and not user.email:
            user.email = email.strip()
        user.updated_at = now

    store.users.save_user(user)
    return user


def build_sso_router(
    sso_cfg: SsoConfig,
    *,
    get_store: Callable[[], StoreBase],
    secret_key: str,
    session_minutes: int,
    handoff: HandoffStore,
):
    """Return the ``/api/auth/saml`` router, or ``None`` when SSO is off.

    ``None`` is also the answer when py-duo is not installed or the IdP
    metadata cannot be fetched — the portal must still start and serve local
    logins in that case.
    """
    if not sso_cfg.configured:
        return None

    try:
        from py_duo.client import SamlClient
        from py_duo.config import SamlConfig
        from py_duo.fastapi.router import make_saml_router
    except ImportError as exc:
        log.error(
            "SSO is enabled but py-duo is not installed (%s). Install it with pip install '.[server,sso]'",
            exc,
        )
        return None

    try:
        client = SamlClient.from_config(
            SamlConfig(
                idp_metadata_url=sso_cfg.idp_metadata_url,
                domain=sso_cfg.domain,
                debug=sso_cfg.debug,
            )
        )
    except Exception:
        # Fetching IdP metadata hits the network at startup.  A failure here
        # must not take the portal down with it.
        log.exception(
            "SSO: cannot initialise SAML client from %s — SSO disabled for this process; local login still works",
            sso_cfg.idp_metadata_url,
        )
        return None

    from starlette.requests import Request
    from starlette.responses import RedirectResponse, Response

    from dns_eyes.api.auth import create_access_token

    def on_authenticated(user, request: Request) -> Response:  # noqa: ANN001
        groups = extract_groups(user.attributes, sso_cfg.group_attribute)
        # Log exactly what the IdP delivered so a "missing group / wrong role"
        # report can be settled without guesswork: if a group the operator
        # expects is absent here, the fix is at the IdP (membership or SAML
        # attribute-release policy), not in dns-eyes.
        log.info(
            "SSO: authenticated %s — %d group(s) from %r: %s",
            user.email or user.name_id,
            len(groups),
            sso_cfg.group_attribute,
            groups,
        )
        record = upsert_sso_user(
            get_store(),
            name_id=user.name_id,
            email=user.email,
            groups=groups,
        )
        token = create_access_token(
            record,
            secret_key=secret_key,
            expires_minutes=session_minutes,
        )
        code = handoff.issue(token)
        response = RedirectResponse(url="/portal/login?sso=1", status_code=302)
        response.set_cookie(
            HANDOFF_COOKIE,
            code,
            max_age=sso_cfg.handoff_ttl_seconds,
            httponly=True,
            secure=request.url.scheme == "https",
            samesite="lax",
            path="/",
        )
        return response

    def on_denied(exc: Exception, request: Request) -> Response:  # noqa: ARG001
        log.warning("SSO: assertion rejected: %s", exc)
        return RedirectResponse(url="/portal/login?sso_error=1", status_code=302)

    log.info(
        "SSO enabled — SP entity ID %s, ACS %s",
        client.config.sp_entity_id,
        client.config.acs_url,
    )
    return make_saml_router(
        client,
        on_authenticated=on_authenticated,
        on_denied=on_denied,
    )
