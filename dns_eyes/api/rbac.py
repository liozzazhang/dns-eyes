"""Per-module access control for the dns-eyes portal.

Permissions are granted per :class:`~dns_eyes.config.models.Module` at one of
three levels — ``none`` / ``readonly`` / ``admin`` — and are resolved on every
request from the caller's stored SSO groups plus the current role table.  That
means editing a role in the portal takes effect immediately; nothing is baked
into the JWT beyond identity.

Enforcement is centralised here rather than spread across the ~80
``require_role`` / ``get_token`` call sites in ``dns_eyes/api/routes``.  A
single table maps URL prefixes to modules and the HTTP method decides the
required level, so a new router is either registered in this table or it is
denied by default (fail closed).
"""

from __future__ import annotations

from dataclasses import dataclass

from dns_eyes.config.models import (
    AccessLevel,
    AccessRole,
    AuthSource,
    Module,
    UserRecord,
    UserRole,
)

__all__ = [
    "AccessLevel",
    "Module",
    "PermissionMap",
    "RouteRequirement",
    "BUILTIN_ROLE_IDS",
    "SESSION_COOKIE",
    "all_admin",
    "builtin_role_definitions",
    "effective_permissions",
    "is_exempt_path",
    "landing_path",
    "resolve_api_requirement",
    "resolve_portal_requirement",
    "role_names",
]

PermissionMap = dict[Module, AccessLevel]

#: HttpOnly cookie carrying the session JWT.  Only ever honoured for
#: ``/portal/*`` HTML navigation — never for ``/api/*`` — so accepting it
#: cannot expose a state-changing endpoint to cross-site requests.
SESSION_COOKIE = "dns_eyes_session"


# ══════════════════════════════════════════════════════════════════════
# Route → module policy
# ══════════════════════════════════════════════════════════════════════


@dataclass(frozen=True)
class RouteRequirement:
    """What a request must hold to be served.

    *modules* is satisfied by ANY of its entries reaching *level*.  A tuple of
    more than one module is for genuinely shared endpoints — ``/api/status``
    backs both the Overview dashboard and the per-DC health widgets, so
    someone granted only ``datacenters`` must still be able to read it.
    """

    modules: tuple[Module, ...]
    level: AccessLevel


#: Paths served without any permission check.  Authentication itself, the
#: health probe, static assets, and the self-service profile endpoints.
_EXEMPT_PREFIXES: tuple[str, ...] = (
    "/health",
    "/api/auth/",  # login, register, saml/*, sso/exchange, me, permissions
    "/portal/static/",
    "/portal/login",
    "/portal/denied",  # where a denied navigation lands; must not loop
    "/portal/profile",  # self-service; own account only
    "/docs",
    "/redoc",
    "/openapi.json",
    "/favicon.ico",
)

#: API prefix → owning module(s).  Longest prefix wins, so
#: ``/api/check-templates`` is matched before any shorter neighbour.
_API_RULES: tuple[tuple[str, tuple[Module, ...]], ...] = (
    ("/api/status", (Module.DASHBOARD, Module.DATACENTERS)),
    ("/api/latency", (Module.DASHBOARD,)),
    ("/api/runs", (Module.RUNS,)),
    ("/api/reports", (Module.RUNS,)),
    ("/api/schedules", (Module.JOBS,)),
    ("/api/dcs", (Module.DATACENTERS,)),
    # Changing the source also needs secrets admin, checked in the handler.
    ("/api/dc-source", (Module.DATACENTERS,)),
    ("/api/probes", (Module.PROBES,)),
    ("/api/grid", (Module.GRID,)),
    ("/api/check-defs", (Module.CHECKS,)),
    ("/api/check-templates", (Module.CHECKS,)),
    ("/api/secrets", (Module.SECRETS,)),
    ("/api/config", (Module.CONFIG,)),
    ("/api/backup", (Module.BACKUP,)),
    ("/api/users", (Module.SECURITY,)),
    ("/api/settings", (Module.SECURITY,)),
    ("/api/rbac", (Module.SECURITY,)),
)

#: Portal HTML paths matched exactly (the overview lives at the bare prefix,
#: which cannot be treated as a prefix rule without swallowing every page).
_PORTAL_EXACT: dict[str, RouteRequirement] = {
    "/portal": RouteRequirement((Module.DASHBOARD,), AccessLevel.READONLY),
    "/portal/": RouteRequirement((Module.DASHBOARD,), AccessLevel.READONLY),
}

#: Portal HTML prefix → requirement.  Admin-flavoured pages demand ``admin``
#: on their module; the paired read-only page demands ``readonly``.
_PORTAL_RULES: tuple[tuple[str, RouteRequirement], ...] = (
    ("/portal/insights", RouteRequirement((Module.DASHBOARD,), AccessLevel.READONLY)),
    ("/portal/runs", RouteRequirement((Module.RUNS,), AccessLevel.READONLY)),
    ("/portal/run", RouteRequirement((Module.RUNS,), AccessLevel.READONLY)),
    ("/portal/report", RouteRequirement((Module.RUNS,), AccessLevel.READONLY)),
    ("/portal/job-console", RouteRequirement((Module.JOBS,), AccessLevel.READONLY)),
    ("/portal/probe-console", RouteRequirement((Module.JOBS,), AccessLevel.READONLY)),
    ("/portal/admin/dcs", RouteRequirement((Module.DATACENTERS,), AccessLevel.ADMIN)),
    ("/portal/admin/dc", RouteRequirement((Module.DATACENTERS,), AccessLevel.ADMIN)),
    # The policy is still stored on the DC record and saved through /api/dcs,
    # so the page needs the module that can write it.
    ("/portal/admin/check-policy", RouteRequirement((Module.DATACENTERS,), AccessLevel.ADMIN)),
    ("/portal/dcs", RouteRequirement((Module.DATACENTERS,), AccessLevel.READONLY)),
    ("/portal/dc", RouteRequirement((Module.DATACENTERS,), AccessLevel.READONLY)),
    ("/portal/probes", RouteRequirement((Module.PROBES,), AccessLevel.READONLY)),
    ("/portal/grid", RouteRequirement((Module.GRID,), AccessLevel.READONLY)),
    ("/portal/checks", RouteRequirement((Module.CHECKS,), AccessLevel.ADMIN)),
    ("/portal/check-results", RouteRequirement((Module.CHECKS,), AccessLevel.READONLY)),
    ("/portal/admin/secrets", RouteRequirement((Module.SECRETS,), AccessLevel.ADMIN)),
    # Saving there also takes Secrets admin, checked by the API.
    ("/portal/admin/config", RouteRequirement((Module.CONFIG,), AccessLevel.ADMIN)),
    ("/portal/admin/backup", RouteRequirement((Module.BACKUP,), AccessLevel.ADMIN)),
    # Must stay last among /portal/admin* — the specific pages above win.
    ("/portal/admin", RouteRequirement((Module.SECURITY,), AccessLevel.READONLY)),
)

_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Sorted longest-first so prefix matching is unambiguous.
_API_RULES_SORTED = tuple(sorted(_API_RULES, key=lambda r: len(r[0]), reverse=True))
_PORTAL_RULES_SORTED = tuple(sorted(_PORTAL_RULES, key=lambda r: len(r[0]), reverse=True))


def _prefix_matches(path: str, prefix: str) -> bool:
    """True when *path* is *prefix* itself or a child of it.

    Guards against ``/portal/probes`` swallowing ``/portal/probe-console``:
    only an exact match or a ``/``-delimited child counts.
    """
    return path == prefix or path.startswith(prefix + "/")


def is_exempt_path(path: str) -> bool:
    return any(path == prefix.rstrip("/") or path.startswith(prefix) for prefix in _EXEMPT_PREFIXES)


def resolve_api_requirement(path: str, method: str) -> RouteRequirement | None:
    """Requirement for an ``/api/*`` request, or ``None`` if unregistered.

    ``None`` means fail closed: an unknown API prefix is denied rather than
    silently served, so forgetting to register a new router surfaces as a 403
    in testing instead of an open endpoint in production.
    """
    for prefix, modules in _API_RULES_SORTED:
        if _prefix_matches(path, prefix):
            level = AccessLevel.READONLY if method.upper() in _READ_METHODS else AccessLevel.ADMIN
            return RouteRequirement(modules, level)
    return None


def resolve_portal_requirement(path: str) -> RouteRequirement | None:
    """Requirement for a ``/portal/*`` HTML page, or ``None`` if unregistered."""
    exact = _PORTAL_EXACT.get(path)
    if exact is not None:
        return exact
    for prefix, requirement in _PORTAL_RULES_SORTED:
        if _prefix_matches(path, prefix):
            return requirement
    return None


# ══════════════════════════════════════════════════════════════════════
# Effective permissions
# ══════════════════════════════════════════════════════════════════════

#: Stable IDs for the seeded roles that carry the legacy global roles
#: forward.  Local accounts have no SSO groups, so they resolve through
#: their ``users.role`` column via this mapping.
BUILTIN_ROLE_IDS: dict[UserRole, str] = {
    UserRole.ADMIN: "builtin-administrator",
    UserRole.OPERATOR: "builtin-operator",
    UserRole.VIEWER: "builtin-viewer",
}


def all_admin() -> PermissionMap:
    return {module: AccessLevel.ADMIN for module in Module}


def _all_at(level: AccessLevel) -> PermissionMap:
    return {module: level for module in Module}


def builtin_role_definitions() -> list[AccessRole]:
    """The three seeded roles mirroring the pre-RBAC global roles.

    Operator previously meant "may trigger work but not change configuration".
    That maps to admin on the operational modules and readonly elsewhere,
    except the modules that only ever held secrets or destructive tooling.
    """
    operator: PermissionMap = {
        Module.DASHBOARD: AccessLevel.ADMIN,
        Module.RUNS: AccessLevel.ADMIN,
        Module.JOBS: AccessLevel.ADMIN,
        Module.DATACENTERS: AccessLevel.ADMIN,
        Module.PROBES: AccessLevel.ADMIN,
        Module.GRID: AccessLevel.ADMIN,
        Module.CHECKS: AccessLevel.READONLY,
        Module.SECRETS: AccessLevel.NONE,
        Module.CONFIG: AccessLevel.READONLY,
        Module.BACKUP: AccessLevel.NONE,
        Module.SECURITY: AccessLevel.NONE,
    }
    viewer: PermissionMap = {
        Module.DASHBOARD: AccessLevel.READONLY,
        Module.RUNS: AccessLevel.READONLY,
        Module.JOBS: AccessLevel.NONE,
        Module.DATACENTERS: AccessLevel.READONLY,
        Module.PROBES: AccessLevel.READONLY,
        Module.GRID: AccessLevel.READONLY,
        Module.CHECKS: AccessLevel.READONLY,
        Module.SECRETS: AccessLevel.NONE,
        Module.CONFIG: AccessLevel.NONE,
        Module.BACKUP: AccessLevel.NONE,
        Module.SECURITY: AccessLevel.NONE,
    }
    return [
        AccessRole(
            role_id=BUILTIN_ROLE_IDS[UserRole.ADMIN],
            name="Administrator",
            description="Full access to every module.",
            permissions=all_admin(),
            builtin=True,
        ),
        AccessRole(
            role_id=BUILTIN_ROLE_IDS[UserRole.OPERATOR],
            name="Operator",
            description="Run jobs and manage infrastructure; no secrets, backup or security access.",
            permissions=operator,
            builtin=True,
        ),
        AccessRole(
            role_id=BUILTIN_ROLE_IDS[UserRole.VIEWER],
            name="Viewer",
            description="Read-only access to monitoring and infrastructure pages.",
            permissions=viewer,
            builtin=True,
        ),
    ]


def effective_permissions(
    user: UserRecord | None,
    roles: list[AccessRole],
    *,
    login_required: bool = True,
) -> PermissionMap:
    """Resolve the module → level map for *user*.

    Resolution order:

    1. No user at all with ``login_required=False`` — the deployment is open,
       so grant readonly everywhere.  This reproduces the synthetic anonymous
       viewer the app used before RBAC existed.
    2. Inactive user — nothing.
    3. Local account with the legacy ``admin`` role — everything.  This is the
       break-glass path: if the IdP is down or the group mapping is wrong,
       this account is the only way back in, so it must not depend on the
       role table.
    4. SSO account — union, highest level per module, of every role whose
       ``sso_groups`` intersects the user's groups and every role granted to
       all SSO users.
    5. Local non-admin account — the seeded builtin role for its legacy role.
    """
    if user is None:
        return _all_at(AccessLevel.READONLY) if not login_required else _all_at(AccessLevel.NONE)

    if not user.active:
        return _all_at(AccessLevel.NONE)

    if user.auth_source == AuthSource.LOCAL and user.role == UserRole.ADMIN:
        return all_admin()

    resolved: PermissionMap = _all_at(AccessLevel.NONE)
    for role in _matched_roles(user, roles):
        for module in Module:
            candidate = role.level_for(module)
            if candidate.rank > resolved[module].rank:
                resolved[module] = candidate
    return resolved


def _matched_roles(user: UserRecord, roles: list[AccessRole]) -> list[AccessRole]:
    """Steps 4 and 5 of :func:`effective_permissions`."""
    if user.auth_source == AuthSource.SSO:
        groups = {g.strip().casefold() for g in user.sso_groups if g.strip()}
        return [
            role
            for role in roles
            if role.all_sso_users or groups & {g.strip().casefold() for g in role.sso_groups if g.strip()}
        ]
    wanted = BUILTIN_ROLE_IDS.get(user.role)
    return [role for role in roles if role.role_id == wanted]


def role_names(user: UserRecord, roles: list[AccessRole]) -> list[str]:
    """The names of the roles *user*'s permissions come from."""
    if user.auth_source == AuthSource.LOCAL and user.role == UserRole.ADMIN:
        return ["Administrator (break-glass local account)"]
    return [role.name for role in _matched_roles(user, roles)]


def satisfies(permissions: PermissionMap, requirement: RouteRequirement) -> bool:
    """True when *permissions* meets *requirement* on at least one module."""
    return any(permissions.get(module, AccessLevel.NONE).covers(requirement.level) for module in requirement.modules)


#: Landing page per module, used when the user cannot see the dashboard.
_MODULE_LANDING: dict[Module, str] = {
    Module.DASHBOARD: "/portal/",
    Module.RUNS: "/portal/runs",
    Module.JOBS: "/portal/job-console",
    Module.DATACENTERS: "/portal/dcs",
    Module.PROBES: "/portal/probes",
    Module.GRID: "/portal/grid",
    Module.CHECKS: "/portal/check-results",
    Module.SECRETS: "/portal/admin/secrets",
    Module.CONFIG: "/portal/admin/config",
    Module.BACKUP: "/portal/admin/backup",
    Module.SECURITY: "/portal/admin",
}


def landing_path(permissions: PermissionMap) -> str | None:
    """First page the user may open, or ``None`` when nothing is permitted.

    Without this a user who has, say, only ``probes`` would land on the
    dashboard and see an empty shell with no hint of where to go.
    """
    for module, path in _MODULE_LANDING.items():
        if permissions.get(module, AccessLevel.NONE) != AccessLevel.NONE:
            return path
    return None
