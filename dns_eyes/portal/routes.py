"""Portal page routes — serves Jinja2 templates for the web UI.

All API data is fetched client-side via JavaScript (Alpine.js + fetch).
These routes only serve the HTML shell pages.
"""

from __future__ import annotations

import time
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

_HERE = Path(__file__).resolve().parent
_TEMPLATES = _HERE / "templates"

templates = Jinja2Templates(directory=str(_TEMPLATES))

router = APIRouter(prefix="/portal", tags=["portal"])

_login_required: bool = True
_ASSET_VERSION = str(int(time.time()))


def set_login_required(value: bool) -> None:
    """Called from app factory to propagate the auth config."""
    global _login_required  # noqa: PLW0603
    _login_required = value


def _ctx(extra: dict | None = None) -> dict:
    """Base context dict injected into every template."""
    ctx: dict = {"login_required": _login_required, "v": _ASSET_VERSION}
    if extra:
        ctx.update(extra)
    return ctx


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(request=request, name="login.html", context=_ctx())


@router.get("/", response_class=HTMLResponse)
async def overview_page(request: Request):
    return templates.TemplateResponse(request=request, name="overview.html", context=_ctx({"active_page": "overview"}))


@router.get("/runs", response_class=HTMLResponse)
async def runs_page(request: Request):
    return templates.TemplateResponse(request=request, name="runs.html", context=_ctx({"active_page": "runs"}))


@router.get("/run/{run_id}", response_class=HTMLResponse)
async def run_detail_page(request: Request, run_id: str):
    return templates.TemplateResponse(
        request=request,
        name="run_detail.html",
        context=_ctx({"active_page": "runs", "run_id": run_id}),
    )


@router.get("/dcs", response_class=HTMLResponse)
async def dcs_page(request: Request):
    return templates.TemplateResponse(request=request, name="dcs.html", context=_ctx({"active_page": "dcs"}))


@router.get("/dc/{dc_name}", response_class=HTMLResponse)
async def dc_detail_page(request: Request, dc_name: str):
    return templates.TemplateResponse(
        request=request,
        name="dc_detail.html",
        context=_ctx({"active_page": "dcs", "dc_name": dc_name}),
    )


@router.get("/insights", response_class=HTMLResponse)
async def insights_page(request: Request):
    return templates.TemplateResponse(request=request, name="insights.html", context=_ctx({"active_page": "insights"}))


@router.get("/probes", response_class=HTMLResponse)
async def probes_page(request: Request):
    return templates.TemplateResponse(request=request, name="probes.html", context=_ctx({"active_page": "probes"}))


@router.get("/grid", response_class=HTMLResponse)
async def grid_page(request: Request):
    return templates.TemplateResponse(request=request, name="grid.html", context=_ctx({"active_page": "grid"}))


@router.get("/grid/members", response_class=HTMLResponse)
async def grid_members_page(request: Request):
    return templates.TemplateResponse(request=request, name="grid_members.html", context=_ctx({"active_page": "grid"}))


@router.get("/grid/hardware", response_class=HTMLResponse)
async def grid_hardware_page(request: Request):
    return templates.TemplateResponse(request=request, name="grid_hardware.html", context=_ctx({"active_page": "grid"}))


@router.get("/grid/licenses", response_class=HTMLResponse)
async def grid_licenses_page(request: Request):
    return templates.TemplateResponse(request=request, name="grid_licenses.html", context=_ctx({"active_page": "grid"}))


@router.get("/grid/nsgroups", response_class=HTMLResponse)
async def grid_nsgroups_page(request: Request):
    return templates.TemplateResponse(request=request, name="grid_nsgroups.html", context=_ctx({"active_page": "grid"}))


@router.get("/grid/zones", response_class=HTMLResponse)
async def grid_zones_page(request: Request):
    return templates.TemplateResponse(request=request, name="grid_zones.html", context=_ctx({"active_page": "grid"}))


@router.get("/checks", response_class=HTMLResponse)
async def checks_page(request: Request):
    return templates.TemplateResponse(request=request, name="checks.html", context=_ctx({"active_page": "checks"}))


@router.get("/check-results", response_class=HTMLResponse)
async def check_results_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="check_results.html",
        context=_ctx({"active_page": "check_results"}),
    )


@router.get("/report/{filename}", response_class=HTMLResponse)
async def report_viewer_page(request: Request, filename: str):
    return templates.TemplateResponse(
        request=request,
        name="report_viewer.html",
        context=_ctx({"active_page": "runs", "report_filename": filename}),
    )


@router.get("/job-console", response_class=HTMLResponse)
async def job_console_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="verify_console.html",
        context=_ctx({"active_page": "job_console"}),
    )


@router.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request):
    return templates.TemplateResponse(request=request, name="admin.html", context=_ctx({"active_page": "admin"}))


@router.get("/admin/dcs", response_class=HTMLResponse)
async def admin_dcs_page(request: Request):
    return templates.TemplateResponse(
        request=request, name="admin_dcs.html", context=_ctx({"active_page": "admin_dcs"})
    )


@router.get("/admin/check-policy", response_class=HTMLResponse)
async def admin_check_policy_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="admin_check_policy.html",
        context=_ctx({"active_page": "admin_check_policy"}),
    )


@router.get("/admin/check-policy/{dc_name}", response_class=HTMLResponse)
async def admin_check_policy_detail_page(request: Request, dc_name: str):
    return templates.TemplateResponse(
        request=request,
        name="admin_dc_detail.html",
        context=_ctx({"active_page": "admin_check_policy", "dc_name": dc_name}),
    )


@router.get("/admin/dc/{dc_name}")
async def admin_dc_detail_moved(dc_name: str):
    """Old address of the Check Policy page, still in bookmarks and links.

    Temporary on purpose: browsers keep a 301 for good, and it would outlive
    a rollback of the rename.
    """
    return RedirectResponse(
        f"/portal/admin/check-policy/{quote(dc_name, safe='')}",
        status_code=307,
    )


@router.get("/admin/config", response_class=HTMLResponse)
async def admin_config_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="admin_config.html",
        context=_ctx({"active_page": "admin_config"}),
    )


@router.get("/admin/backup", response_class=HTMLResponse)
async def admin_backup_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="admin_backup.html",
        context=_ctx({"active_page": "admin_backup"}),
    )


@router.get("/admin/secrets", response_class=HTMLResponse)
async def admin_secrets_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="admin_secrets.html",
        context=_ctx({"active_page": "admin_secrets"}),
    )


@router.get("/probe-console", response_class=HTMLResponse)
async def probe_console_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="probe_console.html",
        context=_ctx({"active_page": "probe_console"}),
    )


@router.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request):
    return templates.TemplateResponse(request=request, name="profile.html", context=_ctx({"active_page": "profile"}))


@router.get("/api-docs", response_class=HTMLResponse)
async def api_docs_page(request: Request):
    return templates.TemplateResponse(request=request, name="api_docs.html", context=_ctx({"active_page": "api_docs"}))


@router.get("/denied", response_class=HTMLResponse)
async def denied_page(request: Request, module: str = "", level: str = ""):
    """Where a navigation blocked by PermissionMiddleware lands.

    Exempt from the permission check itself (see ``_EXEMPT_PREFIXES`` in
    :mod:`dns_eyes.api.rbac`), otherwise the redirect would loop.
    """
    return templates.TemplateResponse(
        request=request,
        name="denied.html",
        context=_ctx({"denied_module": module, "denied_level": level}),
    )
