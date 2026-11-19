"""``/api/config`` — read/write configuration files (admin only)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from dns_eyes.api.auth import require_role
from dns_eyes.api.routes.dc_source_routes import source_snapshot_or_502
from dns_eyes.config.dc_source import DCSourceService
from dns_eyes.config.models import UserRole


class ConfigFileResponse(BaseModel):
    name: str
    path: str
    content: str
    exists: bool
    title: str = ""
    description: str = ""
    note: str = ""


_FILE_INFO: dict[str, tuple[str, str]] = {
    "dns-eyes.yaml": (
        "Server settings",
        "Port, TLS, login and SSO, Infoblox Grid WAPI. The infoblox section applies on save; the rest after a restart.",
    ),
    "datacenters.yaml": (
        "Data centers & check template",
        "Import source for DCs and the default check template. After a DC is imported, edit it "
        "under Admin → DC Sites; changes here apply only on import (Add DC / Reseed).",
    ),
    "ssh.yaml": (
        "SSH access",
        "How dns-eyes logs in to probes, Infoblox members and the Grid Master. Passwords are "
        "referenced from Admin → Secrets. Read on every run.",
    ),
}


class ConfigFileSaveRequest(BaseModel):
    content: str


def _make_router(get_store, get_token, *, dc_source: DCSourceService | None = None, app_cfg=None):  # noqa: ARG001
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/config", tags=["config"])
    _get_store = get_store

    def _cfg():
        from dns_eyes.config.loader import load_config

        return app_cfg if app_cfg is not None else load_config()

    def _read(name: str, p: Path) -> ConfigFileResponse:
        from dns_eyes.config.bootstrap import starter_content

        exists = p.is_file()
        content = p.read_text(encoding="utf-8") if exists else starter_content(name, _cfg())
        title, description = _FILE_INFO.get(name, ("", ""))
        return ConfigFileResponse(
            name=name, path=str(p), content=content, exists=exists, title=title, description=description
        )

    def _resolve_config_paths() -> dict[str, Path]:
        cfg = _cfg()
        return {
            "dns-eyes.yaml": cfg.source_path,
            "datacenters.yaml": Path(cfg.verification.config),
            "ssh.yaml": Path(cfg.verification.ssh_profiles),
        }

    def _apply_live(content: str) -> str:
        """Validate a new dns-eyes.yaml and apply what can change without a restart."""
        import yaml
        from pydantic import ValidationError

        from dns_eyes.config.loader import DnsEyesConfig

        try:
            new_cfg = DnsEyesConfig.model_validate(yaml.safe_load(content) or {})
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid dns-eyes.yaml: {exc}") from exc
        if app_cfg is None:
            return "Restart dns-eyes to apply."
        app_cfg.infoblox = new_cfg.infoblox
        return "Infoblox settings applied. Other sections take effect after a restart."

    @router.get(
        "",
        response_model=list[ConfigFileResponse],
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def list_configs():
        return [_read(name, p) for name, p in _resolve_config_paths().items()]

    # NOTE: /db-export MUST be registered before /{name} so the static path
    # wins over the wildcard in Starlette's first-match routing.
    @router.get(
        "/db-export",
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def db_export():
        """Export the current DB state (check templates) as YAML."""
        import yaml

        store = get_store()
        templates = store.check_templates.list_templates() if hasattr(store, "check_templates") else []

        def _role_to_dict(role) -> dict:
            d: dict = {}
            features = getattr(role, "features", None) or (role.get("features") if isinstance(role, dict) else None)
            anycast = getattr(role, "anycast", None) or (role.get("anycast") if isinstance(role, dict) else None)
            options = getattr(role, "options", None) or (role.get("options") if isinstance(role, dict) else None)
            if features:
                d["features"] = list(features)
            if anycast:
                d["anycast_vips"] = list(anycast)
            if options:
                d["options"] = dict(options)
            return d

        def _tpl_to_dict_safe(tpl) -> dict:
            d: dict = {}
            base_ids = getattr(tpl, "base_template_ids", None)
            if base_ids:
                d["base_templates"] = list(base_ids)
            roles = getattr(tpl, "roles", None)
            if roles:
                d["roles"] = {rn: _role_to_dict(r) for rn, r in roles.items()}
            ro = getattr(tpl, "role_overrides", None)
            if ro:
                d["role_overrides"] = {rn: _role_to_dict(r) for rn, r in ro.items()}
            settings = getattr(tpl, "settings", None)
            if settings:
                d["settings"] = dict(settings)
            return d

        templates_dict: dict = {}
        for tpl in sorted(templates, key=lambda t: t.name):
            templates_dict[tpl.name] = _tpl_to_dict_safe(tpl)

        content = yaml.dump(
            {"templates": templates_dict},
            default_flow_style=False,
            allow_unicode=True,
            sort_keys=False,
            width=120,
        )
        header = (
            "# Check Templates — exported from dns-eyes portal DB\n"
            "# Copy/merge the relevant sections into your datacenters.yaml\n"
            "#\n"
        )
        return {"content": header + content, "count": len(templates_dict)}

    @router.get(
        "/{name}",
        response_model=ConfigFileResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def get_config(name: str):
        paths = _resolve_config_paths()
        if name not in paths:
            raise HTTPException(status_code=404, detail=f"Unknown config: {name}")
        return _read(name, paths[name])

    @router.put(
        "/{name}",
        response_model=ConfigFileResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def save_config(name: str, body: ConfigFileSaveRequest):
        paths = _resolve_config_paths()
        if name not in paths:
            raise HTTPException(status_code=404, detail=f"Unknown config: {name}")

        import yaml

        try:
            yaml.safe_load(body.content)
        except yaml.YAMLError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid YAML: {exc}") from exc

        note = ""
        if name == "dns-eyes.yaml":
            note = _apply_live(body.content)

        p = paths[name]
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body.content, encoding="utf-8")
        except OSError as exc:
            # The common cause in production is a read-only bind mount: secret
            # files like ssh.yaml are mounted ``:ro`` on purpose, so
            # the container process genuinely cannot write them.  Surface that
            # plainly instead of a bare 500 the UI can only show as
            # "Save failed".
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Cannot write {name} at {p}: {exc.strerror or exc}. "
                    "It is probably bind-mounted read-only; edit it on the host instead."
                ),
            ) from exc
        return ConfigFileResponse(name=name, path=str(p), content=body.content, exists=True, note=note)

    @router.post(
        "/reseed",
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def reseed(dry_run: bool = False):
        """Reconcile store from config files (datacenters.yaml as source of truth)."""
        from dns_eyes.config.portal_seed import reconcile_from_source

        paths = _resolve_config_paths()
        verify_path = paths["datacenters.yaml"]
        ssh_path = paths["ssh.yaml"]
        store = _get_store()

        if not verify_path.is_file():
            raise HTTPException(status_code=400, detail=f"{verify_path} not found")

        snapshot = await asyncio.to_thread(source_snapshot_or_502, dc_source, 0)
        result = reconcile_from_source(
            store,
            verify_path,
            ssh_path,
            source=snapshot,
            quiet=False,
            dry_run=dry_run,
        )
        detail = "Reconcile dry-run complete" if dry_run else "Reconcile complete"
        return {"detail": detail, "counts": result}

    return router
