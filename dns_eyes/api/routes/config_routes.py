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


class ConfigFileSaveRequest(BaseModel):
    content: str


def _make_router(get_store, get_token, *, dc_source: DCSourceService | None = None, app_cfg=None):  # noqa: ARG001
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/config", tags=["config"])
    _get_store = get_store

    def _resolve_config_paths() -> dict[str, Path]:
        from dns_eyes.config.loader import (
            find_config,
            resolve_ssh_profiles_path,
            resolve_verify_yaml_path,
        )

        dns_eyes_cfg = find_config() or Path("dns-eyes.yaml")
        if app_cfg is not None:
            verify_path = Path(app_cfg.verification.config)
            ssh_path = Path(app_cfg.verification.ssh_profiles)
        else:
            verify_path = resolve_verify_yaml_path()
            ssh_path = resolve_ssh_profiles_path()
        return {
            "dns-eyes.yaml": dns_eyes_cfg,
            "verify.yaml": verify_path,
            "ssh_profiles.yaml": ssh_path,
        }

    @router.get(
        "",
        response_model=list[ConfigFileResponse],
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def list_configs():
        paths = _resolve_config_paths()
        result = []
        for name, p in paths.items():
            exists = p.is_file()
            content = ""
            if exists:
                content = p.read_text(encoding="utf-8")
            result.append(
                ConfigFileResponse(
                    name=name,
                    path=str(p),
                    content=content,
                    exists=exists,
                )
            )
        return result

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
            "# Copy/merge the relevant sections into your verify.yaml\n"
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
        p = paths[name]
        exists = p.is_file()
        content = p.read_text(encoding="utf-8") if exists else ""
        return ConfigFileResponse(name=name, path=str(p), content=content, exists=exists)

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

        p = paths[name]
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body.content, encoding="utf-8")
        except OSError as exc:
            # The common cause in production is a read-only bind mount: secret
            # files like ssh_profiles.yaml are mounted ``:ro`` on purpose, so
            # the container process genuinely cannot write them.  Surface that
            # plainly instead of a bare 500 the UI can only show as
            # "Save failed".
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Cannot write {name} at {p}: {exc.strerror or exc}. "
                    "This file is likely mounted read-only in the container "
                    "(secret configs such as ssh_profiles.yaml are bind-mounted "
                    "':ro'). Edit it on the host — e.g. "
                    "deploy/secrets/config/ssh_profiles.yaml — and redeploy; "
                    "the health monitor hot-reloads it on the next check."
                ),
            ) from exc
        return ConfigFileResponse(name=name, path=str(p), content=body.content, exists=True)

    @router.post(
        "/reseed",
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def reseed(dry_run: bool = False):
        """Reconcile store from config files (verify.yaml as source of truth)."""
        from dns_eyes.config.portal_seed import reconcile_from_source

        paths = _resolve_config_paths()
        verify_path = paths.get("verify.yaml")
        ssh_path = paths.get("ssh_profiles.yaml")
        store = _get_store()

        if not verify_path or not verify_path.is_file():
            raise HTTPException(status_code=400, detail="verify.yaml not found")

        snapshot = await asyncio.to_thread(source_snapshot_or_502, dc_source, 0)
        result = reconcile_from_source(
            store,
            verify_path,
            ssh_path or Path("ssh_profiles.yaml"),
            source=snapshot,
            quiet=False,
            dry_run=dry_run,
        )
        detail = "Reconcile dry-run complete" if dry_run else "Reconcile complete"
        return {"detail": detail, "counts": result}

    return router
