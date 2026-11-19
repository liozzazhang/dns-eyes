"""``dns-eyes dc`` — data-center configuration management.

Subcommands:
  list       — list configured DCs (from store)
  show       — display a DC's full config
  import     — import a single DC from verify.yaml (or compute.yaml) into the store
  import-all — import ALL DCs from verify.yaml into the store
  enable     — enable a DC for checks
  disable    — disable a DC (excluded from scheduled checks)
  delete     — remove a DC config from the store
"""

from __future__ import annotations

from datetime import UTC
from pathlib import Path

import typer

from dns_eyes.config.models import DCConfigRecord

app = typer.Typer(help="Data-center configuration: list, import, show, enable/disable.")

_DB_HELP = "SQLite database path (default: ./dns_eyes.db)."


def _open_store(db: Path | None = None):  # noqa: ANN201
    from dns_eyes.store.sqlite import SQLiteStore

    return SQLiteStore(db)


def _merge_into_existing(existing: DCConfigRecord, rec: DCConfigRecord) -> DCConfigRecord:
    """Preserve identity and user-set fields when overwriting an existing DC."""
    rec.dc_id = existing.dc_id
    rec.created_at = existing.created_at
    if existing.region and not rec.region:
        rec.region = existing.region
    rec.enabled = existing.enabled
    rec.probes = rec.probes or existing.probes
    return rec


@app.command("list")
def list_dcs(
    all_dcs: bool = typer.Option(False, "--all", help="Include disabled DCs."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """List data-center configs stored in the database."""
    with _open_store(db) as store:
        dcs = store.dcs.list_dcs(enabled_only=not all_dcs)

    if not dcs:
        typer.echo("No DC configs found. Import with: dns-eyes dc import <dc>")
        raise typer.Exit()

    typer.echo(f"{'Name':<14} {'Region':<10} {'Roles':<20} {'Instances':>10} {'Enabled':>8}")
    typer.echo("─" * 66)
    for dc in dcs:
        roles = ", ".join(sorted(dc.roles.keys())) or "(none)"
        n_inst = sum(len(r.instances) for r in dc.roles.values())
        enabled = "yes" if dc.enabled else "no"
        typer.echo(f"{dc.dc_name:<14} {dc.region:<10} {roles:<20} {n_inst:>10} {enabled:>8}")


@app.command("show")
def show(
    dc_name: str = typer.Argument(help="DC name."),
    as_json: bool = typer.Option(False, "--json", help="Output raw JSON."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Display the full configuration for a DC."""
    with _open_store(db) as store:
        dc = store.dcs.get_dc(dc_name)

    if dc is None:
        typer.echo(f"DC {dc_name!r} not found.", err=True)
        raise typer.Exit(1)

    if as_json:
        typer.echo(dc.model_dump_json(indent=2))
        raise typer.Exit()

    typer.echo(f"DC:      {dc.dc_name}")
    typer.echo(f"ID:      {dc.dc_id}")
    typer.echo(f"Region:  {dc.region or '(none)'}")
    typer.echo(f"Enabled: {'yes' if dc.enabled else 'no'}")
    typer.echo(f"Probes:  {', '.join(dc.probes) or '(none)'}")
    typer.echo(f"Created: {dc.created_at.strftime('%Y-%m-%d %H:%M UTC')}")
    typer.echo(f"Updated: {dc.updated_at.strftime('%Y-%m-%d %H:%M UTC')}")
    typer.echo()

    for role_name, role in sorted(dc.roles.items()):
        typer.echo(f"  Role: {role_name}")
        typer.echo(f"    Anycast VIPs: {', '.join(role.anycast_vips) or '(none)'}")
        typer.echo(f"    Checks:       {', '.join(role.checks) or '(default)'}")
        for inst in role.instances:
            typer.echo(f"    - {inst.hostname:<30} {inst.management_ip}")


@app.command("import")
def import_dc(
    dc_name: str = typer.Argument(help="DC name (e.g. dfw14)."),
    verify_config: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to verify.yaml (env: VERIFICATION_VERIFY_CONFIG).",
    ),
    dc_root: Path | None = typer.Option(
        None,
        "--dc-root",
        help="Path to dc/ directory for loading compute.yaml instances.",
    ),
    compute_yaml: Path | None = typer.Option(
        None,
        "--compute",
        help="Legacy: import from a standalone compute.yaml instead of verify.yaml.",
    ),
    region: str | None = typer.Option(None, help="Region label override."),
    skip_existing: bool = typer.Option(
        True,
        "--skip-existing/--overwrite",
        help="Skip if DC already exists (default) or overwrite.",
    ),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Import a single DC into the store.

    By default reads the DC definition from verify.yaml (same source as
    import-all).  Use --compute <file> to import from a standalone
    compute.yaml instead.
    """
    from dns_eyes.config.dc_seed import (
        _build_dc_record,
        _extract_named_templates,
        _resolve_repo_root,
        load_verify_yaml,
    )

    if compute_yaml is not None:
        _import_from_compute(dc_name, compute_yaml, region=region, db=db)
        return

    verify_path = _resolve_verify_yaml(verify_config)
    if not verify_path.is_file():
        typer.echo(f"verify.yaml not found: {verify_path}", err=True)
        raise typer.Exit(1)

    raw = load_verify_yaml(verify_path)
    defaults = raw.get("defaults", {})
    named_templates = _extract_named_templates(raw, defaults)
    dcs_section = raw.get("dcs", {})
    if not isinstance(dcs_section, dict):
        typer.echo("No DCs section in verify.yaml", err=True)
        raise typer.Exit(1)

    dc_data = dcs_section.get(dc_name) or dcs_section.get(dc_name.lower())
    if dc_data is None:
        typer.echo(
            f"DC {dc_name!r} not found in {verify_path.name}. Available: {', '.join(sorted(dcs_section.keys()))}",
            err=True,
        )
        raise typer.Exit(1)

    repo_root = _resolve_repo_root(dc_root, defaults)
    rec = _build_dc_record(
        dc_name,
        dc_data,
        defaults,
        repo_root=repo_root,
        named_templates=named_templates,
    )
    if region:
        rec.region = region

    with _open_store(db) as store:
        existing = store.dcs.get_dc(dc_name)
        if existing and skip_existing:
            typer.echo(f"DC {dc_name!r} already exists (use --overwrite to replace)")
            raise typer.Exit()

        if existing:
            rec = _merge_into_existing(existing, rec)
        store.dcs.save_dc(rec)

        from dns_eyes.config.portal_seed import enrich_dc_regions

        enrich_dc_regions(store)

    n_roles = len(rec.roles)
    n_inst = sum(len(r.instances) for r in rec.roles.values())
    action = "Updated" if existing else "Imported"
    typer.echo(f"{action} DC {dc_name!r}: {n_roles} role(s), {n_inst} instance(s)")


def _import_from_compute(
    dc_name: str,
    compute_yaml: Path,
    *,
    region: str | None = None,
    db: Path | None = None,
) -> None:
    """Legacy path: import a DC from a standalone compute.yaml file."""
    import yaml as _yaml

    if not compute_yaml.is_file():
        typer.echo(f"File not found: {compute_yaml}", err=True)
        raise typer.Exit(1)

    raw = _yaml.safe_load(compute_yaml.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        typer.echo(f"Invalid YAML structure in {compute_yaml}", err=True)
        raise typer.Exit(1)

    kwargs: dict[str, str] = {}
    if region:
        kwargs["region"] = region

    new_dc = DCConfigRecord.from_compute_yaml(dc_name, raw, **kwargs)

    with _open_store(db) as store:
        existing = store.dcs.get_dc(dc_name)
        if existing:
            from datetime import datetime

            if region:
                existing.region = region
            for role_name, role_cfg in new_dc.roles.items():
                if role_name in existing.roles:
                    existing.roles[role_name].instances = role_cfg.instances
                    if role_cfg.anycast_vips:
                        existing.roles[role_name].anycast_vips = role_cfg.anycast_vips
                else:
                    existing.roles[role_name] = role_cfg
            if new_dc.probes:
                existing.probes = new_dc.probes
            existing.updated_at = datetime.now(UTC)
            store.dcs.save_dc(existing)
            dc = existing
        else:
            store.dcs.save_dc(new_dc)
            dc = new_dc

        from dns_eyes.config.portal_seed import enrich_dc_regions

        enrich_dc_regions(store)

    n_roles = len(dc.roles)
    n_inst = sum(len(r.instances) for r in dc.roles.values())
    typer.echo(f"Imported DC {dc_name!r}: {n_roles} role(s), {n_inst} instance(s)")


@app.command("import-all")
def import_all(
    verify_config: Path = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to verify.yaml (env: VERIFICATION_VERIFY_CONFIG).",
    ),
    dc_root: Path | None = typer.Option(
        None,
        "--dc-root",
        help="Path to dc/ directory for loading compute.yaml instances.",
    ),
    skip_existing: bool = typer.Option(
        True,
        "--skip-existing/--overwrite",
        help="Skip DCs already in the store (default) or overwrite them.",
    ),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Import ALL DCs from verify.yaml into the store.

    Instances are loaded from dc/<dc>/compute.yaml (resolved via --dc-root or
    defaults.dc_root in verify.yaml) and merged with any instance_overrides.
    """
    from dns_eyes.config.dc_seed import (
        _build_dc_record,
        _extract_named_templates,
        _resolve_repo_root,
        load_verify_yaml,
    )

    verify_path = _resolve_verify_yaml(verify_config)
    if not verify_path.is_file():
        typer.echo(f"verify.yaml not found: {verify_path}", err=True)
        raise typer.Exit(1)

    raw = load_verify_yaml(verify_path)
    defaults = raw.get("defaults", {})
    named_templates = _extract_named_templates(raw, defaults)
    dcs_section = raw.get("dcs", {})
    if not isinstance(dcs_section, dict) or not dcs_section:
        typer.echo("No DCs found in verify.yaml", err=True)
        raise typer.Exit(1)

    repo_root = _resolve_repo_root(dc_root, defaults)

    imported = 0
    skipped = 0
    with _open_store(db) as store:
        for dc_name, dc_data in dcs_section.items():
            existing = store.dcs.get_dc(dc_name)
            if existing and skip_existing:
                skipped += 1
                continue

            rec = _build_dc_record(
                dc_name,
                dc_data,
                defaults,
                repo_root=repo_root,
                named_templates=named_templates,
            )
            if existing:
                rec = _merge_into_existing(existing, rec)
            store.dcs.save_dc(rec)
            imported += 1

        from dns_eyes.config.portal_seed import enrich_dc_regions

        enrich_dc_regions(store)

    typer.echo(f"Imported {imported} DC(s) from {verify_path.name}")
    if skipped:
        typer.echo(f"Skipped {skipped} existing DC(s) (use --overwrite to replace)")


def _resolve_verify_yaml(explicit: Path | None) -> Path:
    """Return the effective verify.yaml: CLI option → env → hardcoded default."""
    from dns_eyes.config.loader import resolve_verify_yaml_path

    return resolve_verify_yaml_path(explicit)


@app.command("enable")
def enable(
    dc_name: str = typer.Argument(help="DC name to enable."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Enable a DC for scheduled checks."""
    _set_enabled(dc_name, True, db)


@app.command("disable")
def disable(
    dc_name: str = typer.Argument(help="DC name to disable."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Disable a DC (excluded from scheduled checks)."""
    _set_enabled(dc_name, False, db)


def _set_enabled(dc_name: str, enabled: bool, db: Path | None) -> None:
    from datetime import datetime

    with _open_store(db) as store:
        dc = store.dcs.get_dc(dc_name)
        if dc is None:
            typer.echo(f"DC {dc_name!r} not found.", err=True)
            raise typer.Exit(1)
        dc.enabled = enabled
        dc.updated_at = datetime.now(UTC)
        store.dcs.save_dc(dc)

    state = "enabled" if enabled else "disabled"
    typer.echo(f"DC {dc_name!r} is now {state}.")


@app.command("delete")
def delete(
    dc_name: str = typer.Argument(help="DC name to delete."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Remove a DC config from the store."""
    if not yes:
        typer.confirm(f"Delete DC {dc_name!r} from store?", abort=True)

    with _open_store(db) as store:
        deleted = store.dcs.delete_dc(dc_name)

    if deleted:
        typer.echo(f"DC {dc_name!r} deleted.")
    else:
        typer.echo(f"DC {dc_name!r} not found.", err=True)
        raise typer.Exit(1)
