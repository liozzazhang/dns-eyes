"""``dns-eyes profiles`` — manage SSH probe profiles.

The *SSH profiles* file (``ssh_profiles.yaml``) defines probe hosts
organized by region and DC, along with connection parameters.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import typer
import yaml

from dns_eyes.config.loader import resolve_ssh_profiles_path

app = typer.Typer(
    help="Manage SSH probe profiles.",
    no_args_is_help=True,
)


def _load_profiles(path: Path | None = None) -> tuple[Path, dict[str, Any]]:
    """Resolve and load the SSH profiles YAML."""
    if path is None:
        path = resolve_ssh_profiles_path()
    path = Path(path)
    if not path.is_file():
        typer.echo(f"Error: profiles file not found: {path}", err=True)
        raise typer.Exit(1)
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        typer.echo(f"Error: invalid profiles structure in {path}", err=True)
        raise typer.Exit(1)
    return path, data


@app.command("show")
def show_profiles(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to SSH profiles YAML"),
    section: str | None = typer.Option(
        None, "--section", "-s", help="Show only this section (e.g. 'probe', 'infoblox')"
    ),
) -> None:
    """Display SSH profiles configuration."""
    path, data = _load_profiles(config)
    typer.echo(f"Profiles: {path}\n")

    if section:
        sec = data.get(section)
        if sec is None:
            typer.echo(f"Section '{section}' not found. Available: {', '.join(data.keys())}", err=True)
            raise typer.Exit(1)
        typer.echo(yaml.dump({section: sec}, default_flow_style=False, allow_unicode=True))
        return

    typer.echo(f"Sections: {', '.join(data.keys())}")
    for sec_name, sec_data in data.items():
        if not isinstance(sec_data, dict):
            continue
        typer.echo(f"\n[{sec_name}]")
        user = sec_data.get("user", "")
        if user:
            typer.echo(f"  Default user: {user}")
        regions = sec_data.get("regions", {})
        if isinstance(regions, dict):
            total_hosts = 0
            for dc_map in regions.values():
                if isinstance(dc_map, dict):
                    for hosts in dc_map.values():
                        if isinstance(hosts, list):
                            total_hosts += len(hosts)
            typer.echo(f"  Regions: {', '.join(regions.keys())} ({total_hosts} hosts total)")


@app.command("probes")
def list_probes(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to SSH profiles YAML"),
) -> None:
    """List all probe hosts by region and DC."""
    path, data = _load_profiles(config)
    probe = data.get("probe", {})
    if not isinstance(probe, dict):
        typer.echo("No 'probe' section found in profiles.", err=True)
        raise typer.Exit(1)

    default_user = probe.get("user", "")
    regions = probe.get("regions", {})

    typer.echo(f"Profiles: {path}")
    typer.echo(f"Default user: {default_user}\n")
    typer.echo(f"{'Region':<10} {'DC':<12} {'Hostname':<40} {'User'}")
    typer.echo("-" * 80)

    for region_name, dc_map in regions.items():
        if not isinstance(dc_map, dict):
            continue
        for dc_name, hosts in dc_map.items():
            if not isinstance(hosts, list):
                continue
            for entry in hosts:
                if isinstance(entry, str):
                    hostname = entry
                    user = default_user
                elif isinstance(entry, dict):
                    hostname = str(entry.get("host", ""))
                    user = str(entry.get("user", default_user))
                else:
                    continue
                typer.echo(f"{region_name:<10} {dc_name:<12} {hostname:<40} {user}")
