"""``dns-eyes matrix`` — manage the DNS check matrix configuration.

The *check matrix* (historically called ``verify.yaml``) defines:

* **defaults** — shared role definitions (features, anycast, options)
* **dcs** — per-DC role overrides

Subcommands allow viewing, validating, and inspecting the matrix without
editing the YAML directly.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import typer
import yaml

from dns_eyes.config.loader import resolve_verify_yaml_path

app = typer.Typer(
    help="Manage the DNS check matrix configuration.",
    no_args_is_help=True,
)


def _load_matrix(path: Path | None = None) -> tuple[Path, dict[str, Any]]:
    """Resolve and load the check matrix YAML."""
    if path is None:
        path = resolve_verify_yaml_path()
    path = Path(path)
    if not path.is_file():
        typer.echo(f"Error: matrix file not found: {path}", err=True)
        raise typer.Exit(1)
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        typer.echo(f"Error: invalid matrix structure in {path}", err=True)
        raise typer.Exit(1)
    return path, data


@app.command("show")
def show_matrix(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to matrix YAML"),
    dc: str | None = typer.Option(None, "--dc", help="Show only this DC"),
) -> None:
    """Display the check matrix (all DCs or a specific one)."""
    path, data = _load_matrix(config)
    typer.echo(f"Matrix: {path}\n")

    defaults = data.get("defaults", {})
    dcs = data.get("dcs", {})

    if dc:
        dc_data = dcs.get(dc) or dcs.get(dc.lower())
        if dc_data is None:
            typer.echo(f"DC '{dc}' not found in matrix. Available: {', '.join(dcs.keys())}", err=True)
            raise typer.Exit(1)
        typer.echo(f"DC: {dc}")
        typer.echo(yaml.dump({dc: dc_data}, default_flow_style=False, allow_unicode=True))
        return

    typer.echo(f"DCs: {', '.join(dcs.keys())} ({len(dcs)} total)")
    typer.echo()

    default_roles = defaults.get("roles", {})
    for role_name, role_data in default_roles.items():
        if not isinstance(role_data, dict):
            continue
        features = role_data.get("features", [])
        options = role_data.get("options", {})
        anycast = role_data.get("anycast", [])

        typer.echo(f"Default Role: {role_name.upper()}")
        typer.echo(f"  Anycast: {', '.join(str(a) for a in anycast) if anycast else 'none'}")
        typer.echo(f"  Features ({len(features)}):")
        for feat in features:
            feat_opts = options.get(feat, {})
            if feat_opts:
                opt_keys = ", ".join(feat_opts.keys())
                typer.echo(f"    - {feat}  [options: {opt_keys}]")
            else:
                typer.echo(f"    - {feat}")
        typer.echo()


@app.command("dcs")
def list_dcs(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to matrix YAML"),
) -> None:
    """List all DCs defined in the check matrix."""
    path, data = _load_matrix(config)
    dcs = data.get("dcs", {})

    typer.echo(f"Matrix: {path}")
    typer.echo(f"{'DC':<12} {'Roles':<20} {'Custom Anycast':<30} {'Custom Features'}")
    typer.echo("-" * 80)

    for dc_name, dc_data in dcs.items():
        if not isinstance(dc_data, dict):
            dc_data = {}
        roles = dc_data.get("roles", {})
        role_names = ", ".join(r.upper() for r in roles.keys()) if roles else "(defaults)"

        custom_anycast = []
        custom_features = []
        for rn, rd in roles.items():
            if not isinstance(rd, dict):
                continue
            ac = rd.get("anycast", [])
            if ac:
                custom_anycast.extend(str(a) for a in (ac if isinstance(ac, list) else [ac]))
            ft = rd.get("features")
            if ft:
                custom_features.append(f"{rn}:{len(ft)}")

        ac_str = ", ".join(custom_anycast[:3])
        if len(custom_anycast) > 3:
            ac_str += f" (+{len(custom_anycast) - 3})"

        feat_str = ", ".join(custom_features) if custom_features else "(inherited)"

        typer.echo(f"{dc_name:<12} {role_names:<20} {ac_str:<30} {feat_str}")


@app.command("features")
def list_features(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to matrix YAML"),
) -> None:
    """List all features and their option parameters."""
    path, data = _load_matrix(config)
    defaults = data.get("defaults", {})
    default_roles = defaults.get("roles", {})

    typer.echo(f"Matrix: {path}\n")
    typer.echo(f"{'Feature':<35} {'Role':<8} {'Options'}")
    typer.echo("-" * 80)

    seen: set[str] = set()
    for role_name, role_data in default_roles.items():
        if not isinstance(role_data, dict):
            continue
        features = role_data.get("features", [])
        options = role_data.get("options", {})

        for feat in features:
            key = f"{feat}:{role_name}"
            if key in seen:
                continue
            seen.add(key)

            feat_opts = options.get(feat, {})
            if isinstance(feat_opts, dict) and feat_opts:
                opt_detail = []
                for k, v in feat_opts.items():
                    if isinstance(v, list):
                        opt_detail.append(f"{k} ({len(v)} items)")
                    else:
                        opt_detail.append(f"{k}={v}")
                opt_str = ", ".join(opt_detail)
            else:
                opt_str = "(none)"

            typer.echo(f"{feat:<35} {role_name.upper():<8} {opt_str}")
