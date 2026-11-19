"""``dns-eyes preflight`` — SSH reachability check for probe hosts + Infoblox mgmt.

Delegates to ``verification.cli_preflight.main()``.
"""

from __future__ import annotations

from pathlib import Path

import typer

app = typer.Typer(help="SSH preflight: probe hosts + Infoblox mgmt for a DC.", no_args_is_help=False)


@app.callback(invoke_without_command=True)
def preflight(
    dc: str = typer.Option(..., help="DC id (must exist under dcs:)."),
    verify_config: Path | None = typer.Option(
        None, "--config", "-c", help="Plan YAML (env: VERIFICATION_VERIFY_CONFIG)."
    ),
    ssh_profiles: Path | None = typer.Option(
        None, "--ssh-profiles", help="SSH profiles YAML (env: VERIFICATION_SSH_PROFILES)."
    ),
    dc_root: Path | None = typer.Option(
        None, "--dc-root", help="Path to dc/ directory in external repo (env: VERIFICATION_DC_ROOT)."
    ),
    repo_root: Path | None = typer.Option(None, "--repo-root", help="Repo root (parent of dc/)."),
    region: str | None = typer.Option(None, "--region", help="Override probe host selection."),
) -> None:
    """SSH preflight: check probe hosts and Infoblox mgmt for a DC."""
    from dns_eyes.cli.preflight_impl import main as _main

    argv = ["--dc", dc]
    if verify_config:
        argv.extend(["--verify-config", str(verify_config)])
    if ssh_profiles:
        argv.extend(["--ssh-profiles", str(ssh_profiles)])
    if dc_root:
        argv.extend(["--dc-root", str(dc_root)])
    if repo_root:
        argv.extend(["--repo-root", str(repo_root)])
    if region:
        argv.extend(["--region", region])

    raise typer.Exit(_main(argv))
