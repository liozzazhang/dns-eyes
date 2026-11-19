"""``dns-eyes infoblox`` — ad-hoc NIOS CLI via SSH, or run Infoblox features from verify matrix.

Delegates to ``verification.cli_infoblox.main()``.
"""

from __future__ import annotations

from pathlib import Path

import typer

app = typer.Typer(help="Infoblox NIOS: ad-hoc command or verify-matrix features.", no_args_is_help=True)


@app.callback(invoke_without_command=True)
def infoblox(
    ctx: typer.Context,
    dc: str = typer.Option(..., help="DC code (e.g. dfw14)."),
    instance: str | None = typer.Option(None, help="Limit to this instance_name."),
    config: Path | None = typer.Option(
        None, "--ssh-profiles", help="SSH profiles YAML (env: VERIFICATION_SSH_PROFILES)."
    ),
    verify_config: Path | None = typer.Option(
        None, "--config", "-c", help="verify.yaml for matrix mode (env: VERIFICATION_VERIFY_CONFIG)."
    ),
    dc_root: Path | None = typer.Option(
        None, "--dc-root", help="Path to dc/ directory in external repo (env: VERIFICATION_DC_ROOT)."
    ),
    repo_root: Path | None = typer.Option(None, "--repo-root", help="Repo root (parent of dc/)."),
    no_preflight: bool = typer.Option(False, "--no-preflight", help="Matrix: skip SSH preflight."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Matrix: JSON-only stdout."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Matrix: debug SSH to stderr."),
) -> None:
    """Run NIOS CLI on vNIOS via SSH, or run verify-matrix infoblox features for a DC.

    Ad-hoc:  dns-eyes infoblox --dc dfw14 -- show bgp summary

    Matrix:  dns-eyes infoblox --dc dfw14
    """
    from dns_eyes.cli.infoblox_impl import main as _main

    argv = ["--dc", dc]
    if instance:
        argv.extend(["--instance", instance])
    if config:
        argv.extend(["--config", str(config)])
    if verify_config:
        argv.extend(["--verify-config", str(verify_config)])
    if dc_root:
        argv.extend(["--dc-root", str(dc_root)])
    if repo_root:
        argv.extend(["--repo-root", str(repo_root)])
    if no_preflight:
        argv.append("--no-preflight")
    if quiet:
        argv.append("--quiet")
    if verbose:
        argv.append("--verbose")

    remaining = ctx.args
    if remaining:
        argv.append("--")
        argv.extend(remaining)

    raise typer.Exit(_main(argv))
