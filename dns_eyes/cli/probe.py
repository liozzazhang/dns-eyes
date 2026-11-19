"""``dns-eyes probe`` — ad-hoc SSH on probe hosts, or run probe features from verify matrix.

Delegates to ``verification.cli_probe.main()``.
"""

from __future__ import annotations

from pathlib import Path

import typer

app = typer.Typer(help="SSH probe: ad-hoc command or verify-matrix probe features.", no_args_is_help=True)


@app.callback(invoke_without_command=True)
def probe(
    ctx: typer.Context,
    dc: str | None = typer.Option(None, help="DC code (e.g. dfw14). Required for matrix mode."),
    anycast: str | None = typer.Option(
        None, help="Anycast VIP(s) comma-separated (e.g. 192.0.2.10,198.51.100.8). Enables DC-less mode."
    ),
    region: str | None = typer.Option(None, help="Probe region filter (e.g. nam, nrt, sjc,dfw). Applies to all modes."),
    host: str | None = typer.Option(None, help="Single host override. Ad-hoc mode only."),
    instance: str | None = typer.Option(None, help="Filter to an instance name."),
    features: str | None = typer.Option(
        None,
        help="Comma-separated probe feature IDs (anycast mode). Default: all probe features.",
    ),
    label: str | None = typer.Option(None, help="Label for the anycast run (default: 'anycast')."),
    queries: str | None = typer.Option(
        None,
        help="Comma-separated custom DNS queries (e.g. 'service.example.com +vc,example.com'). Overrides verify.yaml.",
    ),
    first_only: bool = typer.Option(False, "--first-only", help="Ad-hoc: only the first resolved probe."),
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
    """Run probe ad-hoc command or verify-matrix probe features for a DC.

    Ad-hoc example:  dns-eyes probe --dc dfw14 --region nam -- dig @192.0.2.10 example.com

    Matrix example:  dns-eyes probe --dc dfw14 --region sjc,nrt

    Anycast (DC-less):  dns-eyes probe --anycast 192.0.2.10 --region nrt
    """
    from dns_eyes.cli.probe_impl import main as _main

    argv: list[str] = []
    if dc:
        argv.extend(["--dc", dc])
    if anycast:
        argv.extend(["--anycast", anycast])
    if region:
        argv.extend(["--region", region])
    if host:
        argv.extend(["--host", host])
    if features:
        argv.extend(["--features", features])
    if label:
        argv.extend(["--label", label])
    if queries:
        argv.extend(["--queries", queries])
    if first_only:
        argv.append("--first-only")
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
