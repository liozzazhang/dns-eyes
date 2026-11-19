"""``dns-eyes verify`` — run DC verification matrix (roles × features).

Delegates to ``verification.cli_verify.main()``.  When ``--store`` is
enabled (default), the JSON report is automatically persisted to the
SQLite run store after the verification finishes.
"""

from __future__ import annotations

import json
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import typer

app = typer.Typer(help="Run DC verification matrix (roles × features).", no_args_is_help=False)


@app.callback(invoke_without_command=True)
def verify(
    dc: str | None = typer.Option(None, help="Run only this DC (must exist under dcs:)."),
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
    json_out: Path | None = typer.Option(None, "--json", help="Write full report JSON to this path."),
    report_dir: Path | None = typer.Option(None, "--report-dir", help="Override output directory."),
    report_formats: str | None = typer.Option(None, "--report-formats", help="Comma-separated: json,yaml,html,xlsx."),
    region: str | None = typer.Option(None, "--region", help="Override probe host selection."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="JSON only on stdout."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Debug SSH detail to stderr."),
    store: bool = typer.Option(True, "--store/--no-store", help="Persist results to SQLite run store."),
    store_db: Path | None = typer.Option(None, "--store-db", help="SQLite database path."),
) -> None:
    """Run DC verification matrix with preflight, progress, and report files."""
    from dns_eyes.cli.verify_impl import main as _main

    if store:
        _auto_seed_dcs(
            dc_filter=dc,
            verify_config_path=verify_config,
            dc_root_path=dc_root,
            db=store_db,
        )

    started_at = datetime.now(UTC)

    json_capture: Path | None = None
    effective_json = json_out
    if store and json_out is None:
        fd, tmp = tempfile.mkstemp(suffix=".json", prefix="dns-eyes-run-")
        import os

        os.close(fd)
        json_capture = Path(tmp)
        effective_json = json_capture

    argv: list[str] = []
    if dc:
        argv.extend(["--dc", dc])
    if verify_config:
        argv.extend(["--verify-config", str(verify_config)])
    if ssh_profiles:
        argv.extend(["--ssh-profiles", str(ssh_profiles)])
    if dc_root:
        argv.extend(["--dc-root", str(dc_root)])
    if repo_root:
        argv.extend(["--repo-root", str(repo_root)])
    if effective_json:
        argv.extend(["--json", str(effective_json)])
    if report_dir:
        argv.extend(["--report-dir", str(report_dir)])
    if report_formats:
        argv.extend(["--report-formats", report_formats])
    if region:
        argv.extend(["--region", region])
    if quiet:
        argv.append("--quiet")
    if verbose:
        argv.append("--verbose")

    exit_code = _main(argv)

    if store and effective_json and effective_json.is_file():
        _persist_to_store(effective_json, dc_filter=dc, started_at=started_at, db=store_db)

    if json_capture and json_capture.is_file():
        json_capture.unlink(missing_ok=True)

    raise typer.Exit(exit_code)


def _resolve_verify_yaml(explicit: Path | None) -> Path:
    """Return the effective verify.yaml: CLI option → env → hardcoded default."""
    from dns_eyes.config.loader import resolve_verify_yaml_path

    return resolve_verify_yaml_path(explicit)


def _auto_seed_dcs(
    *,
    dc_filter: str | None,
    verify_config_path: Path | None,
    dc_root_path: Path | None,
    db: Path | None,
) -> None:
    """Auto-import DCs from verify.yaml into the store when missing."""
    try:
        from dns_eyes.config.dc_seed import ensure_all_dcs, ensure_dc
        from dns_eyes.config.loader import load_config, open_store_from_config

        verify_path = _resolve_verify_yaml(verify_config_path)

        cfg = load_config()
        if db:
            cfg.store.sqlite.path = db
        with open_store_from_config(cfg) as store:
            if dc_filter:
                ensure_dc(store, dc_filter, verify_path, dc_root=dc_root_path)
            else:
                ensure_all_dcs(store, verify_path, dc_root=dc_root_path)
    except Exception as exc:
        print(f"warning: DC auto-seed failed: {exc}", file=sys.stderr)


def _persist_to_store(
    json_path: Path,
    *,
    dc_filter: str | None,
    started_at: datetime,
    db: Path | None,
) -> None:
    """Read a report JSON and save it to the run store."""
    try:
        report = json.loads(json_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"warning: could not read report for store: {exc}", file=sys.stderr)
        return

    from dns_eyes.config.models import RunRecord
    from dns_eyes.store import RunStore

    record = RunRecord.from_report(
        report,
        dc_filter=dc_filter,
        started_at=started_at,
        finished_at=datetime.now(UTC),
    )
    try:
        with RunStore(db) as s:
            rid = s.save(record)
        print(f"\n  Run {rid} stored ({record.status})", file=sys.stderr)
    except Exception as exc:
        print(f"warning: failed to persist run to store: {exc}", file=sys.stderr)
