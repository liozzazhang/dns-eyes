"""``dns-eyes report`` — static report management and history.

Subcommands:
  refresh   — regenerate readiness report index pages (legacy)
  list      — list stored verification runs
  show      — display a single run
  diff      — compare two runs (or latest vs. previous)
  import    — import a JSON/YAML report into the store
  prune     — remove old runs from the store
  generate  — render Jinja2-based static reports (ghpages or run-store)

NOTE: This manages *static* reports.  The live website portal
(ThousandEyes-style dashboard) is served by ``dns-eyes serve`` (Phase 3+).
"""

from __future__ import annotations

import json
from datetime import UTC
from pathlib import Path

import typer

app = typer.Typer(help="Static reports: generate, refresh, list/show/diff historical runs.")

_DB_HELP = "SQLite database path (default: ./dns_eyes_runs.db)."


def _open_store(db: Path | None = None):  # noqa: ANN202
    from dns_eyes.store import RunStore

    return RunStore(db)


# ── refresh (portal) ─────────────────────────────────────────────────


@app.command("refresh")
def refresh(
    verify_config: Path | None = typer.Option(
        None, "--config", "-c", help="Plan YAML (env: VERIFICATION_VERIFY_CONFIG)."
    ),
    reports_dir: Path | None = typer.Option(None, "--reports-dir", help="Directory containing verify-<dc>-*.html."),
    portal_dir: Path | None = typer.Option(None, "--portal-dir", help="Where to write index.html and <dc>/index.html."),
    max_per_dc: int = typer.Option(20, "--max-per-dc", help="Max reports listed per DC."),
) -> None:
    """Scan HTML reports and (re-)generate the readiness portal index pages."""
    from dns_eyes.report.readiness_portal import main as _main

    argv: list[str] = []
    if verify_config:
        argv.extend(["--verify-config", str(verify_config)])
    if reports_dir:
        argv.extend(["--reports-dir", str(reports_dir)])
    if portal_dir:
        argv.extend(["--portal-dir", str(portal_dir)])
    argv.extend(["--max-per-dc", str(max_per_dc)])

    raise typer.Exit(_main(argv))


# ── list ──────────────────────────────────────────────────────────────


@app.command("list")
def list_runs(
    dc: str | None = typer.Option(None, help="Filter by DC."),
    status: str | None = typer.Option(None, help="Filter by status (success/failure)."),
    limit: int = typer.Option(20, help="Max runs to show."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """List stored verification runs, newest first."""
    with _open_store(db) as store:
        runs = store.list_runs(dc=dc, status=status, limit=limit)

    if not runs:
        typer.echo("No runs found.")
        raise typer.Exit()

    typer.echo(f"{'ID':<14} {'Status':<9} {'DC':<12} {'Started (UTC)':<22} {'DCs':>4}")
    typer.echo("─" * 65)
    for r in runs:
        dc_label = r.dc_filter or "(all)"
        ts = r.started_at.strftime("%Y-%m-%d %H:%M:%S")
        n_dcs = len(r.dcs)
        typer.echo(f"{r.run_id:<14} {r.status:<9} {dc_label:<12} {ts:<22} {n_dcs:>4}")


# ── show ──────────────────────────────────────────────────────────────


@app.command("show")
def show(
    run_id: str = typer.Argument(help="Run ID (or 'latest')."),
    dc: str | None = typer.Option(None, help="DC filter (used when run_id='latest')."),
    as_json: bool = typer.Option(False, "--json", help="Output raw JSON."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Display details of a stored verification run."""
    with _open_store(db) as store:
        if run_id == "latest":
            record = store.latest(dc=dc)
        else:
            record = store.get(run_id)

    if record is None:
        typer.echo(f"Run {run_id!r} not found.", err=True)
        raise typer.Exit(1)

    if as_json:
        typer.echo(record.model_dump_json(indent=2))
        raise typer.Exit()

    typer.echo(f"Run:    {record.run_id}")
    typer.echo(f"Status: {record.status}")
    typer.echo(f"DC:     {record.dc_filter or '(all)'}")
    typer.echo(f"Time:   {record.started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    typer.echo(f"DCs:    {', '.join(sorted(record.dcs)) or '(none)'}")
    typer.echo()

    for dc_name, dc_rec in sorted(record.dcs.items()):
        typer.echo(f"  [{dc_rec.status.upper()}] DC: {dc_name}")
        for role_name, role_rec in sorted(dc_rec.roles.items()):
            typer.echo(f"    [{role_rec.status.upper()}] Role: {role_name}")
            for feat_id, feat_rec in sorted(role_rec.features.items()):
                mark = "✓" if feat_rec.status == "success" else "✗" if feat_rec.status == "failure" else "–"
                typer.echo(f"      {mark} {feat_id}: {feat_rec.message or feat_rec.status}")


# ── diff ──────────────────────────────────────────────────────────────


@app.command("diff")
def diff(
    old: str = typer.Argument("", help="Old run ID (or empty for auto: previous of NEW)."),
    new: str = typer.Argument("latest", help="New run ID (default: 'latest')."),
    dc: str | None = typer.Option(None, help="DC filter (used when resolving 'latest')."),
    as_json: bool = typer.Option(False, "--json", help="Output raw JSON."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Compare two verification runs.

    \b
    Examples:
      dns-eyes report diff                   # latest vs. previous
      dns-eyes report diff abc123 def456     # explicit IDs
      dns-eyes report diff --dc dfw14        # latest two for dfw14
    """
    from dns_eyes.config.models import diff_runs

    with _open_store(db) as store:
        if new == "latest":
            new_rec = store.latest(dc=dc)
        else:
            new_rec = store.get(new)
        if new_rec is None:
            typer.echo("No runs found for comparison.", err=True)
            raise typer.Exit(1)

        if not old:
            old_rec = store.previous(new_rec.run_id)
        else:
            old_rec = store.get(old)
        if old_rec is None:
            typer.echo("Not enough runs for comparison (need at least 2).", err=True)
            raise typer.Exit(1)

        result = diff_runs(old_rec, new_rec)

    if as_json:
        typer.echo(result.model_dump_json(indent=2))
        raise typer.Exit()

    typer.echo(f"Diff: {result.old_run_id} → {result.new_run_id}")
    typer.echo(f"Overall: {result.old_status} → {result.new_status}")
    typer.echo()

    changed = [f for f in result.features if f.changed]
    if not changed:
        typer.echo("No changes.")
        raise typer.Exit()

    for fd in changed:
        old_s = fd.old_status or "(new)"
        new_s = fd.new_status or "(removed)"
        arrow = "→"
        if fd.old_status == "failure" and fd.new_status == "success":
            arrow = "✓→"
        elif fd.old_status == "success" and fd.new_status == "failure":
            arrow = "✗→"
        typer.echo(f"  {fd.dc}/{fd.role}/{fd.feature_id}: {old_s} {arrow} {new_s}")
        for s in fd.subchecks_added:
            typer.echo(f"    + {s}")
        for s in fd.subchecks_removed:
            typer.echo(f"    - {s}")
        for s in fd.subchecks_changed:
            typer.echo(f"    ~ {s}")

    typer.echo()
    typer.echo(f"Regressions: {len(result.regressions)}  Fixes: {len(result.fixes)}  Total changes: {len(changed)}")


# ── import ────────────────────────────────────────────────────────────


@app.command("import")
def import_report(
    report_path: Path = typer.Argument(help="Path to a JSON or YAML report file."),
    dc: str | None = typer.Option(None, help="DC filter label for this run."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Import an existing JSON/YAML verification report into the store."""
    import yaml

    raw = report_path.read_text(encoding="utf-8")
    if report_path.suffix in (".yaml", ".yml"):
        data = yaml.safe_load(raw)
    else:
        data = json.loads(raw)

    from dns_eyes.config.models import RunRecord

    record = RunRecord.from_report(data, dc_filter=dc)
    with _open_store(db) as store:
        rid = store.save(record)

    typer.echo(f"Imported run {rid} ({record.status}) — {len(record.dcs)} DC(s)")


# ── import-all ───────────────────────────────────────────────────────

_VERIFY_YAML_RE_STR = r"^verify-([a-z0-9]+)-(\d{8}T\d{6}Z)\.(yaml|yml|json)$"


@app.command("import-all")
def import_all(
    src: Path = typer.Argument(Path("docs/src"), help="Directory containing verify-<dc>-<ts>.{yaml,json} files."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
    skip_existing: bool = typer.Option(True, "--skip-existing/--overwrite", help="Skip files already in store."),
) -> None:
    """Batch-import all verify-*.{yaml,json} reports from a directory into the store.

    \b
    Scans for files matching verify-<dc>-<ts>.{yaml,yml,json} in SRC,
    extracts DC name and timestamp from the filename, and imports each
    as a RunRecord.

    \b
    Examples:
      dns-eyes report import-all                    # default: docs/src
      dns-eyes report import-all /path/to/reports   # custom directory
      dns-eyes report import-all --overwrite        # re-import all
    """
    import re
    from datetime import datetime

    import yaml as _yaml

    from dns_eyes.config.models import RunRecord

    pattern = re.compile(_VERIFY_YAML_RE_STR, re.IGNORECASE)

    if not src.is_dir():
        typer.echo(f"Directory not found: {src}", err=True)
        raise typer.Exit(1)

    candidates: list[tuple[Path, str, str]] = []
    for p in sorted(src.iterdir()):
        if not p.is_file():
            continue
        m = pattern.match(p.name)
        if m:
            candidates.append((p, m.group(1).lower(), m.group(2)))

    if not candidates:
        typer.echo(f"No verify-<dc>-<ts>.{{yaml,json}} files found in {src}")
        raise typer.Exit()

    imported = 0
    skipped = 0
    errors = 0

    with _open_store(db) as store:
        existing_ids: set[str] = set()
        if skip_existing:
            for r in store.list_runs(limit=10000):
                existing_ids.add(r.run_id)

        for filepath, dc, ts_key in candidates:
            run_id = f"{dc}-{ts_key}"

            if skip_existing and run_id in existing_ids:
                skipped += 1
                continue

            try:
                raw = filepath.read_text(encoding="utf-8")
                if filepath.suffix in (".yaml", ".yml"):
                    data = _yaml.safe_load(raw)
                else:
                    data = json.loads(raw)

                ts = datetime.strptime(ts_key, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
                record = RunRecord.from_report(
                    data,
                    run_id=run_id,
                    dc_filter=dc,
                    started_at=ts,
                    finished_at=ts,
                )
                store.save(record)
                imported += 1
            except Exception as exc:
                typer.echo(f"  error: {filepath.name}: {exc}", err=True)
                errors += 1

    typer.echo(f"Import complete: {imported} imported, {skipped} skipped (existing), {errors} error(s) — from {src}")


# ── prune ─────────────────────────────────────────────────────────────


@app.command("prune")
def prune(
    keep: int = typer.Option(100, help="Number of most recent runs to keep."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Remove old runs from the store, keeping the N most recent."""
    with _open_store(db) as store:
        deleted = store.prune(keep=keep)

    typer.echo(f"Pruned {deleted} run(s), kept {keep} most recent.")


# ── generate (Jinja2 portal) ──────────────────────────────────────────


@app.command("generate")
def generate(
    output_dir: Path = typer.Option(Path("docs"), "--output", "-o", help="Output directory for static reports."),
    layout: str = typer.Option(
        "ghpages",
        help="Report layout: 'ghpages' (docs/ structure for GitHub Pages) or 'report' (store-based).",
    ),
    reports_dir: Path | None = typer.Option(
        None, "--reports-dir", help="[ghpages] Directory containing verify-<dc>-*.html (default: <output>/src)."
    ),
    max_per_dc: int = typer.Option(20, "--max-per-dc", help="[ghpages] Max reports listed per DC."),
    limit: int = typer.Option(50, help="[report] Max recent runs from store."),
    dc: str | None = typer.Option(None, help="[report] Filter runs by DC."),
    db: Path | None = typer.Option(None, "--db", help=_DB_HELP),
) -> None:
    """Generate Jinja2-based static report pages.

    \b
    Layouts:
      ghpages  — GitHub Pages: docs/index.html + docs/<dc>/index.html
                 scans verify-<dc>-<ts>.html from --reports-dir (or docs/src).
      report   — Store-based: index.html + runs/<id>.html from SQLite store.
    """
    if layout == "ghpages":
        from dns_eyes.report.render import write_ghpages_portal

        written = write_ghpages_portal(
            output_dir,
            reports_dir=reports_dir,
            max_per_dc=max_per_dc,
        )
        typer.echo(f"GitHub Pages portal generated at {output_dir.resolve()}/ ({len(written)} file(s))")
    elif layout == "report":
        from dns_eyes.report.render import write_report_site

        with _open_store(db) as store:
            runs = store.list_runs(dc=dc, limit=limit)

        if not runs:
            typer.echo("No runs in store. Run 'dns-eyes verify' first.")
            raise typer.Exit(1)

        written = write_report_site(runs, output_dir)
        typer.echo(f"Report site generated at {output_dir.resolve()}/ ({len(written)} file(s))")
    else:
        typer.echo(f"Unknown layout: {layout!r}. Use 'ghpages' or 'report'.", err=True)
        raise typer.Exit(1)
