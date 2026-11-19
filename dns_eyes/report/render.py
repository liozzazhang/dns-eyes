"""Jinja2-based HTML rendering for dns-eyes static reports.

Templates live in ``dns_eyes/report/templates/``.

Two report layouts are supported:

* **report** — flat layout for the run-store (``index.html`` + ``runs/<id>.html``).
* **ghpages** — GitHub Pages layout matching the existing ``docs/`` structure
  (``index.html``, ``<dc>/index.html``, ``src/verify-<dc>-<ts>.{html,yaml}``).

NOTE: This module handles *static* report generation only.  The live website
portal (ThousandEyes-style) will be served by ``dns_eyes.api`` (FastAPI) with
a React/HTMX frontend in ``portal-ui/``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from jinja2 import Environment, PackageLoader, select_autoescape

from dns_eyes import __version__
from dns_eyes.config.models import RunDiff, RunRecord

_VERIFY_HTML_RE = re.compile(r"^verify-([a-z0-9]+)-(\d{8}T\d{6}Z)\.html$", re.IGNORECASE)


def _env() -> Environment:
    return Environment(
        loader=PackageLoader("dns_eyes.report", "templates"),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _common_ctx() -> dict:
    return {
        "version": __version__,
        "now": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
    }


# ── Portal layout renderers ──────────────────────────────────────────


def render_dc_report(run: RunRecord) -> str:
    """Render a single-run DC verification report as HTML."""
    env = _env()
    tpl = env.get_template("dc_report.html.j2")
    return tpl.render(run=run, **_common_ctx())


def render_portal_index(
    runs: list[RunRecord],
    *,
    dc_latest: dict[str, RunRecord] | None = None,
) -> str:
    """Render the top-level portal index page."""
    dc_names: set[str] = set()
    for r in runs:
        dc_names.update(r.dcs.keys())

    if dc_latest is None:
        dc_latest = {}
        for r in runs:
            for dc_name in r.dcs:
                if dc_name not in dc_latest:
                    dc_latest[dc_name] = r

    env = _env()
    tpl = env.get_template("portal_index.html.j2")
    return tpl.render(
        runs=runs,
        dc_names=sorted(dc_names),
        dc_latest=dc_latest,
        **_common_ctx(),
    )


def render_diff(diff: RunDiff) -> str:
    """Render a run-comparison report as HTML."""
    env = _env()
    tpl = env.get_template("diff_report.html.j2")
    changed = [f for f in diff.features if f.changed]
    return tpl.render(diff=diff, changed=changed, **_common_ctx())


def write_report_site(
    runs: list[RunRecord],
    output_dir: Path,
    *,
    dc_latest: dict[str, RunRecord] | None = None,
) -> list[Path]:
    """Generate a complete static report site: index.html + per-run HTML files.

    Returns list of written paths.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    runs_dir = output_dir / "runs"
    runs_dir.mkdir(exist_ok=True)

    written: list[Path] = []

    idx = output_dir / "index.html"
    idx.write_text(render_portal_index(runs, dc_latest=dc_latest), encoding="utf-8")
    written.append(idx)

    for run in runs:
        p = runs_dir / f"{run.run_id}.html"
        p.write_text(render_dc_report(run), encoding="utf-8")
        written.append(p)

    return written


# ── GitHub Pages layout ──────────────────────────────────────────────


@dataclass(frozen=True)
class _GHReportEntry:
    stem: str
    dc: str
    ts_key: str
    ts_display: str
    status: str


def _ts_display(ts_key: str) -> str:
    try:
        dt = datetime.strptime(ts_key, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return ts_key


def _read_status(reports_dir: Path, stem: str) -> str:
    for suffix in (".yaml", ".yml", ".json"):
        p = reports_dir / f"{stem}{suffix}"
        if not p.is_file():
            continue
        try:
            raw = p.read_text(encoding="utf-8")
            data: dict[str, Any] = yaml.safe_load(raw) if suffix != ".json" else json.loads(raw)
            if isinstance(data, dict):
                return str(data.get("status") or "unknown")
        except Exception:
            pass
    return "unknown"


def scan_ghpages_reports(reports_dir: Path) -> list[_GHReportEntry]:
    """Scan ``verify-<dc>-<ts>.html`` files and return sorted entries (newest first)."""
    entries: list[_GHReportEntry] = []
    if not reports_dir.is_dir():
        return entries
    for p in reports_dir.iterdir():
        if not p.is_file():
            continue
        m = _VERIFY_HTML_RE.match(p.name)
        if not m:
            continue
        dc, ts = m.group(1).lower(), m.group(2)
        entries.append(
            _GHReportEntry(
                stem=p.stem,
                dc=dc,
                ts_key=ts,
                ts_display=_ts_display(ts),
                status=_read_status(reports_dir, p.stem),
            )
        )
    entries.sort(key=lambda e: e.ts_key, reverse=True)
    return entries


@dataclass(frozen=True)
class _DCLatestInfo:
    status: str
    ts_display: str


def write_ghpages_portal(
    portal_dir: Path,
    *,
    reports_dir: Path | None = None,
    max_per_dc: int = 20,
) -> list[Path]:
    """Generate a GitHub Pages portal matching the ``docs/`` structure.

    Layout::

        portal_dir/
        ├── index.html              # root: DCs by latest status
        ├── <dc>/index.html         # per-DC: runs newest first
        └── src/                    # (report files live here, untouched)
            └── verify-<dc>-<ts>.{html,yaml}

    *reports_dir* defaults to ``portal_dir / "src"`` (the standard split layout).
    """
    portal_dir = portal_dir.resolve()
    if reports_dir is None:
        reports_dir = portal_dir / "src"

    entries = scan_ghpages_reports(reports_dir)

    by_dc: dict[str, list[_GHReportEntry]] = {}
    for e in entries:
        by_dc.setdefault(e.dc, []).append(e)
    for dc in by_dc:
        by_dc[dc] = by_dc[dc][:max_per_dc]

    dc_entries: list[tuple[str, _DCLatestInfo]] = []
    for dc, lst in sorted(by_dc.items(), key=lambda kv: kv[1][0].ts_key if kv[1] else "", reverse=True):
        if lst:
            dc_entries.append((dc, _DCLatestInfo(status=lst[0].status, ts_display=lst[0].ts_display)))

    env = _env()
    ctx = _common_ctx()
    written: list[Path] = []

    idx = portal_dir / "index.html"
    portal_dir.mkdir(parents=True, exist_ok=True)
    tpl_index = env.get_template("ghpages_index.html.j2")
    idx.write_text(tpl_index.render(dc_entries=dc_entries, **ctx), encoding="utf-8")
    written.append(idx)

    tpl_dc = env.get_template("ghpages_dc.html.j2")
    for dc, dc_list in by_dc.items():
        dc_dir = portal_dir / dc
        dc_dir.mkdir(parents=True, exist_ok=True)
        dc_idx = dc_dir / "index.html"
        dc_idx.write_text(
            tpl_dc.render(dc_name=dc, entries=dc_list, max_per_dc=max_per_dc, **ctx),
            encoding="utf-8",
        )
        written.append(dc_idx)

    return written
