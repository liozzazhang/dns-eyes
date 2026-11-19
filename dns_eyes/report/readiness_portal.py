"""Static readiness portal: index of DCs + per-DC report lists for GitHub Pages."""

from __future__ import annotations

import argparse
import html
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from dns_eyes.config.verify_config import load_verify_config
from dns_eyes.report.report_export import resolve_report_directory

# verify-<dc>-YYYYMMDDTHHMMSSZ.html
VERIFY_HTML_NAME = re.compile(r"^verify-([a-z0-9]+)-(\d{8}T\d{6}Z)\.html$", re.IGNORECASE)


@dataclass(frozen=True)
class ReportEntry:
    stem: str
    dc: str
    ts_key: str  # YYYYMMDDTHHMMSSZ for sorting
    status: str


_HTML_STATUS_RE = re.compile(r"status-pill--(\w+)", re.IGNORECASE)


def _read_status(reports_dir: Path, stem: str) -> str:
    yp = reports_dir / f"{stem}.yaml"
    jp = reports_dir / f"{stem}.json"
    data: dict[str, Any] | None = None
    if yp.is_file():
        with yp.open(encoding="utf-8") as f:
            data = yaml.safe_load(f)
    elif jp.is_file():
        with jp.open(encoding="utf-8") as f:
            data = json.load(f)
    if isinstance(data, dict):
        return str(data.get("status") or "unknown")

    hp = reports_dir / f"{stem}.html"
    if hp.is_file():
        try:
            head = hp.read_text(encoding="utf-8")[:4096]
            m = _HTML_STATUS_RE.search(head)
            if m:
                cls = m.group(1).lower()
                return "success" if cls == "ok" else "failure"
        except OSError:
            pass
    return "unknown"


def _ts_display(ts_key: str) -> str:
    try:
        dt = datetime.strptime(ts_key, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return ts_key


def _scan_reports(reports_dir: Path) -> list[ReportEntry]:
    out: list[ReportEntry] = []
    for p in reports_dir.iterdir():
        if not p.is_file():
            continue
        m = VERIFY_HTML_NAME.match(p.name)
        if not m:
            continue
        dc, ts_key = m.group(1).lower(), m.group(2)
        stem = p.stem
        st = _read_status(reports_dir, stem)
        out.append(ReportEntry(stem=stem, dc=dc, ts_key=ts_key, status=st))
    # UTC wall time in stem sorts lexicographically == chronologically; newest first for stable portal order
    out.sort(key=lambda e: e.ts_key, reverse=True)
    return out


def _portal_css() -> str:
    return """
:root {
  --bg-deep: #060910;
  --bg: #0a0f18;
  --surface: rgba(16, 24, 40, 0.75);
  --border: rgba(56, 189, 248, 0.12);
  --accent: #22d3ee;
  --text: #e8edf4;
  --muted: #8b9cb0;
  --ok: #34d399;
  --fail: #fb7185;
  --mono: "JetBrains Mono", ui-monospace, monospace;
  --sans: "Inter", system-ui, -apple-system, sans-serif;
  color-scheme: dark;
}
*, *::before, *::after { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  font-family: var(--sans);
  font-size: 15px;
  line-height: 1.5;
  color: var(--text);
  background: var(--bg-deep);
  background-image:
    radial-gradient(ellipse 120% 80% at 50% -30%, rgba(34, 211, 238, 0.15), transparent 55%),
    linear-gradient(180deg, var(--bg-deep) 0%, var(--bg) 40%, var(--bg-deep) 100%);
}
.shell { max-width: 960px; margin: 0 auto; padding: 2rem 1.5rem 3rem; }
header { margin-bottom: 2rem; padding-bottom: 1rem; border-bottom: 1px solid var(--border); }
h1 { margin: 0; font-size: 1.65rem; font-weight: 700; letter-spacing: -0.02em; }
.sub { margin: 0.35rem 0 0; font-size: 0.9rem; color: var(--muted); }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
table { width: 100%; border-collapse: collapse; background: var(--surface);
  border-radius: 12px; overflow: hidden; border: 1px solid var(--border); }
th, td { padding: 0.75rem 1rem; text-align: left; border-bottom: 1px solid var(--border); }
th { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
tr:last-child td { border-bottom: none; }
.badge { display: inline-block; padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.8rem;
  font-weight: 600; font-family: var(--mono); }
.badge--ok { background: rgba(52, 211, 153, 0.15); color: var(--ok); }
.badge--fail { background: rgba(251, 113, 133, 0.15); color: var(--fail); }
.badge--unk { background: rgba(139, 156, 176, 0.2); color: var(--muted); }
nav.back { margin-bottom: 1rem; font-size: 0.9rem; }
footer { margin-top: 2.5rem; padding-top: 1rem; border-top: 1px solid var(--border);
  font-size: 0.82rem; color: var(--muted); }
code { font-family: var(--mono); font-size: 0.85em; color: var(--accent); }
"""


def _rel_href(from_page: Path, to_target: Path) -> str:
    """Relative URL from *from_page* (a file path) to *to_target* (file)."""
    return Path(os.path.relpath(to_target, from_page.parent)).as_posix()


def _blank_attrs() -> str:
    return ' target="_blank" rel="noopener noreferrer"'


def _badge_class(status: str) -> str:
    s = status.lower()
    if s == "success":
        return "badge--ok"
    if s == "failure" or s == "fail":
        return "badge--fail"
    return "badge--unk"


def refresh_readiness_portal(
    reports_dir: Path,
    *,
    portal_dir: Path | None = None,
    max_per_dc: int = 20,
) -> None:
    """Scan *reports_dir* for ``verify-*.html``; write portal under *portal_dir* (default: same as *reports_dir*)."""
    reports_dir = reports_dir.resolve()
    out_dir = (portal_dir or reports_dir).resolve()
    if not reports_dir.is_dir():
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    entries = _scan_reports(reports_dir)
    by_dc: dict[str, list[ReportEntry]] = {}
    for e in entries:
        by_dc.setdefault(e.dc, []).append(e)
    for dc in list(by_dc.keys()):
        lst = by_dc[dc]
        lst.sort(key=lambda e: e.ts_key, reverse=True)
        by_dc[dc] = lst[:max_per_dc]

    # One row per DC on root index: sort DCs by **newest report** first (not A–Z by name)
    dc_latest: list[tuple[str, str, str]] = []
    for dc, lst in by_dc.items():
        if lst:
            top = lst[0]
            dc_latest.append((dc, top.status, top.ts_key))
    dc_latest.sort(key=lambda t: t[2], reverse=True)

    split = out_dir != reports_dir

    # Root index
    rows = []
    for dc, st, _ts in dc_latest:
        badge = f"<span class='badge {_badge_class(st)}'>{html.escape(st)}</span>"
        rows.append(
            "<tr>"
            f"<td><strong><a href='{html.escape(dc)}/index.html'>{html.escape(dc)}</a></strong></td>"
            f"<td>{badge}</td>"
            "</tr>"
        )
    if not rows:
        hint = (
            "No <code>verify-&lt;dc&gt;-*.html</code> under the report output directory yet. "
            "Run <code>cli_verify</code> with <code>output.directory</code> set to that folder"
            + (" (portal indices use <code>output.readiness_portal_directory</code> when set)." if split else ".")
        )
        rows.append(f"<tr><td colspan='2'><span class='sub'>{hint}</span></td></tr>")

    index_body = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<meta name='color-scheme' content='dark'>"
        "<link rel='preconnect' href='https://fonts.googleapis.com'>"
        "<link rel='preconnect' href='https://fonts.gstatic.com' crossorigin>"
        "<link href='https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400;600&display=swap' rel='stylesheet'>"
        "<title>Infoblox UCS Readiness Portal</title>"
        f"<style>{_portal_css()}</style></head><body>"
        "<div class='shell'>"
        "<header><h1>Infoblox UCS Readiness</h1>"
        "<p class='sub'>Per-DC cutover status · data centers ordered by newest report (UTC)</p></header>"
        "<table><thead><tr><th>Data center</th><th>Latest run</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
        "<footer>Generated by <code>dns_eyes.report.readiness_portal</code> · "
        "Reports from <code>cli_verify</code> HTML export.</footer>"
        "</div></body></html>"
    )
    (out_dir / "index.html").write_text(index_body, encoding="utf-8")

    # Per-DC indices (sorted by DC id for stable generator output; rows inside each page are newest-first)
    for dc, items in sorted(by_dc.items()):
        subdir = out_dir / dc
        subdir.mkdir(parents=True, exist_ok=True)
        page_path = subdir / "index.html"
        subrows = []
        for e in items:
            st = e.status
            badge = f"<span class='badge {_badge_class(st)}'>{html.escape(st)}</span>"
            report_html = reports_dir / f"{e.stem}.html"
            href = html.escape(_rel_href(page_path, report_html))
            subrows.append(
                "<tr>"
                f"<td><a href='{href}'{_blank_attrs()}>{html.escape(_ts_display(e.ts_key))}</a></td>"
                f"<td><code>{html.escape(e.stem)}</code></td>"
                f"<td>{badge}</td>"
                "</tr>"
            )
        if not items:
            subrows.append("<tr><td colspan='3'><span class='sub'>No reports for this DC.</span></td></tr>")
        dc_page = (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<meta name='color-scheme' content='dark'>"
            "<link rel='preconnect' href='https://fonts.googleapis.com'>"
            "<link rel='preconnect' href='https://fonts.gstatic.com' crossorigin>"
            "<link href='https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400;600&display=swap' rel='stylesheet'>"
            f"<title>Infoblox UCS Readiness — {html.escape(dc)}</title>"
            f"<style>{_portal_css()}</style></head><body>"
            "<div class='shell'>"
            "<nav class='back'><a href='../index.html'>← All data centers</a></nav>"
            f"<header><h1>{html.escape(dc)}</h1>"
            "<p class='sub'>Latest readiness reports (newest first, up to "
            f"{max_per_dc})</p></header>"
            "<table><thead><tr><th>Time (UTC)</th><th>Report</th><th>Status</th></tr></thead><tbody>"
            + "".join(subrows)
            + "</tbody></table>"
            "<footer>Open a row to view the full HTML report.</footer>"
            "</div></body></html>"
        )
        (subdir / "index.html").write_text(dc_page, encoding="utf-8")


def _default_verify_config_path() -> Path:
    envv = os.environ.get("VERIFICATION_VERIFY_CONFIG")
    if envv:
        return Path(envv)
    return Path.cwd() / "verify.yaml"


def _resolve_dirs_from_verify_yaml(
    repo_root: Path,
    verify_config: Path | None,
) -> tuple[Path | None, Path | None]:
    """Return (reports_scan_dir, portal_dir) from YAML; either may be None if unset."""
    if verify_config is None or not verify_config.is_file():
        return None, None
    vcfg = load_verify_config(verify_config)
    scan = resolve_report_directory(vcfg.output.directory, repo_root)
    if vcfg.output.readiness_portal_directory is not None:
        portal = resolve_report_directory(vcfg.output.readiness_portal_directory, repo_root)
    else:
        portal = None
    return scan, portal


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Regenerate readiness portal index pages. "
        "Defaults for --reports-dir / --portal-dir come from verify.yaml output.directory "
        "and output.readiness_portal_directory when unset.",
    )
    p.add_argument(
        "--verify-config",
        type=Path,
        default=None,
        help="Plan YAML (default: VERIFICATION_VERIFY_CONFIG or ./verify.yaml in cwd)",
    )
    p.add_argument(
        "--reports-dir",
        type=Path,
        default=None,
        help="Directory containing verify-<dc>-*.html (default: output.directory from verify.yaml, else <repo>/reports)",
    )
    p.add_argument(
        "--portal-dir",
        type=Path,
        default=None,
        help="Where to write index.html and <dc>/index.html (default: output.readiness_portal_directory or same as reports dir)",
    )
    p.add_argument(
        "--max-per-dc",
        type=int,
        default=20,
        help="Max reports listed per DC (default: 20)",
    )
    args = p.parse_args(argv)
    root = Path(__file__).resolve().parents[2]
    vcfg_path = args.verify_config if args.verify_config is not None else _default_verify_config_path()
    y_scan, y_portal = _resolve_dirs_from_verify_yaml(root, vcfg_path)

    rd = args.reports_dir
    pd = args.portal_dir
    if rd is None:
        rd = y_scan if y_scan is not None else root / "reports"
    if pd is None:
        pd = y_portal if y_portal is not None else rd

    refresh_readiness_portal(
        rd,
        portal_dir=pd,
        max_per_dc=max(1, min(args.max_per_dc, 500)),
    )
    print(
        f"Readiness portal updated: {pd.resolve()} (scan: {rd.resolve()})",
        flush=True,
    )
    if vcfg_path.is_file():
        print(f"  (verify config: {vcfg_path})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
