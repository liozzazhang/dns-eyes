"""Write verification report as json / yaml / html / xlsx."""

from __future__ import annotations

import html
import json
import warnings
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from dns_eyes.config.verify_config import VerifyConfig
from dns_eyes.utils.detail_clip import clip_detail


def _normalize_report_formats(formats: list[str]) -> list[str]:
    """Dedupe aliases: yml→yaml, excel→xlsx."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in formats:
        fl = raw.lower().strip()
        if fl == "yml":
            fl = "yaml"
        if fl == "excel":
            fl = "xlsx"
        if fl in seen:
            continue
        seen.add(fl)
        out.append(fl)
    return out


def export_report(
    report: dict[str, Any],
    *,
    base_dir: Path,
    stem: str,
    formats: list[str],
    detail_max_chars: int = 500,
    portal_dir: Path | None = None,
    probe_name_map: dict[str, str] | None = None,
) -> list[Path]:
    """Write one file per format; returns paths created."""
    base_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    formats_norm = _normalize_report_formats(formats)
    for fmt in formats_norm:
        fmt_l = fmt.lower().strip()
        path = base_dir / f"{stem}.{fmt_l}"
        if fmt_l == "json":
            path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            written.append(path)
        elif fmt_l in ("yaml", "yml"):
            path = base_dir / f"{stem}.yaml"
            with path.open("w", encoding="utf-8") as f:
                yaml.safe_dump(report, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
            written.append(path)
        elif fmt_l == "html":
            path = base_dir / f"{stem}.html"
            path.write_text(
                _report_html(report, detail_max_chars=detail_max_chars, probe_name_map=probe_name_map),
                encoding="utf-8",
            )
            written.append(path)
        elif fmt_l in ("xlsx", "excel"):
            p = _write_xlsx(report, base_dir, stem, detail_max_chars=detail_max_chars)
            if p:
                written.append(p)
        else:
            raise ValueError(f"Unknown report format {fmt!r} (use json, yaml, html, xlsx)")
    if "html" in formats_norm:
        try:
            from dns_eyes.report.readiness_portal import refresh_readiness_portal

            refresh_readiness_portal(base_dir, portal_dir=portal_dir)
        except Exception as e:
            warnings.warn(f"readiness portal refresh failed: {e}", UserWarning, stacklevel=2)
    return written


def default_report_stem(dc: str | None) -> str:
    """``verify-<dc>-YYYYMMDDTHHMMSSZ`` — UTC timestamp is zero-padded so lexical order matches time order."""
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    if dc:
        return f"verify-{dc}-{ts}"
    return f"verify-{ts}"


def resolve_report_directory(
    configured: Path | str | None,
    repo_root: Path,
) -> Path | None:
    """Turn ``datacenters.yaml`` ``output.directory`` into an absolute path.

    Relative paths are resolved against **repository root** (parent of ``dc/``), not the shell CWD,
    so ``./docs/src`` is stable regardless of where you run the CLI from.
    """
    if configured is None:
        return None
    s = str(configured).strip()
    if not s:
        return None
    p = Path(s).expanduser()
    if p.is_absolute():
        return p
    return (repo_root / p).resolve()


def write_verify_report_files(
    vcfg: VerifyConfig,
    report: dict[str, Any],
    *,
    dc: str | None,
    repo_root: Path,
    report_dir_override: Path | str | None = None,
    report_formats: list[str] | None = None,
) -> list[Path]:
    """Write report files using ``vcfg.output`` (and optional CLI overrides). Returns paths created."""
    formats = report_formats if report_formats is not None else list(vcfg.output.formats)
    base_cfg = report_dir_override if report_dir_override is not None else vcfg.output.directory
    base = resolve_report_directory(base_cfg, repo_root)
    if base is None:
        return []
    portal_cfg = vcfg.output.readiness_portal_directory
    portal_resolved = resolve_report_directory(portal_cfg, repo_root) if portal_cfg is not None else None
    stem = default_report_stem(dc.lower() if dc else None)
    return export_report(
        report,
        base_dir=base,
        stem=stem,
        formats=formats,
        detail_max_chars=vcfg.output.detail_max_chars,
        portal_dir=portal_resolved,
    )


def write_verify_report_files_from_path(
    verify_config_path: Path,
    report: dict[str, Any],
    *,
    dc: str | None,
    repo_root: Path | None,
    report_dir_override: Path | str | None = None,
    report_formats: list[str] | None = None,
) -> list[Path]:
    """Load verify config from path, then write reports (for ``cli_probe`` / ``cli_infoblox``)."""
    from dns_eyes.config.verify_config import load_verify_config
    from dns_eyes.targets.compute import repo_root_from

    vcfg = load_verify_config(verify_config_path)
    try:
        root = repo_root_from(repo_root)
    except FileNotFoundError:
        root = (repo_root or Path.cwd()).resolve()
    return write_verify_report_files(
        vcfg,
        report,
        dc=dc,
        repo_root=root,
        report_dir_override=report_dir_override,
        report_formats=report_formats,
    )


def _subcheck_probe_key(name: str, probe_name_map: dict[str, str] | None = None) -> str:
    """Group HTML rows by first token (usually probe hostname), substituting display name."""
    s = (name or "").strip()
    if not s:
        return "—"
    key = s.split()[0]
    if probe_name_map:
        return probe_name_map.get(key, key)
    return key


def _subcheck_display_name(name: str, probe_name_map: dict[str, str] | None = None) -> str:
    """Return subcheck name with the hostname prefix replaced by the probe display name."""
    if not probe_name_map or not name:
        return name
    space = name.find(" ")
    if space < 0:
        return probe_name_map.get(name, name)
    host = name[:space]
    label = probe_name_map.get(host)
    return (label + name[space:]) if label else name


def _html_subcheck_detail(sd: str, *, collapse_after: int = 360) -> str:
    """Preserve multiline CLI output: ``<span>`` collapses newlines in HTML; use ``<pre>`` when needed."""
    esc = html.escape(sd)
    multiline = "\n" in sd or "\r" in sd
    if multiline or len(sd) > collapse_after:
        return (
            f"<details class='detail-fold'><summary>Output ({len(sd)} chars)</summary>"
            f"<pre class='detail-pre'>{esc}</pre></details>"
        )
    if not sd.strip():
        return "<span class='detail-inline'>—</span>"
    return f"<span class='detail-inline'>{esc}</span>"


def _html_latency_pill(ms: float | int | None) -> str:
    if ms is None:
        return ""
    ms_val = float(ms)
    if ms_val <= 100:
        cls = "latency-good"
    elif ms_val <= 1000:
        cls = "latency-warn"
    else:
        cls = "latency-slow"
    return f"<span class='latency-pill {cls}'>{ms_val:.0f}ms</span>"


def _html_subchecks_block(
    subs: list[dict[str, Any]],
    probe_name_map: dict[str, str] | None = None,
) -> str:
    if not subs:
        return ""
    has_latency = any(sub.get("latency_ms") is not None for sub in subs)
    by_probe: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for sub in subs:
        pk = _subcheck_probe_key(str(sub.get("name", "")), probe_name_map)
        if pk not in by_probe:
            order.append(pk)
            by_probe[pk] = []
        by_probe[pk].append(sub)

    latency_th = "<th>Latency</th>" if has_latency else ""
    blocks: list[str] = []
    multi = len(order) > 1
    for pk in order:
        group = by_probe[pk]
        inner_rows: list[str] = []
        for sub in group:
            sn = _subcheck_display_name(str(sub.get("name", "")), probe_name_map)
            ss = str(sub.get("status", ""))
            scls = "ok" if ss == "success" else "fail"
            sd = str(sub.get("detail", ""))
            latency_td = f"<td>{_html_latency_pill(sub.get('latency_ms'))}</td>" if has_latency else ""
            inner_rows.append(
                "<tr class='sub'>"
                f"<td class='subname'>{html.escape(sn)}</td>"
                f"<td class='{scls}'>{html.escape(ss)}</td>"
                f"{latency_td}"
                f"<td>{_html_subcheck_detail(sd)}</td>"
                "</tr>"
            )
        table_inner = (
            f"<table class='subtable'><thead><tr><th>Check</th><th>Status</th>{latency_th}<th>Detail</th></tr></thead><tbody>"
            + "".join(inner_rows)
            + "</tbody></table>"
        )
        if multi:
            blocks.append(
                f"<div class='probe-card'><h4 class='probe-h'>Probe <code>{html.escape(pk)}</code> "
                f"({len(group)} subchecks)</h4>{table_inner}</div>"
            )
        else:
            blocks.append(table_inner)
    inner = "<div class='subchecks-wrap'>" + "".join(blocks) + "</div>"
    n = len(subs)
    return (
        f"<details class='subchecks-panel'>"
        f"<summary class='subchecks-panel-sum'>Subchecks <span class='subcount'>{n}</span> · expand</summary>"
        f"<div class='subchecks-panel-body'>{inner}</div>"
        "</details>"
    )


def _report_stats(report: dict[str, Any]) -> tuple[int, int, int, int]:
    """Return (total_subchecks, failures, distinct_probe_hosts, distinct_instances)."""
    total = fail = 0
    probes: set[str] = set()
    instances: set[str] = set()
    for dc_body in (report.get("dcs") or {}).values():
        for rbody in (dc_body.get("roles") or {}).values():
            if "error" in rbody:
                continue
            for feat_id, feat in (rbody.get("features") or {}).items():
                is_probe_feat = str(feat_id).startswith("probe_")
                for sub in feat.get("subchecks") or []:
                    total += 1
                    if str(sub.get("status")) != "success":
                        fail += 1
                    key = _subcheck_probe_key(str(sub.get("name", "")))
                    if is_probe_feat:
                        probes.add(key)
                    else:
                        instances.add(key)
    return total, fail, len(probes), len(instances)


def _readiness_title_and_dc_label(report: dict[str, Any]) -> tuple[str, str]:
    """Browser title and optional single-DC label for multi-DC reports."""
    dcs = report.get("dcs") or {}
    if not isinstance(dcs, dict) or not dcs:
        return "Infoblox UCS Readiness — report", ""
    keys = [str(k) for k in dcs.keys()]
    if len(keys) == 1:
        k0 = keys[0].upper()
        return f"Infoblox UCS Readiness — {k0}", k0
    return "Infoblox UCS Readiness — multi-DC", ""


def _report_html(
    report: dict[str, Any],
    *,
    detail_max_chars: int = 500,
    probe_name_map: dict[str, str] | None = None,
) -> str:
    title, _dc_label = _readiness_title_and_dc_label(report)
    ts = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    overall = str(report.get("status", ""))
    ocls = "ok" if overall == "success" else "fail"
    n_sub, n_fail, n_probes, n_instances = _report_stats(report)
    fail_span_cls = "fail" if n_fail else "ok"

    body_parts: list[str] = [
        "<div class='report-shell'>",
        "<header class='report-header'>",
        "<div class='header-row'>",
        "<div class='header-brand'>",
        "<span class='brand-glyph' aria-hidden='true'></span>",
        "<div>",
        "<h1 class='report-title'>Infoblox UCS Readiness</h1>",
        "<p class='report-subtitle'>Per-DC cutover validation · DNS &amp; SSH checks</p>",
        "</div></div>",
        f"<div class='status-pill status-pill--{ocls}'><span class='status-pill__dot'></span>"
        f"<span class='status-pill__text'>{html.escape(overall)}</span></div>",
        "</div>",
        f"<p class='report-time'><span class='time-label'>UTC</span> <code class='time-value'>{html.escape(ts)}</code></p>",
        "</header>",
        "<section class='stats-grid' aria-label='Summary statistics'>",
        f"<article class='stat-card'><span class='stat-card__value'>{n_sub}</span>"
        f"<span class='stat-card__label'>Subchecks</span></article>",
        f"<article class='stat-card stat-card--{fail_span_cls}'><span class='stat-card__value'>{n_fail}</span>"
        f"<span class='stat-card__label'>Failed</span></article>",
        f"<article class='stat-card'><span class='stat-card__value'>{n_probes}</span>"
        f"<span class='stat-card__label'>Probe hosts</span></article>",
        f"<article class='stat-card'><span class='stat-card__value'>{n_instances}</span>"
        f"<span class='stat-card__label'>Instances</span></article>",
        "</section>",
        (
            "<nav class='toolbar' aria-label='Subcheck actions'>"
            "<button type='button' class='btn' id='subchecks-expand-all'>Expand all</button>"
            "<button type='button' class='btn btn--ghost' id='subchecks-collapse-all'>Collapse all</button>"
            "<span class='toolbar-hint'>Open each feature’s <strong>Subchecks</strong> for tables; "
            "<strong>Output</strong> folds hold CLI text.</span>"
            "</nav>"
            if n_sub
            else ""
        ),
    ]

    for dc_id, dc_body in (report.get("dcs") or {}).items():
        st = str(dc_body.get("status", ""))
        dcls = "ok" if st == "success" else "fail"
        body_parts.append(
            "<section class='dc-card'>"
            f"<div class='dc-card__head'><h2 class='dc-title'>"
            f"<span class='dc-title__label'>Data center</span>"
            f"<span class='dc-title__name'>{html.escape(str(dc_id).upper())}</span></h2>"
            f"<span class='dc-badge dc-badge--{dcls}'>{html.escape(st)}</span></div>"
        )
        if "error" in dc_body:
            body_parts.append(f"<p class='err'>{html.escape(str(dc_body['error']))}</p>")
        body_parts.append(
            "<table class='main'><thead><tr><th>Role</th><th>Feature</th><th>Status</th><th>Message</th></tr></thead><tbody>"
        )
        for role, rbody in (dc_body.get("roles") or {}).items():
            if "error" in rbody:
                body_parts.append(
                    "<tr>"
                    f"<td>{html.escape(str(role))}</td><td colspan='3' class='err'>{html.escape(str(rbody['error']))}</td>"
                    "</tr>"
                )
                continue
            for fid, feat in (rbody.get("features") or {}).items():
                fst = str(feat.get("status", ""))
                fcls = "ok" if fst == "success" else "fail"
                msg = clip_detail(str(feat.get("message", "")), detail_max_chars)
                body_parts.append(
                    "<tr>"
                    f"<td>{html.escape(str(role))}</td>"
                    f"<td><code>{html.escape(str(fid))}</code></td>"
                    f"<td class='{fcls}'>{html.escape(fst)}</td>"
                    f"<td>{html.escape(msg)}</td>"
                    "</tr>"
                )
                subs = feat.get("subchecks") or []
                if subs:
                    body_parts.append(
                        f"<tr class='subblock'><td colspan='4'>{_html_subchecks_block(subs, probe_name_map)}</td></tr>"
                    )
        body_parts.append("</tbody></table></section>")

    body_parts.append("</div>")

    css = """
:root {
  --bg-deep: #060910;
  --bg: #0a0f18;
  --surface: rgba(16, 24, 40, 0.75);
  --surface-2: rgba(12, 18, 32, 0.9);
  --border: rgba(56, 189, 248, 0.12);
  --border-strong: rgba(56, 189, 248, 0.28);
  --accent: #22d3ee;
  --accent-soft: rgba(34, 211, 238, 0.08);
  --text: #e8edf4;
  --muted: #8b9cb0;
  --ok: #34d399;
  --ok-bg: rgba(52, 211, 153, 0.12);
  --fail: #fb7185;
  --fail-bg: rgba(251, 113, 133, 0.12);
  --mono: "JetBrains Mono", ui-monospace, monospace;
  --sans: "Inter", system-ui, -apple-system, sans-serif;
  color-scheme: dark;
}
*, *::before, *::after { box-sizing: border-box; }
html { scroll-behavior: smooth; }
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
    radial-gradient(ellipse 80% 50% at 100% 50%, rgba(99, 102, 241, 0.08), transparent 45%),
    linear-gradient(180deg, var(--bg-deep) 0%, var(--bg) 40%, var(--bg-deep) 100%);
}
body::before {
  content: "";
  position: fixed;
  inset: 0;
  background-image: linear-gradient(rgba(56, 189, 248, 0.03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(56, 189, 248, 0.03) 1px, transparent 1px);
  background-size: 48px 48px;
  pointer-events: none;
  z-index: 0;
  mask-image: radial-gradient(ellipse 90% 70% at 50% 20%, black, transparent);
}
.report-shell {
  position: relative;
  z-index: 1;
  max-width: 1120px;
  margin: 0 auto;
  padding: 2rem 1.5rem 3rem;
}
.report-header {
  margin-bottom: 1.75rem;
  padding-bottom: 1.25rem;
  border-bottom: 1px solid var(--border);
}
.header-row {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 1rem;
}
.header-brand { display: flex; align-items: flex-start; gap: 1rem; }
.brand-glyph {
  display: block;
  width: 44px;
  height: 44px;
  border-radius: 12px;
  background: linear-gradient(135deg, rgba(34, 211, 238, 0.35), rgba(99, 102, 241, 0.25));
  box-shadow: 0 0 24px rgba(34, 211, 238, 0.2), inset 0 1px 0 rgba(255,255,255,0.12);
  position: relative;
}
.brand-glyph::after {
  content: "";
  position: absolute;
  inset: 10px;
  border: 2px solid rgba(255,255,255,0.5);
  border-radius: 6px;
  transform: rotate(45deg);
}
.report-title {
  margin: 0;
  font-size: 1.65rem;
  font-weight: 700;
  letter-spacing: -0.03em;
  background: linear-gradient(92deg, #f0f4fc 0%, #a5f3fc 45%, #e0e7ff 100%);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
}
.report-subtitle { margin: 0.25rem 0 0; font-size: 0.88rem; color: var(--muted); }
.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.45rem 1rem;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  border: 1px solid var(--border-strong);
  background: var(--surface);
}
.status-pill__dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  animation: pulse 2s ease-in-out infinite;
}
.status-pill--ok { border-color: rgba(52, 211, 153, 0.45); background: var(--ok-bg); color: var(--ok); }
.status-pill--ok .status-pill__dot { background: var(--ok); box-shadow: 0 0 10px var(--ok); }
.status-pill--fail { border-color: rgba(251, 113, 133, 0.5); background: var(--fail-bg); color: var(--fail); }
.status-pill--fail .status-pill__dot { background: var(--fail); box-shadow: 0 0 10px var(--fail); }
@keyframes pulse { 50% { opacity: 0.55; } }
.report-time { margin: 1rem 0 0; font-size: 0.85rem; color: var(--muted); }
.time-label {
  display: inline-block;
  margin-right: 0.35rem;
  padding: 0.1rem 0.4rem;
  border-radius: 4px;
  background: var(--accent-soft);
  color: var(--accent);
  font-size: 0.7rem;
  font-weight: 600;
  letter-spacing: 0.05em;
}
.time-value { font-family: var(--mono); font-size: 0.82rem; color: var(--text); }
.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 0.75rem;
  margin-bottom: 1.5rem;
}
.stat-card {
  padding: 1rem 1.1rem;
  border-radius: 12px;
  border: 1px solid var(--border);
  background: var(--surface);
  backdrop-filter: blur(8px);
  box-shadow: 0 4px 24px rgba(0,0,0,0.25);
}
.stat-card--fail { border-color: rgba(251, 113, 133, 0.25); background: linear-gradient(145deg, var(--surface), var(--fail-bg)); }
.stat-card__value {
  display: block;
  font-family: var(--mono);
  font-size: 1.5rem;
  font-weight: 600;
  color: var(--accent);
  line-height: 1.2;
}
.stat-card--fail .stat-card__value { color: var(--fail); }
.stat-card__label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem 1rem;
  margin-bottom: 1.75rem;
  padding: 0.75rem 1rem;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: rgba(8, 12, 22, 0.6);
}
.toolbar-hint { font-size: 0.82rem; color: var(--muted); flex: 1; min-width: 200px; }
.toolbar-hint strong { color: var(--text); font-weight: 600; }
.btn {
  font: inherit;
  cursor: pointer;
  padding: 0.45rem 1rem;
  border-radius: 8px;
  border: 1px solid var(--border-strong);
  background: linear-gradient(180deg, rgba(34, 211, 238, 0.15), rgba(34, 211, 238, 0.05));
  color: var(--accent);
  font-size: 0.85rem;
  font-weight: 600;
  transition: box-shadow 0.15s, transform 0.1s;
}
.btn:hover { box-shadow: 0 0 20px rgba(34, 211, 238, 0.25); transform: translateY(-1px); }
.btn--ghost {
  background: transparent;
  color: var(--muted);
  border-color: var(--border);
}
.btn--ghost:hover { color: var(--text); border-color: var(--border-strong); box-shadow: none; }
.dc-card {
  margin-bottom: 1.5rem;
  border-radius: 14px;
  border: 1px solid var(--border);
  background: var(--surface);
  backdrop-filter: blur(10px);
  overflow: hidden;
  box-shadow: 0 8px 40px rgba(0,0,0,0.35);
}
.dc-card__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  padding: 1rem 1.25rem;
  background: linear-gradient(90deg, rgba(34, 211, 238, 0.06), transparent 60%);
  border-bottom: 1px solid var(--border);
}
.dc-title { margin: 0; display: flex; flex-direction: column; gap: 0.15rem; }
.dc-title__label { font-size: 0.65rem; text-transform: uppercase; letter-spacing: 0.14em; color: var(--muted); }
.dc-title__name { font-size: 1.2rem; font-weight: 700; letter-spacing: -0.02em; color: var(--text); }
.dc-badge {
  padding: 0.35rem 0.85rem;
  border-radius: 8px;
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
}
.dc-badge--ok { background: var(--ok-bg); color: var(--ok); border: 1px solid rgba(52, 211, 153, 0.35); }
.dc-badge--fail { background: var(--fail-bg); color: var(--fail); border: 1px solid rgba(251, 113, 133, 0.35); }
.dc-card > p.err {
  margin: 0 1.25rem 1rem;
  padding: 0.75rem 1rem;
  border-radius: 8px;
  background: var(--fail-bg);
  border: 1px solid rgba(251, 113, 133, 0.35);
  font-size: 0.9rem;
}
table.main, table.subtable {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.9rem;
  margin: 0;
}
table.main th, table.main td { padding: 0.65rem 1rem; border-bottom: 1px solid var(--border); }
table.main thead th {
  text-align: left;
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--muted);
  background: var(--surface-2);
  border-bottom: 1px solid var(--border-strong);
}
table.main tbody tr:hover td { background: rgba(34, 211, 238, 0.04); }
table.main td code { font-family: var(--mono); font-size: 0.82rem; color: var(--accent); }
.ok { color: var(--ok); font-weight: 700; }
.fail { color: var(--fail); font-weight: 700; }
.err { color: var(--fail); }
table.subtable { font-size: 0.84rem; background: rgba(6, 10, 18, 0.5); border-radius: 8px; overflow: hidden; }
table.subtable th, table.subtable td { padding: 0.5rem 0.65rem; border: 1px solid var(--border); }
table.subtable thead th { background: rgba(34, 211, 238, 0.06); color: var(--muted); font-size: 0.65rem; }
tr.sub td { font-size: 0.82rem; color: #c5d0dc; }
td.subname { color: #9fb0c4 !important; font-family: var(--mono); font-size: 0.78rem; }
tr.subblock td { padding: 0 0 0.75rem 0; border: none; background: transparent; }
.subchecks-wrap { padding: 0.5rem 0 0.25rem; }
.probe-card {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 0.65rem 0.85rem 0.85rem;
  margin-bottom: 0.65rem;
  background: rgba(4, 8, 16, 0.45);
}
h4.probe-h { font-size: 0.8rem; margin: 0 0 0.5rem; font-weight: 600; color: var(--muted); }
h4.probe-h code { color: var(--accent); }
.detail-pre {
  max-height: 16rem;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
  font-family: var(--mono);
  font-size: 0.76rem;
  line-height: 1.45;
  margin: 0.5rem 0 0;
  padding: 0.75rem;
  border-radius: 8px;
  background: rgba(0, 0, 0, 0.35);
  border: 1px solid var(--border);
  color: #b8d4e8;
}
details.detail-fold > summary { cursor: pointer; color: var(--accent); font-size: 0.82rem; }
details.subchecks-panel {
  margin: 0.5rem 0 0 0;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: rgba(6, 10, 18, 0.65);
}
details.subchecks-panel > summary.subchecks-panel-sum {
  cursor: pointer;
  padding: 0.75rem 1rem;
  font-weight: 600;
  font-size: 0.85rem;
  list-style: none;
  color: var(--text);
}
.subcount {
  display: inline-block;
  margin: 0 0.15rem;
  padding: 0.1rem 0.45rem;
  border-radius: 6px;
  font-family: var(--mono);
  font-size: 0.8rem;
  background: var(--accent-soft);
  color: var(--accent);
}
details.subchecks-panel > summary::-webkit-details-marker { display: none; }
details.subchecks-panel > summary::before {
  content: "▸";
  display: inline-block;
  margin-right: 0.5rem;
  color: var(--accent);
  transition: transform 0.2s;
}
details.subchecks-panel[open] > summary::before { transform: rotate(90deg); }
details.subchecks-panel[open] > summary.subchecks-panel-sum {
  border-bottom: 1px solid var(--border);
  background: rgba(34, 211, 238, 0.05);
}
.subchecks-panel-body { padding: 0.65rem 0.75rem 0.85rem; }
.detail-inline { font-family: var(--mono); font-size: 0.78rem; color: #a8c4da; }
.latency-pill {
  display: inline-block; padding: 0.12em 0.5em; border-radius: 5px;
  font-family: var(--mono); font-size: 0.75rem; font-weight: 600; white-space: nowrap;
}
.latency-good { background: var(--ok-bg); color: var(--ok); }
.latency-warn { background: rgba(245, 158, 11, 0.15); color: #f59e0b; }
.latency-slow { background: var(--fail-bg); color: var(--fail); }
.report-footer {
  margin-top: 2.5rem;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
  font-size: 0.82rem;
  color: var(--muted);
}
.report-footer code { color: var(--accent); font-family: var(--mono); font-size: 0.8rem; }
@media (max-width: 560px) {
  .report-shell { padding: 1.25rem 1rem 2rem; }
  .report-title { font-size: 1.35rem; }
}
"""
    _report_script = """
<script>
(function () {
  function qsa(sel) { return Array.prototype.slice.call(document.querySelectorAll(sel)); }
  function setOpen(sel, open) {
    qsa(sel).forEach(function (el) { el.open = open; });
  }
  var ex = document.getElementById("subchecks-expand-all");
  var cl = document.getElementById("subchecks-collapse-all");
  if (ex) ex.addEventListener("click", function () {
    setOpen("details.subchecks-panel", true);
    setOpen("details.detail-fold", true);
  });
  if (cl) cl.addEventListener("click", function () {
    setOpen("details.subchecks-panel", false);
    setOpen("details.detail-fold", false);
  });
})();
</script>
"""
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<meta name='color-scheme' content='dark'>"
        "<link rel='preconnect' href='https://fonts.googleapis.com'>"
        "<link rel='preconnect' href='https://fonts.gstatic.com' crossorigin>"
        "<link href='https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400;600&display=swap' rel='stylesheet'>",
        f"<title>{html.escape(title)}</title><style>{css}</style></head><body>",
        *body_parts,
        "<footer class='report-footer'><p>Companion <code>.json</code> / <code>.yaml</code> exports "
        "contain the full machine-readable report.</p></footer>",
        _report_script,
        "</body></html>",
    ]
    return "".join(parts)


def _write_xlsx(
    report: dict[str, Any],
    base_dir: Path,
    stem: str,
    *,
    detail_max_chars: int = 500,
) -> Path | None:
    try:
        from openpyxl import Workbook
    except ImportError:
        return None
    path = base_dir / f"{stem}.xlsx"
    wb = Workbook()
    ws = wb.active
    ws.title = "summary"
    ws.append(["key", "value", "detail", ""])
    ws.append(["status", report.get("status", ""), "", ""])
    for dc_id, dc_body in (report.get("dcs") or {}).items():
        ws.append([f"dc:{dc_id}", dc_body.get("status", ""), "", ""])
        for role, rbody in (dc_body.get("roles") or {}).items():
            ws.append([f"  role:{role}", rbody.get("status", ""), "", ""])
            for fid, feat in (rbody.get("features") or {}).items():
                ws.append(
                    [
                        f"    {fid}",
                        feat.get("status", ""),
                        clip_detail(str(feat.get("message", "")), detail_max_chars),
                        "",
                    ]
                )
    wb.save(path)
    return path
