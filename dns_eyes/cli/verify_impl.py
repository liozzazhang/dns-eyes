#!/usr/bin/env python3
"""
Run verification plan (DC → role → features) with preflight, progress, and report files.

Example:
  python -m verification.cli_verify --dc dfw14 \\
    --verify-config config/verify.yaml \\
    --ssh-profiles config/ssh_profiles.yaml
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dns_eyes.config.verify_config import load_verify_config, normalize_cli_probe_region
from dns_eyes.engine.preflight import (
    format_preflight_table,
    preflight_all_targets_failed,
    preflight_pass_sets,
    run_preflight,
)
from dns_eyes.engine.runner import format_run_plan, run_verify_file
from dns_eyes.engine.step_estimate import estimate_dc_steps_for_run
from dns_eyes.report.output_text import print_progress_hint, print_verify_summary
from dns_eyes.report.report_export import write_verify_report_files
from dns_eyes.targets.compute import load_compute_for_verify, repo_root_from, resolve_dc_data_root
from dns_eyes.targets.profiles import load_ssh_profiles
from dns_eyes.utils.progress import make_debug_logger


def _parse_formats(s: str | None) -> list[str] | None:
    if not s:
        return None
    return [x.strip().lower() for x in s.split(",") if x.strip()]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Run DC verification matrix (roles × features).")
    p.add_argument(
        "--verify-config",
        type=Path,
        default=None,
        help="Plan YAML (default: VERIFICATION_VERIFY_CONFIG or config/verify.yaml)",
    )
    p.add_argument(
        "--ssh-profiles",
        type=Path,
        dest="ssh_profiles",
        default=None,
        help="SSH profiles YAML (default: VERIFICATION_SSH_PROFILES or config/ssh_profiles.yaml)",
    )
    p.add_argument("--dc", default=None, help="Run only this DC (must exist under dcs:).")
    p.add_argument("--repo-root", type=Path, default=None, help="Repo root (parent of dc/).")
    p.add_argument(
        "--dc-root",
        type=Path,
        default=None,
        help="Path to the dc/ directory when DC data lives in a separate repo, e.g. /path/to/other-repo/dc "
        "(default: VERIFICATION_DC_ROOT env or dc_root in verify.yaml; falls back to --repo-root).",
    )
    p.add_argument(
        "--json",
        type=Path,
        default=None,
        help="Write full report JSON to this path (optional extra copy).",
    )
    p.add_argument(
        "--report-dir",
        type=Path,
        default=None,
        help="Override verify.yaml output.directory for report files.",
    )
    p.add_argument(
        "--report-formats",
        default=None,
        help="Override output formats (comma-separated: json,yaml,html,xlsx).",
    )
    p.add_argument("--quiet", action="store_true", help="Stdout: JSON only; skip preflight/plan/progress text.")
    p.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Debug log (SSH detail) to stderr; default output stays on stdout.",
    )
    p.add_argument(
        "--region",
        default=None,
        metavar="SPEC",
        help="Override probe host selection (same rules as verify.yaml probe_region: nam, dfw, dfw14, a/b, …). "
        "Default: use defaults.probe_region / per-role probe_region.",
    )
    args = p.parse_args(argv)

    from dns_eyes.config.loader import resolve_ssh_profiles_path, resolve_verify_yaml_path

    ssh = resolve_ssh_profiles_path(args.ssh_profiles)
    vcfg_path = resolve_verify_yaml_path(args.verify_config)
    if not vcfg_path.is_file():
        print(f"error: verify config not found: {vcfg_path}", file=sys.stderr)
        return 2

    vcfg = load_verify_config(vcfg_path)
    if args.dc_root is not None:
        vcfg.dc_root = args.dc_root
    dc_data_root = resolve_dc_data_root(vcfg.dc_root, args.repo_root)
    try:
        report_root = repo_root_from(args.repo_root)
    except FileNotFoundError:
        report_root = (args.repo_root or Path.cwd()).resolve()
    probe_region_override = normalize_cli_probe_region(args.region)

    probe_prof, ib_prof = load_ssh_profiles(ssh)

    dcs = vcfg.dcs
    if args.dc:
        dc_l = args.dc.lower()
        if dc_l not in dcs:
            print(f"error: DC {args.dc!r} not in verify config (have: {sorted(dcs)})", file=sys.stderr)
            return 2
        dcs = {dc_l: dcs[dc_l]}

    def _pf_progress(msg: str) -> None:
        if not args.quiet:
            print(msg, flush=True)

    if probe_region_override and not args.quiet:
        print(
            f"note: --region {probe_region_override!r} overrides verify.yaml probe_region for probe SSH targets.",
            flush=True,
        )

    preflight_filters: dict[str, tuple[set[tuple[str, str | None]], set[str]]] = {}
    for plan in dcs.values():
        if not args.quiet:
            print(f"\n=== Preflight: DC={plan.dc} ===", flush=True)
        rows = run_preflight(
            dc_plan=plan,
            probe_prof=probe_prof,
            ib_prof=ib_prof,
            repo_root=dc_data_root,
            progress=_pf_progress,
            vcfg=vcfg,
            probe_region_override=probe_region_override,
        )
        if not args.quiet:
            print()
            print(format_preflight_table(rows))
            print()
        if preflight_all_targets_failed(rows):
            print(
                "error: preflight failed for every target (probe + Infoblox). "
                "Fix SSH/VPN, proxy_jump, or credentials; or run `python -m verification.cli_preflight --dc ...` only.",
                file=sys.stderr,
            )
            return 3
        preflight_filters[plan.dc] = preflight_pass_sets(rows)

    if not args.quiet:
        for plan in dcs.values():
            compute = load_compute_for_verify(dc_data_root, plan.dc)
            pprobe, pmgmt = preflight_filters[plan.dc]
            total = estimate_dc_steps_for_run(
                plan,
                vcfg,
                compute=compute,
                probe_prof=probe_prof,
                passed_probe_keys=pprobe,
                passed_mgmt_ips=pmgmt,
                probe_region_override=probe_region_override,
            )
            print(
                format_run_plan(
                    plan,
                    vcfg,
                    compute,
                    probe_prof,
                    total_steps=total,
                    passed_probe_keys=pprobe,
                    passed_mgmt_ips=pmgmt,
                    probe_region_override=probe_region_override,
                )
            )
            print()

    debug = make_debug_logger(args.verbose, stream=sys.stderr)
    report = run_verify_file(
        vcfg,
        dc_filter=args.dc,
        repo_root=args.repo_root,
        ssh_profiles_path=ssh,
        progress_stream=sys.stdout if not args.quiet else None,
        debug=debug if args.verbose else None,
        preflight_filters=preflight_filters,
        probe_region_override=probe_region_override,
    )

    report_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    fmt_override = _parse_formats(args.report_formats)
    formats = fmt_override if fmt_override else list(vcfg.output.formats)
    written = write_verify_report_files(
        vcfg,
        report,
        dc=args.dc,
        repo_root=report_root,
        report_dir_override=args.report_dir,
        report_formats=formats,
    )
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(report_text, encoding="utf-8")
        if args.json not in written:
            written.append(args.json)

    if args.quiet:
        print(report_text, end="")
        return 0 if report["status"] == "success" else 1

    print_verify_summary(report)
    print_progress_hint()
    if written:
        print("\n--- Report files ---\n")
        for w in written:
            print(f"  {w}")
    else:
        print("\n--- Report (JSON) ---\n")
        print(report_text, end="")
    return 0 if report["status"] == "success" else 1


if __name__ == "__main__":
    raise SystemExit(main())
