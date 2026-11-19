#!/usr/bin/env python3
"""
Run a command on **probe** host(s) via SSH, or run **probe-target** features from ``verify.yaml`` for a DC.

Examples:
  # Ad hoc: every probe for nam + dfwl2
  dns-eyes probe --region nam --dc dfwl2 -- dig @192.0.2.10 hostname.bind ch txt

  # Matrix (no remote command): same probe checks as cli_verify for this DC (ns/ens per verify.yaml)
  dns-eyes probe --dc dfwl2

  # Matrix: narrow probes to specific region
  dns-eyes probe --dc dfwl2 --region dfwl2

  # Anycast (DC-less) with region filter and custom queries
  dns-eyes probe --anycast 192.0.2.10 --region nrt --queries "service.example.com +vc"
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from dns_eyes.agents.ssh_exec import probe_ssh_prefix
from dns_eyes.checks.base import FeatureContext
from dns_eyes.config.loader import resolve_ssh_profiles_path, resolve_verify_yaml_path
from dns_eyes.config.verify_config import normalize_cli_probe_region
from dns_eyes.engine.runner import run_verify_matrix_for_dc
from dns_eyes.targets.profiles import load_ssh_profiles, ssh_target_spec
from dns_eyes.utils.progress import make_debug_logger


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SSH on probe host(s), or run verify.yaml probe-target features for a DC."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="SSH profiles YAML (default: VERIFICATION_SSH_PROFILES or config/ssh_profiles.yaml)",
    )
    parser.add_argument(
        "--verify-config",
        type=Path,
        default=None,
        help="verify.yaml (default: VERIFICATION_VERIFY_CONFIG or config/verify.yaml); used when no remote command.",
    )
    parser.add_argument("--region", help="Probe region filter (e.g. nam, nrt, sjc,dfw). Applies to all modes.")
    parser.add_argument("--dc", help="DC code (e.g. dfwl2). Required for matrix mode or ad hoc with --region.")
    parser.add_argument(
        "--anycast",
        default=None,
        help="Anycast VIP(s) comma-separated (e.g. 192.0.2.10,198.51.100.8). "
        "Enables DC-less anycast probe mode; no --dc required.",
    )
    parser.add_argument(
        "--features",
        default=None,
        help="Comma-separated probe feature IDs for anycast mode (default: all probe features).",
    )
    parser.add_argument(
        "--label",
        default=None,
        help="Label for the anycast run (default: 'anycast').",
    )
    parser.add_argument(
        "--queries",
        default=None,
        help="Comma-separated custom DNS queries for resolver features "
        "(e.g. 'service.example.com +vc,example.com'). Overrides verify.yaml resolver_queries.",
    )
    parser.add_argument("--host", default=None, help="Single host override (ad hoc mode only).")
    parser.add_argument(
        "--first-only",
        action="store_true",
        help="Ad hoc: only the first resolved probe.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repo root with dc/ (matrix mode; default: discover from CWD).",
    )
    parser.add_argument(
        "--dc-root",
        type=Path,
        default=None,
        help="Path to the dc/ directory when DC data lives in a separate repo, e.g. /path/to/other-repo/dc "
        "(default: VERIFICATION_DC_ROOT env or dc_root in verify.yaml; falls back to --repo-root).",
    )
    parser.add_argument(
        "--no-preflight",
        action="store_true",
        help="Matrix mode: skip SSH preflight (use all probes from verify resolution; may hang on dead hosts).",
    )
    parser.add_argument("--quiet", action="store_true", help="Matrix mode: JSON report only on stdout.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Matrix mode: debug SSH to stderr.")
    parser.add_argument(
        "remote",
        nargs=argparse.REMAINDER,
        help="Remote command after -- (ad hoc). Omit to run probe features from verify.yaml for --dc.",
    )
    args = parser.parse_args(argv)

    remote = list(args.remote)
    if remote and remote[0] == "--":
        remote = remote[1:]

    cfg = resolve_ssh_profiles_path(args.config)

    if args.anycast and not remote:
        return _run_anycast_mode(args, cfg)

    if not remote:
        return _run_matrix_mode(args, cfg)

    if args.host and (args.region or args.dc):
        print("note: --region/--dc ignored when --host is set", file=sys.stderr)
    if not args.host and (not args.region or not args.dc):
        print("error: provide --region and --dc, or use --host", file=sys.stderr)
        return 2

    probe, _infoblox = load_ssh_profiles(cfg)

    if args.host:
        pairs = [(args.host, None)]
    else:
        reg = args.region.strip()
        if reg.lower() == "all":
            pairs = probe.all_probe_hosts_for_dc(args.dc)
        else:
            try:
                pairs = list(probe.resolve_hosts(reg, args.dc))
            except KeyError as e:
                print(f"error: {e}", file=sys.stderr)
                return 2
        if not pairs:
            print("error: no probe hosts for this region/dc", file=sys.stderr)
            return 2
        if args.first_only:
            pairs = [pairs[0]]

    last_rc = 0
    for i, (host, uov) in enumerate(pairs, start=1):
        if len(pairs) > 1:
            print(f"[cli_probe] ({i}/{len(pairs)}) {host}", file=sys.stderr)
        user = uov if uov is not None else probe.user
        target = ssh_target_spec(user, host)
        secret = probe.sshpass_secret()
        cmd = [*probe_ssh_prefix(probe, host=host, secret=secret), target, "--", *remote]
        env = None
        if secret:
            if not shutil.which("sshpass"):
                print("error: sshpass not found but password is configured", file=sys.stderr)
                return 127
            env = os.environ.copy()
            env["SSHPASS"] = secret
            cmd = ["sshpass", "-e", *cmd]
        rc = subprocess.call(cmd, env=env)
        if rc != 0:
            last_rc = rc

    return last_rc


def _run_anycast_mode(args: argparse.Namespace, ssh_profiles: Path) -> int:
    """DC-less probe run: specify --anycast VIPs and --region, run probe features directly."""
    raw_anycast = [a.strip() for a in args.anycast.split(",") if a.strip()]
    if not raw_anycast:
        print("error: --anycast requires at least one IP address", file=sys.stderr)
        return 2

    probe_prof, ib_prof = load_ssh_profiles(ssh_profiles)

    pr_spec = normalize_cli_probe_region(args.region)
    if not pr_spec:
        pr_spec = "all"
    try:
        probe_hosts = probe_prof.expand_probe_targets("_anycast_", pr_spec)
    except (KeyError, ValueError) as e:
        print(f"error: cannot resolve probes for --region {pr_spec!r}: {e}", file=sys.stderr)
        return 2
    if not probe_hosts:
        print(f"error: no probe hosts resolved for --region {pr_spec!r}", file=sys.stderr)
        return 2

    from dns_eyes.checks.registry import default_feature_targets

    feat_ids: list[str]
    if args.features:
        feat_ids = [f.strip() for f in args.features.split(",") if f.strip()]
    elif getattr(args, "queries", None):
        feat_ids = ["probe_dig_resolver_tcp"]
    else:
        feat_ids = default_feature_targets()["probe"]

    from dns_eyes.checks.registry import get as get_feature

    for fid in feat_ids:
        try:
            target, _ = get_feature(fid)
        except KeyError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        if target != "probe":
            print(f"error: feature {fid!r} is not a probe feature (target={target!r})", file=sys.stderr)
            return 2

    label = args.label or "anycast"

    vpath = resolve_verify_yaml_path(args.verify_config)

    options: dict[str, Any] = {}
    detail_max_chars = 500
    probe_concurrency = 5
    output_dir: Path | None = None
    if vpath.is_file():
        from dns_eyes.config.verify_config import load_verify_config

        try:
            vcfg = load_verify_config(vpath)
            detail_max_chars = vcfg.output.detail_max_chars
            probe_concurrency = vcfg.probe_concurrency
            output_dir = vcfg.output.directory
            for _dc_name, dc_plan in vcfg.dcs.items():
                for _role_name, rplan in dc_plan.roles.items():
                    if rplan.options:
                        options = dict(rplan.options)
                        break
                if options:
                    break
        except Exception:
            pass

    if getattr(args, "queries", None):
        custom_q = [q.strip() for q in args.queries.split(",") if q.strip()]
        if custom_q:
            options["resolver_queries"] = custom_q

    if not args.quiet:
        print(
            f"[anycast mode] anycast={raw_anycast} probes={len(probe_hosts)} features={feat_ids} region={pr_spec!r}",
            file=sys.stderr,
        )

    if not args.no_preflight:
        import subprocess as _sp

        if not args.quiet:
            print(
                f"[preflight] checking {len(probe_hosts)} probe host(s)...",
                file=sys.stderr,
            )
        from dns_eyes.agents.ssh_exec import run_probe_ssh

        passed: list[tuple[str, str | None]] = []
        for i, (host, uov) in enumerate(probe_hosts, 1):
            if not args.quiet:
                print(f"[preflight] ({i}/{len(probe_hosts)}) probe {host}", file=sys.stderr)
            try:
                proc = run_probe_ssh(probe_prof, host, user_override=uov, remote_argv=["true"], timeout=20)
                if proc.returncode == 0:
                    passed.append((host, uov))
                else:
                    if not args.quiet:
                        print(f"  ✗ SSH failed rc={proc.returncode}", file=sys.stderr)
            except _sp.TimeoutExpired:
                if not args.quiet:
                    print("  ✗ SSH timed out", file=sys.stderr)
        if not passed:
            print("error: preflight: all probe hosts failed SSH", file=sys.stderr)
            return 3
        if not args.quiet and len(passed) < len(probe_hosts):
            print(
                f"[preflight] {len(passed)}/{len(probe_hosts)} probe(s) passed",
                file=sys.stderr,
            )
        probe_hosts = passed

    from dns_eyes.agents.pool import clamp_probe_workers
    from dns_eyes.engine.step_estimate import estimate_feature_steps
    from dns_eyes.utils.progress import ProgressTracker, make_debug_logger

    dbg = make_debug_logger(True, stream=sys.stderr) if args.verbose else None
    verbose_progress = bool(dbg) or os.environ.get("VERIFICATION_PROGRESS_VERBOSE", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )

    total_steps = 0
    for fid in feat_ids:
        total_steps += estimate_feature_steps(
            fid,
            num_instances=0,
            num_probes=len(probe_hosts),
            options=options,
            role="probe",
            num_anycast=len(raw_anycast),
            anycast_addresses=raw_anycast,
        )
    progress: ProgressTracker | None = None
    if total_steps > 0 and not args.quiet:
        progress = ProgressTracker(total_steps, stream=sys.stdout)

    workers = clamp_probe_workers(probe_concurrency, len(probe_hosts))

    ib_default = ib_prof.default
    feats_out: dict[str, Any] = {}
    any_failed = False

    for fid in feat_ids:
        _, fn = get_feature(fid)
        ctx = FeatureContext(
            dc=label,
            role="probe",
            repo_root=Path.cwd(),
            compute_data={},
            instances=[],
            probe_profile=probe_prof,
            infoblox_profile=ib_default,
            probe_hosts=probe_hosts,
            anycast=raw_anycast[0] if raw_anycast else None,
            options=options,
            anycast_list=raw_anycast,
            progress=progress,
            debug=dbg,
            verbose_progress=verbose_progress,
            detail_max_chars=detail_max_chars,
            probe_concurrency=workers,
        )
        result = fn(ctx)
        feats_out[fid] = result.as_dict()
        if result.status not in ("success", "skipped"):
            any_failed = True

    report_status = "failure" if any_failed else "success"
    report: dict[str, Any] = {
        "status": report_status,
        "dcs": {
            label: {
                "dc": label,
                "status": report_status,
                "roles": {
                    "probe": {
                        "status": report_status,
                        "features": feats_out,
                    }
                },
            }
        },
    }

    report_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.quiet:
        print(report_text, end="")
        return 0 if report_status == "success" else 1

    from dns_eyes.report.output_text import print_progress_hint, print_verify_summary

    print_verify_summary(report)
    print_progress_hint()

    if vpath.is_file() and output_dir:
        from dns_eyes.report.report_export import write_verify_report_files_from_path

        written = write_verify_report_files_from_path(
            vpath,
            report,
            dc=label,
            repo_root=args.repo_root,
        )
        if written:
            print("\n--- Report files ---\n")
            for w in written:
                print(f"  {w}")
        return 0 if report_status == "success" else 1

    print("\n--- Report (JSON) ---\n")
    print(report_text, end="")
    return 0 if report_status == "success" else 1


def _run_matrix_mode(args: argparse.Namespace, ssh_profiles: Path) -> int:
    if not args.dc:
        print("error: --dc is required when not passing a remote command (verify matrix mode)", file=sys.stderr)
        return 2
    if args.host:
        print(
            "error: do not use --host in matrix mode; use ad hoc mode with a remote command after --", file=sys.stderr
        )
        return 2
    if args.first_only:
        print("error: --first-only applies only to ad hoc mode", file=sys.stderr)
        return 2
    probe_region_override = normalize_cli_probe_region(args.region)
    if probe_region_override and not args.quiet:
        print(
            f"note: --region {probe_region_override!r} overrides verify.yaml probe_region for probe SSH targets.",
            file=sys.stderr,
        )

    vpath = resolve_verify_yaml_path(args.verify_config)
    if not vpath.is_file():
        print(f"error: verify config not found: {vpath}", file=sys.stderr)
        return 2

    def _pf(msg: str) -> None:
        if not args.quiet:
            print(msg, flush=True)

    dbg = make_debug_logger(True, stream=sys.stderr) if args.verbose else None
    rc, report, _ = run_verify_matrix_for_dc(
        vpath,
        args.dc,
        ssh_profiles,
        repo_root=args.repo_root,
        target_filter=frozenset({"probe"}),
        run_preflight=not args.no_preflight,
        preflight_progress=_pf if not args.quiet else None,
        progress_stream=None if args.quiet else sys.stdout,
        debug=dbg,
        probe_region_override=probe_region_override,
        dc_root_override=args.dc_root,
    )

    if rc == 2:
        err = report.get("error", report)
        print(f"error: {err}", file=sys.stderr)
        return 2
    if rc == 3:
        err = report.get("error", "preflight: all SSH targets failed")
        print(f"error: {err}", file=sys.stderr)
        return 3

    report_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    from dns_eyes.report.report_export import write_verify_report_files_from_path

    written = write_verify_report_files_from_path(
        vpath,
        report,
        dc=args.dc,
        repo_root=args.repo_root,
    )
    if args.quiet:
        print(report_text, end="")
        return 0 if report.get("status") == "success" else 1

    from dns_eyes.report.output_text import print_progress_hint, print_verify_summary

    print_verify_summary(report)
    print_progress_hint()
    if written:
        print("\n--- Report files ---\n")
        for w in written:
            print(f"  {w}")
    else:
        print("\n--- Report (JSON) ---\n")
        print(report_text, end="")
    return 0 if report.get("status") == "success" else 1


if __name__ == "__main__":
    raise SystemExit(main())
