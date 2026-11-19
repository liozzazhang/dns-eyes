#!/usr/bin/env python3
"""
Run NIOS CLI on **vNIOS** via SSH, or run **infoblox-target** features from ``verify.yaml`` for a DC.

Examples:
  python -m verification.cli_infoblox --dc dfwl2 --instance NS101 -- show bgp summary
  python -m verification.cli_infoblox --dc dfwl2 -- show status

  # Matrix: same Infoblox-side checks as cli_verify (bgp/bfd per verify.yaml)
  python -m verification.cli_infoblox --dc dfwl2 \\
    --verify-config config/verify.yaml

  # Matrix: only one instance (all infoblox features that apply to that host)
  python -m verification.cli_infoblox --dc dfwl2 --instance NS101 \\
    --verify-config config/verify.yaml
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dns_eyes.agents.ssh_exec import run_infoblox_ssh
from dns_eyes.engine.runner import run_verify_matrix_for_dc
from dns_eyes.targets.compute import (
    find_instance_for_cli,
    list_instances_union_verify,
    management_ip,
    resolve_dc_data_root,
)
from dns_eyes.targets.profiles import load_ssh_profiles
from dns_eyes.utils.progress import make_debug_logger


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SSH to Infoblox vNIOS (ad hoc command), or run verify.yaml infoblox-target features for a DC."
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
        help="verify.yaml (matrix mode); default VERIFICATION_VERIFY_CONFIG or config/verify.yaml",
    )
    parser.add_argument("--dc", required=True, help="DC code (e.g. dfwl2 lab).")
    parser.add_argument(
        "--instance",
        default=None,
        help="Limit to this instance_name: ad hoc (SSH target list) or matrix mode (only this host's Infoblox features).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root containing dc/ (default: discover from CWD).",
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
        help="Matrix mode: skip SSH preflight.",
    )
    parser.add_argument("--quiet", action="store_true", help="Matrix mode: JSON only on stdout.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Matrix mode: debug to stderr.")
    parser.add_argument(
        "remote",
        nargs=argparse.REMAINDER,
        help="NIOS CLI after -- (ad hoc). Omit to run infoblox features from verify.yaml.",
    )
    args = parser.parse_args(argv)

    remote = list(args.remote)
    if remote and remote[0] == "--":
        remote = remote[1:]

    from dns_eyes.config.loader import resolve_ssh_profiles_path, resolve_verify_yaml_path

    cfg = resolve_ssh_profiles_path(args.config)

    if not remote:
        return _run_matrix_mode(args, cfg)

    _probe, ib = load_ssh_profiles(cfg)
    vpath = resolve_verify_yaml_path(args.verify_config)
    vpath = vpath if vpath.is_file() else None

    cli_dc_root = args.dc_root
    if cli_dc_root is None and vpath is not None:
        from dns_eyes.config.verify_config import load_verify_config

        _vcfg = load_verify_config(vpath)
        cli_dc_root = _vcfg.dc_root
    root = resolve_dc_data_root(cli_dc_root, args.repo_root)

    if args.instance:
        instances = [find_instance_for_cli(root, args.dc, args.instance, vpath)]
    else:
        instances = list_instances_union_verify(root, args.dc, vpath)
        if not instances:
            print(
                f"error: no instances for dc={args.dc!r} (check dc/{args.dc.lower()}/compute.yaml and verify.yaml)",
                file=sys.stderr,
            )
            return 2

    remote_line = " ".join(remote)
    last_rc = 0
    for idx, inst in enumerate(instances, start=1):
        name = str(inst.get("instance_name", ""))
        mgmt = management_ip(inst)
        if len(instances) > 1:
            print(f"[cli_infoblox] ({idx}/{len(instances)}) {name} {mgmt}", file=sys.stderr)
        proc = run_infoblox_ssh(ib.for_dc(args.dc), mgmt, remote_line, timeout=None)
        out = proc.stdout or ""
        if out:
            sys.stdout.write(out)
        if proc.returncode == 0 and not out.strip() and len(instances) == 1:
            print(
                "[cli_infoblox] exit 0 but no output captured "
                "(NIOS expects CLI stdin; see dns_eyes.agents.ssh_exec.run_infoblox_ssh).",
                file=sys.stderr,
            )
        if proc.returncode != 0:
            last_rc = proc.returncode
        if len(instances) > 1 and idx < len(instances):
            sys.stdout.write("\n")

    return last_rc


def _run_matrix_mode(args: argparse.Namespace, ssh_profiles: Path) -> int:
    from dns_eyes.config.loader import resolve_verify_yaml_path

    vpath = resolve_verify_yaml_path(args.verify_config)
    if not vpath.is_file():
        print(f"error: verify config not found: {vpath}", file=sys.stderr)
        return 2

    if args.instance:
        from dns_eyes.config.verify_config import load_verify_config as _lvc

        _vc = _lvc(vpath)
        _dcr = args.dc_root if args.dc_root is not None else _vc.dc_root
        root = resolve_dc_data_root(_dcr, args.repo_root)
        try:
            find_instance_for_cli(root, args.dc, args.instance, vpath)
        except KeyError as e:
            print(f"error: {e}", file=sys.stderr)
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
        target_filter=frozenset({"infoblox"}),
        run_preflight=not args.no_preflight,
        preflight_progress=_pf if not args.quiet else None,
        progress_stream=None if args.quiet else sys.stdout,
        debug=dbg,
        instance_name_filter=args.instance,
        dc_root_override=args.dc_root,
    )

    if rc == 2:
        print(f"error: {report.get('error', report)}", file=sys.stderr)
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
