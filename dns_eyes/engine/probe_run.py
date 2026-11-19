"""DC-less anycast probe run, executed by the portal's Probe console.

The portal launches this module as a subprocess
(``python -m dns_eyes.engine.probe_run --anycast ...``) and parses its text
output, so a long SSH fan-out never blocks the API worker.

Probe hosts come from ``ssh_profiles.yaml`` overlaid with the probes
registered in the portal database; ``password_secret_ref`` /
``key_secret_ref`` resolve against the portal's encrypted secrets.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from dns_eyes.checks.base import FeatureContext
from dns_eyes.config.verify_config import normalize_cli_probe_region
from dns_eyes.engine.runner import _apply_db_probe_hosts
from dns_eyes.targets.profiles import empty_ssh_profiles, load_ssh_profiles, set_secret_resolver


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run probe features against anycast VIPs (no DC required).")
    parser.add_argument("--anycast", required=True, help="Anycast VIP(s), comma-separated.")
    parser.add_argument("--region", default="all", help="Probe region filter (e.g. all, nam, sjc,dfw).")
    parser.add_argument("--features", default=None, help="Comma-separated probe feature IDs (default: all).")
    parser.add_argument("--label", default=None, help="Label for the run (default: 'anycast').")
    parser.add_argument("--queries", default=None, help="Comma-separated DNS queries; overrides resolver_queries.")
    parser.add_argument("--ssh-profiles", type=Path, required=True, help="ssh_profiles.yaml path.")
    parser.add_argument("--verify-config", type=Path, default=None, help="verify.yaml path (output options).")
    parser.add_argument("--store-db", type=Path, default=None, help="Portal SQLite DB (probes and secrets).")
    parser.add_argument("--no-preflight", action="store_true", help="Skip the SSH reachability check.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug SSH to stderr.")
    return parser.parse_args(argv)


def _attach_portal_store(probe_prof: Any, db_path: Path | None, ssh_profiles: Path) -> None:
    """Overlay DB probes and install the DB secret resolver."""
    if db_path is None or not db_path.is_file():
        return
    from dns_eyes.security.db_secrets import resolve_db_secret
    from dns_eyes.security.secret_box import SecretBoxError, default_key_file_for_config_dir, load_secret_box
    from dns_eyes.store.sqlite import SQLiteStore

    store = SQLiteStore(db_path)
    try:
        box = load_secret_box(key_file=default_key_file_for_config_dir(ssh_profiles.parent))
    except SecretBoxError:
        box = None

    def resolver(name: str) -> str | None:
        return resolve_db_secret(store, box, name)

    set_secret_resolver(resolver)
    _apply_db_probe_hosts(probe_prof, store, resolver)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    raw_anycast = [a.strip() for a in args.anycast.split(",") if a.strip()]
    if not raw_anycast:
        print("error: --anycast requires at least one IP address", file=sys.stderr)
        return 2

    if args.ssh_profiles.is_file():
        probe_prof, ib_prof = load_ssh_profiles(args.ssh_profiles)
    else:
        probe_prof, ib_prof = empty_ssh_profiles()
    _attach_portal_store(probe_prof, args.store_db, args.ssh_profiles)

    pr_spec = normalize_cli_probe_region(args.region) or "all"
    try:
        probe_hosts = probe_prof.expand_probe_targets("_anycast_", pr_spec)
    except (KeyError, ValueError) as e:
        print(f"error: cannot resolve probes for --region {pr_spec!r}: {e}", file=sys.stderr)
        return 2
    if not probe_hosts:
        print(f"error: no probe hosts resolved for --region {pr_spec!r}", file=sys.stderr)
        return 2

    from dns_eyes.checks.registry import default_feature_targets
    from dns_eyes.checks.registry import get as get_feature

    if args.features:
        feat_ids = [f.strip() for f in args.features.split(",") if f.strip()]
    elif args.queries:
        feat_ids = ["probe_dig_resolver_tcp"]
    else:
        feat_ids = default_feature_targets()["probe"]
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
    vpath = args.verify_config

    options: dict[str, Any] = {}
    detail_max_chars = 500
    probe_concurrency = 5
    output_dir: Path | None = None
    if vpath is not None and vpath.is_file():
        from dns_eyes.config.verify_config import load_verify_config

        try:
            vcfg = load_verify_config(vpath)
            detail_max_chars = vcfg.output.detail_max_chars
            probe_concurrency = vcfg.probe_concurrency
            output_dir = vcfg.output.directory
            for dc_plan in vcfg.dcs.values():
                for rplan in dc_plan.roles.values():
                    if rplan.options:
                        options = dict(rplan.options)
                        break
                if options:
                    break
        except Exception:
            pass

    if args.queries:
        custom_q = [q.strip() for q in args.queries.split(",") if q.strip()]
        if custom_q:
            options["resolver_queries"] = custom_q

    print(
        f"[anycast mode] anycast={raw_anycast} probes={len(probe_hosts)} features={feat_ids} region={pr_spec!r}",
        file=sys.stderr,
    )

    if not args.no_preflight:
        from dns_eyes.agents.ssh_exec import run_probe_ssh

        print(f"[preflight] checking {len(probe_hosts)} probe host(s)...", file=sys.stderr)
        passed: list[tuple[str, str | None]] = []
        for i, (host, uov) in enumerate(probe_hosts, 1):
            print(f"[preflight] ({i}/{len(probe_hosts)}) probe {host}", file=sys.stderr)
            try:
                proc = run_probe_ssh(probe_prof, host, user_override=uov, remote_argv=["true"], timeout=20)
                if proc.returncode == 0:
                    passed.append((host, uov))
                else:
                    print(f"  ✗ SSH failed rc={proc.returncode}", file=sys.stderr)
            except subprocess.TimeoutExpired:
                print("  ✗ SSH timed out", file=sys.stderr)
        if not passed:
            print("error: preflight: all probe hosts failed SSH", file=sys.stderr)
            return 3
        if len(passed) < len(probe_hosts):
            print(f"[preflight] {len(passed)}/{len(probe_hosts)} probe(s) passed", file=sys.stderr)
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

    total_steps = sum(
        estimate_feature_steps(
            fid,
            num_instances=0,
            num_probes=len(probe_hosts),
            options=options,
            role="probe",
            num_anycast=len(raw_anycast),
            anycast_addresses=raw_anycast,
        )
        for fid in feat_ids
    )
    progress = ProgressTracker(total_steps, stream=sys.stdout) if total_steps > 0 else None
    workers = clamp_probe_workers(probe_concurrency, len(probe_hosts))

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
            infoblox_profile=ib_prof.default,
            probe_hosts=probe_hosts,
            anycast=raw_anycast[0],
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
                "roles": {"probe": {"status": report_status, "features": feats_out}},
            }
        },
    }

    from dns_eyes.report.output_text import print_progress_hint, print_verify_summary

    print_verify_summary(report)
    print_progress_hint()

    if vpath is not None and vpath.is_file() and output_dir:
        from dns_eyes.report.report_export import write_verify_report_files_from_path

        written = write_verify_report_files_from_path(vpath, report, dc=label, repo_root=None)
        if written:
            print("\n--- Report files ---\n")
            for w in written:
                print(f"  {w}")
        return 0 if report_status == "success" else 1

    print("\n--- Report (JSON) ---\n")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report_status == "success" else 1


if __name__ == "__main__":
    raise SystemExit(main())
