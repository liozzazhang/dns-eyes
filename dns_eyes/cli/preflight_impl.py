#!/usr/bin/env python3
"""Run SSH preflight only (all profile probe hosts + Infoblox mgmt for selected DC)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from dns_eyes.config.verify_config import load_verify_config, normalize_cli_probe_region
from dns_eyes.engine.preflight import (
    format_preflight_table,
    preflight_all_targets_failed,
    run_preflight,
)
from dns_eyes.targets.compute import resolve_dc_data_root
from dns_eyes.targets.profiles import load_ssh_profiles


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="SSH preflight: probe hosts used for this DC in verify.yaml + Infoblox mgmt.",
    )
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
    p.add_argument("--dc", required=True, help="DC id (must exist under dcs:).")
    p.add_argument("--repo-root", type=Path, default=None, help="Repo root (parent of dc/).")
    p.add_argument(
        "--dc-root",
        type=Path,
        default=None,
        help="Path to the dc/ directory when DC data lives in a separate repo, e.g. /path/to/other-repo/dc "
        "(default: VERIFICATION_DC_ROOT env or dc_root in verify.yaml; falls back to --repo-root).",
    )
    p.add_argument(
        "--region",
        default=None,
        metavar="SPEC",
        help="Override probe host selection (same rules as verify.yaml probe_region). Default: verify.yaml.",
    )
    args = p.parse_args(argv)

    from dns_eyes.config.loader import resolve_ssh_profiles_path, resolve_verify_yaml_path

    ssh = resolve_ssh_profiles_path(args.ssh_profiles)
    vcfg_path = resolve_verify_yaml_path(args.verify_config)
    if not vcfg_path.is_file():
        print(f"error: verify config not found: {vcfg_path}", file=sys.stderr)
        return 2

    vcfg = load_verify_config(vcfg_path)
    dc_l = args.dc.lower()
    if dc_l not in vcfg.dcs:
        print(f"error: DC {args.dc!r} not in verify config (have: {sorted(vcfg.dcs)})", file=sys.stderr)
        return 2

    plan = vcfg.dcs[dc_l]
    probe_prof, ib_prof = load_ssh_profiles(ssh)
    if args.dc_root is not None:
        vcfg.dc_root = args.dc_root
    root = resolve_dc_data_root(vcfg.dc_root, args.repo_root)
    probe_region_override = normalize_cli_probe_region(args.region)

    print(f"=== Preflight: DC={plan.dc} ===", flush=True)
    if probe_region_override:
        print(
            f"note: --region {probe_region_override!r} overrides verify.yaml probe_region for probes.",
            flush=True,
        )
    rows = run_preflight(
        dc_plan=plan,
        probe_prof=probe_prof,
        ib_prof=ib_prof,
        repo_root=root,
        progress=lambda m: print(m, flush=True),
        vcfg=vcfg,
        probe_region_override=probe_region_override,
    )
    print()
    if not rows:
        print(
            "warning: no preflight targets (0 probes + 0 Infoblox mgmt). Common causes:\n"
            "  • dcs.<dc> has no `roles:` (wrong YAML: use `roles: { <<: *anchor }` not `<<: *anchor` at DC top level);\n"
            "  • defaults.probe_region unset and no role.probe_region;\n"
            "  • ssh_profiles.probe.regions empty for that probe_region;\n"
            "  • no dc/<dc>/compute.yaml instances and no instance_overrides for Infoblox.",
            file=sys.stderr,
        )
    print(format_preflight_table(rows))

    if preflight_all_targets_failed(rows):
        print(
            "\nerror: every preflight target failed (probe + Infoblox). Fix SSH/VPN, proxy_jump, or credentials.",
            file=sys.stderr,
        )
        return 2
    if any(not r.ok for r in rows):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
