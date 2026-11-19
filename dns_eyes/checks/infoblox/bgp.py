"""Run BGP show commands on each Infoblox instance.

Options:
    bgp_family  IPv4/IPv6 selection — default ``both``
                ``ipv4``  → show bgp, show bgp summary
                ``ipv6``  → show ipv6_bgp
                ``both``  → all three commands (default)
"""

from __future__ import annotations

from dns_eyes.agents.ssh_exec import run_infoblox_ssh
from dns_eyes.checks.base import FeatureContext, FeatureResult, Status, Subcheck
from dns_eyes.targets.compute import management_ip
from dns_eyes.utils.detail_clip import clip_detail
from dns_eyes.utils.nios_cli_assert import (
    nios_bgp_output_failed,
    nios_bgp_show_table_ok,
    nios_bgp_summary_ok,
    nios_ipv6_bgp_ok,
)

FEATURE_ID = "infoblox_bgp"
TARGET = "infoblox"

_DETAIL_CAP = 12000

_FAMILY_CMDS: dict[str, list[str]] = {
    "ipv4": ["show bgp", "show bgp summary"],
    "ipv6": ["show ipv6_bgp"],
    "both": ["show bgp", "show bgp summary", "show ipv6_bgp"],
}


def _cmds_for_family(family: str) -> list[str]:
    return _FAMILY_CMDS.get(family.lower().strip(), _FAMILY_CMDS["both"])


def run(ctx: FeatureContext) -> FeatureResult:
    family = str(ctx.options.get("bgp_family", "both"))
    cmds = _cmds_for_family(family)
    family_label = family.lower() if family.lower() in _FAMILY_CMDS else "both"

    sub: list[Subcheck] = []
    for inst in ctx.instances:
        name = str(inst.get("instance_name", ""))
        mgmt = management_ip(inst)
        for cmd in cmds:
            if ctx.debug:
                ctx.debug(f"ssh {mgmt} — {cmd}")
            if ctx.progress:
                ctx.progress.tick(f"{ctx.role.upper()}·BGP({family_label}) | {name} | {cmd}")
            proc = run_infoblox_ssh(ctx.infoblox_profile, mgmt, cmd)
            out = (proc.stdout or "")[:_DETAIL_CAP]
            ok = proc.returncode == 0
            if ok:
                if nios_bgp_output_failed(out):
                    ok = False
                elif cmd == "show ipv6_bgp":
                    ok = nios_ipv6_bgp_ok(out)
                elif cmd == "show bgp summary":
                    ok = nios_bgp_summary_ok(out)
                else:
                    ok = nios_bgp_show_table_ok(out)
            m = ctx.detail_max_chars
            if ok:
                detail = clip_detail(out, m) if out.strip() else "(no output)"
            elif proc.returncode != 0:
                detail = f"exit {proc.returncode}: {clip_detail(proc.stdout or '', m)!r}"
            elif nios_bgp_output_failed(out):
                detail = f"BGP unavailable (bgpd not running or cannot show BGP): {clip_detail(out, m)!r}"
            else:
                detail = f"BGP output did not match expected table/summary: {clip_detail(out, m)!r}"
            sub.append(
                Subcheck(
                    name=f"{name}@{mgmt} | {cmd}",
                    status="success" if ok else "failure",
                    detail=detail,
                )
            )
    cmds_str = " / ".join(cmds)
    st: Status = "success" if sub and all(s.status == "success" for s in sub) else "failure"
    if st == "success":
        msg = f"{cmds_str} — rc=0, BGP table/summary headers present on all instances"
    else:
        msg = f"{cmds_str} — one or more instances failed (rc≠0, bgpd not running, or missing table headers)"
    return FeatureResult(
        FEATURE_ID,
        st,
        message=msg,
        subchecks=sub,
    )
