"""Run ``show status`` on each Infoblox instance (grid / HA / hostname summary)."""

from __future__ import annotations

from dns_eyes.agents.ssh_exec import run_infoblox_ssh
from dns_eyes.checks.base import FeatureContext, FeatureResult, Status, Subcheck
from dns_eyes.targets.compute import management_ip
from dns_eyes.utils.detail_clip import clip_detail
from dns_eyes.utils.nios_cli_assert import nios_show_status_ok

FEATURE_ID = "infoblox_status"
TARGET = "infoblox"

_DETAIL_CAP = 12000


def run(ctx: FeatureContext) -> FeatureResult:
    sub: list[Subcheck] = []
    cmd = "show status"
    for inst in ctx.instances:
        name = str(inst.get("instance_name", ""))
        mgmt = management_ip(inst)
        if ctx.debug:
            ctx.debug(f"ssh {mgmt} — {cmd}")
        if ctx.progress:
            ctx.progress.tick(f"{ctx.role.upper()}·STATUS | {name} | {cmd}")
        proc = run_infoblox_ssh(ctx.infoblox_profile, mgmt, cmd)
        out = (proc.stdout or "")[:_DETAIL_CAP]
        ok = proc.returncode == 0 and nios_show_status_ok(out)
        m = ctx.detail_max_chars
        if ok:
            detail = clip_detail(out, m) if out.strip() else "(no output)"
        elif proc.returncode != 0:
            detail = f"exit {proc.returncode}: {clip_detail(proc.stdout or '', m)!r}"
        else:
            detail = (
                "missing expected fields (Grid Status, HA Status, Hostname, Grid Master) or empty: "
                f"{clip_detail(out, m)!r}"
            )
        sub.append(
            Subcheck(
                name=f"{name}@{mgmt} | {cmd}",
                status="success" if ok else "failure",
                detail=detail,
            )
        )
    st: Status = "success" if sub and all(s.status == "success" for s in sub) else "failure"
    if st == "success":
        msg = "show status — rc=0, fields present: Grid Status, HA Status, Hostname, Grid Master"
    else:
        msg = (
            "show status — one or more instances failed "
            "(rc≠0, or missing: Grid Status / HA Status / Hostname / Grid Master)"
        )
    return FeatureResult(
        FEATURE_ID,
        st,
        message=msg,
        subchecks=sub,
    )
