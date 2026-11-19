"""Run ``show bfd`` on each Infoblox instance."""

from __future__ import annotations

from dns_eyes.agents.ssh_exec import run_infoblox_ssh
from dns_eyes.checks.base import FeatureContext, FeatureResult, Status, Subcheck
from dns_eyes.targets.compute import management_ip
from dns_eyes.utils.detail_clip import clip_detail
from dns_eyes.utils.nios_cli_assert import (
    nios_bfd_output_failed,
    nios_bfd_session_states,
    nios_show_bfd_ok,
)

FEATURE_ID = "infoblox_bfd"
TARGET = "infoblox"


def run(ctx: FeatureContext) -> FeatureResult:
    sub: list[Subcheck] = []
    for inst in ctx.instances:
        name = str(inst.get("instance_name", ""))
        mgmt = management_ip(inst)
        if ctx.debug:
            ctx.debug(f"ssh {mgmt} — show bfd")
        if ctx.progress:
            ctx.progress.tick(f"{ctx.role.upper()}·BFD | {name} | show bfd")
        proc = run_infoblox_ssh(ctx.infoblox_profile, mgmt, "show bfd")
        out = proc.stdout or ""
        ok = proc.returncode == 0 and nios_show_bfd_ok(out)
        m = ctx.detail_max_chars
        if not ok:
            if proc.returncode != 0:
                detail = clip_detail(out, m) if out else f"exit {proc.returncode} (no output)"
            elif nios_bfd_output_failed(out):
                detail = f"BFD unavailable or cannot show BFD: {clip_detail(out, m)!r}"
            else:
                states = nios_bfd_session_states(out)
                if states is None:
                    detail = f"expected BFD table (OutAddr/NeighAddr/State): {clip_detail(out, m)!r}"
                else:
                    not_up = [s for s in states if s != "Up"]
                    detail = (
                        f"{len(not_up)}/{len(states)} session(s) not Up (states: {states}): {clip_detail(out, m)!r}"
                    )
        else:
            detail = clip_detail(out, m) if out.strip() else "(no output)"
        sub.append(
            Subcheck(
                name=f"{name}@{mgmt} | show bfd",
                status="success" if ok else "failure",
                detail=detail,
            )
        )
    st: Status = "success" if sub and all(s.status == "success" for s in sub) else "failure"

    # Build a summary message showing session Up counts for quick inspection.
    if st == "success":
        total_sessions = 0
        for s in sub:
            states = nios_bfd_session_states(s.detail if s.status == "success" and not s.detail.startswith("(") else "")
            if states:
                total_sessions += len(states)
        msg = f"show bfd — all sessions State=Up across {len(sub)} instance(s)"
    else:
        msg = "show bfd — one or more instances have non-Up BFD sessions"

    return FeatureResult(FEATURE_ID, st, message=msg, subchecks=sub)
