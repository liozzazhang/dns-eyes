"""Ping an external IPv4 target from each Infoblox member to verify internet connectivity.

Runs ``ping count <N> host <target>`` via the NIOS CLI on every instance in the DC
role and checks that at least one reply is received.

Options
-------
target : str
    IPv4 address or hostname to ping.  Default: ``8.8.8.8`` (Google Public DNS).
count : int
    Number of ICMP echo-request packets.  Default: ``3``.
"""

from __future__ import annotations

from dns_eyes.agents.ssh_exec import run_infoblox_ssh
from dns_eyes.checks.base import FeatureContext, FeatureResult, Status, Subcheck
from dns_eyes.targets.compute import management_ip
from dns_eyes.utils.detail_clip import clip_detail
from dns_eyes.utils.nios_cli_assert import nios_ping_ok, nios_ping_parse

FEATURE_ID = "infoblox_ping"
TARGET = "infoblox"

_DEFAULT_TARGET = "8.8.8.8"
_DEFAULT_COUNT = 3
_DETAIL_CAP = 4000


def run(ctx: FeatureContext) -> FeatureResult:
    target = str(ctx.options.get("target", _DEFAULT_TARGET)).strip() or _DEFAULT_TARGET
    count = int(ctx.options.get("count", _DEFAULT_COUNT))
    cmd = f"ping {target} count {count}"

    sub: list[Subcheck] = []
    for inst in ctx.instances:
        name = str(inst.get("instance_name", ""))
        mgmt = management_ip(inst)

        if ctx.debug:
            ctx.debug(f"ssh {mgmt} — {cmd}")
        if ctx.progress:
            ctx.progress.tick(f"{ctx.role.upper()}·PING | {name} | {cmd}")

        proc = run_infoblox_ssh(ctx.infoblox_profile, mgmt, cmd)
        out = (proc.stdout or "")[:_DETAIL_CAP]
        m = ctx.detail_max_chars

        ok = proc.returncode == 0 and nios_ping_ok(out)
        tx, rx, avg_ms = nios_ping_parse(out)

        if ok:
            parts = [f"rc=0, {rx}/{tx} packets received"]
            if avg_ms is not None:
                parts.append(f"avg {avg_ms:.1f} ms")
            detail = ", ".join(parts) + (f"\n{clip_detail(out, m)}" if out.strip() else "")
        elif proc.returncode != 0:
            detail = f"exit {proc.returncode}: {clip_detail(proc.stdout or '', m)!r}"
        else:
            loss_info = ""
            if tx is not None and rx is not None:
                pct = round((tx - rx) / tx * 100) if tx else 100
                loss_info = f" ({rx}/{tx} received, {pct}% loss)"
            detail = f"ping to {target} failed{loss_info}: {clip_detail(out, m)!r}"

        sub.append(
            Subcheck(
                name=f"{name}@{mgmt} | {cmd}",
                status="success" if ok else "failure",
                detail=detail,
                latency_ms=avg_ms,
            )
        )

    st: Status = "success" if sub and all(s.status == "success" for s in sub) else "failure"
    if st == "success":
        msg = f"ping {target} count={count} — all instances received replies (internet reachable)"
    else:
        msg = f"ping {target} count={count} — one or more instances failed (no reply / unreachable)"
    return FeatureResult(FEATURE_ID, st, message=msg, subchecks=sub)
