"""Read each Infoblox instance's effective DNS configuration with ``show config dns``.

The recursive-member MOP verifies its steps on the named.conf NIOS generated,
not on the GUI value: Grid Manager shows a setting once it is saved, the
member's configuration only once the member has it, some settings only after
a DNS restart.  The configuration can hold TSIG key secrets, so a check
reports the statements it judged, or an excerpt with secrets masked, and never
the configuration itself.
"""

from __future__ import annotations

from collections.abc import Callable

from dns_eyes.agents.ssh_exec import run_infoblox_ssh
from dns_eyes.checks.base import FeatureContext, FeatureResult, Status, Subcheck
from dns_eyes.targets.compute import management_ip
from dns_eyes.utils.detail_clip import clip_detail
from dns_eyes.utils.nios_cli_assert import NamedConf, mask_named_conf_secrets, parse_named_conf

CMD = "show config dns"
_TIMEOUT_S = 90
_EXCERPT_CHARS = 400

#: ``(passed, what the configuration says)`` for one instance's configuration.
Judge = Callable[[NamedConf], tuple[bool, str]]


def run_config_check(
    ctx: FeatureContext,
    feature_id: str,
    tag: str,
    judge: Judge,
    *,
    passed: str,
    failed: str,
) -> FeatureResult:
    sub: list[Subcheck] = []
    for inst in ctx.instances:
        name = str(inst.get("instance_name", ""))
        mgmt = management_ip(inst)
        if ctx.debug:
            ctx.debug(f"ssh {mgmt} — {CMD}")
        if ctx.progress:
            ctx.progress.tick(f"{ctx.role.upper()}·{tag} | {name} | {CMD}")
        proc = run_infoblox_ssh(ctx.infoblox_profile, mgmt, CMD, timeout=_TIMEOUT_S, paged=True)
        out = proc.stdout or ""
        conf = parse_named_conf(out, drop=(CMD,))
        if proc.returncode != 0:
            ok, detail = False, f"exit {proc.returncode}: {_excerpt(out)!r}"
        elif not conf.complete:
            ok, detail = (
                False,
                (
                    "not a complete named.conf (no options block, or a block left open: the read stopped "
                    f"early): {_excerpt(out)!r}"
                ),
            )
        else:
            ok, detail = judge(conf)
        sub.append(
            Subcheck(
                name=f"{name}@{mgmt} | {CMD}",
                status="success" if ok else "failure",
                detail=clip_detail(detail, ctx.detail_max_chars),
            )
        )
    st: Status = "success" if sub and all(s.status == "success" for s in sub) else "failure"
    return FeatureResult(feature_id, st, message=passed if st == "success" else failed, subchecks=sub)


def listed(found: list[tuple[str, str]], keyword: str) -> str:
    """``options: recursion yes; view "recursive": recursion yes;``"""
    return " ".join(f"{block}: {keyword} {value};" for block, value in found)


def _excerpt(out: str) -> str:
    """The end of *out*, where a read that stopped early stopped, with key secrets masked."""
    text = mask_named_conf_secrets(out.strip())
    return text if len(text) <= _EXCERPT_CHARS else "…" + text[-_EXCERPT_CHARS:]
