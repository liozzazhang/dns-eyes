"""Check that each Infoblox instance sends its recursive queries upstream over IPv4 only.

Step 2 of the recursive-member MOP: Upstream Address Family Preference set to
IPv4, verified as ``infoblox-resolver-fetch-ip-address-family ipv4;`` in the
named.conf ``show config dns`` prints.  Passes when that statement is there
and every one of them says ``ipv4``.
"""

from __future__ import annotations

from dns_eyes.checks.base import FeatureContext, FeatureResult
from dns_eyes.checks.infoblox.dns_config import CMD, listed, run_config_check
from dns_eyes.utils.nios_cli_assert import NamedConf

FEATURE_ID = "infoblox_dns_upstream_ipv4"
TARGET = "infoblox"

KEYWORD = "infoblox-resolver-fetch-ip-address-family"


def judge(conf: NamedConf) -> tuple[bool, str]:
    found = conf.values(KEYWORD)
    if not found:
        return False, (
            f"no '{KEYWORD}' in the effective configuration: the member's Upstream Address Family "
            "Preference is not IPv4, the member does not allow recursion, or the change waits for a DNS restart"
        )
    text = listed(found, KEYWORD)
    if all(value.lower() == "ipv4" for _, value in found):
        return True, text
    return False, f"not IPv4 only: {text}"


def run(ctx: FeatureContext) -> FeatureResult:
    return run_config_check(
        ctx,
        FEATURE_ID,
        "UPSTREAM",
        judge,
        passed=f"{CMD} — {KEYWORD} ipv4; on every instance (MOP step 2)",
        failed=f"{CMD} — one or more instances not IPv4-only upstream, or the configuration could not be read",
    )
