"""Check that each Infoblox instance's effective configuration allows recursion.

Step 1 of the recursive-member MOP: "Allow recursion" on the member, verified
as ``recursion yes;`` in the named.conf ``show config dns`` prints.  Passes
when a top-level block (``options`` or a view) says ``recursion yes;`` and
``options`` does not say ``recursion no;``.
"""

from __future__ import annotations

from dns_eyes.checks.base import FeatureContext, FeatureResult
from dns_eyes.checks.infoblox.dns_config import CMD, listed, run_config_check
from dns_eyes.utils.nios_cli_assert import NamedConf

FEATURE_ID = "infoblox_dns_recursion"
TARGET = "infoblox"

_BOOL = {"yes": "yes", "true": "yes", "1": "yes", "no": "no", "false": "no", "0": "no"}


def judge(conf: NamedConf) -> tuple[bool, str]:
    found = [(block, _BOOL.get(value.lower(), value)) for block, value in conf.values("recursion")]
    text = listed(found, "recursion")
    if ("options", "no") in found:
        return False, f"recursion is off in options: {text}"
    if any(value == "yes" for _, value in found):
        return True, text
    return False, "no 'recursion yes;' in the effective configuration" + (f": {text}" if found else "")


def run(ctx: FeatureContext) -> FeatureResult:
    return run_config_check(
        ctx,
        FEATURE_ID,
        "RECURSION",
        judge,
        passed=f"{CMD} — recursion yes; on every instance (MOP step 1)",
        failed=f"{CMD} — one or more instances without recursion yes;, or the configuration could not be read",
    )
