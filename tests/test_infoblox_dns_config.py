"""Tests for the checks of the recursive-member MOP's steps 1 and 2 on ``show config dns``.

The NIOS session is faked at ``subprocess.run`` or at ``run_infoblox_ssh``;
the configuration is a named.conf as NIOS writes one, the session what
``ssh -tt`` captures from the NIOS CLI.
"""

from __future__ import annotations

import secrets
import subprocess
from pathlib import Path

import pytest
import yaml

from dns_eyes.agents import ssh_exec
from dns_eyes.checks.base import FeatureContext
from dns_eyes.checks.infoblox import dns_config, recursion, upstream
from dns_eyes.targets.profiles import InfobloxSSHProfile
from dns_eyes.utils.nios_cli_assert import mask_named_conf_secrets, parse_named_conf

#: A throwaway value standing in for a TSIG key; not a real credential.
KEY_SECRET = secrets.token_urlsafe(24)
PAGER = "Enter <return> for next page or q<return> to cancel the command."
REPO = Path(__file__).resolve().parents[1]

NAMED_CONF = f"""include "/infoblox/var/named_conf/tsig.key";
options {{
\tzone-statistics yes;
\tdirectory "/infoblox/var/named_conf";
\tversion none;
\trecursion yes;
\tlisten-on {{ 127.0.0.1; 192.0.2.10; }};
\tquery-source address 192.0.2.10 port *;
\tquery-source-v6 address 2001:db8:82::102 port *;
\tinfoblox-resolver-fetch-ip-address-family ipv4;
\tallow-recursion {{ 192.0.2.10/8; }};
}};
key "DHCP_UPDATER_default" {{
\talgorithm hmac-sha256;
\tsecret "{KEY_SECRET}";
}};
controls {{
\tinet 127.0.0.1 port 953
\tallow {{ 127.0.0.1; }}
\tkeys {{ "rndc-key"; }};
}};
# Bulk Host Name Templates: "{{" and ";" in a comment
view "authoritative" {{  # recursion off here
\tmatch-clients {{ key DHCP_UPDATER_default; !key x; any; }};
\trecursion no;
\tzone "example.com" in {{
\t\ttype slave;
\t\tmasters {{ 192.0.2.10; }};
\t}};
}};
view "recursive" {{
\trecursion   yes ;
\tzone "." in {{ type hint; file "named.cache"; }};
}};
"""


def _session(output: str, *, echoed: str = "show config dns") -> str:
    """What ``ssh -tt`` captures: the typed-ahead input echoed before the banner, then each command at its prompt."""
    return (
        "set lines 0\r\nshow config dns\r\nexit\r\nexit\r\n"
        "\r\nInfoblox NIOS Release 9.0.7\r\n\r\n"
        "Infoblox > set lines 0\r\n"
        "Number of scroll lines set to 0.\r\n"
        f"Infoblox > {echoed}\x1b[K\r\n" + output.replace("\n", "\r\n") + "Infoblox > exit\r\n"
    )


def _ssh(monkeypatch, *answers: str | subprocess.TimeoutExpired) -> list[str]:
    """Answer each ``ssh`` with the next session output, or raise it; record the input sent."""
    sent: list[str] = []
    queue = iter(answers)

    def run(args, **kwargs):
        sent.append(kwargs["input"])
        answer = next(queue)
        if isinstance(answer, subprocess.TimeoutExpired):
            raise answer
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=answer, stderr="")

    monkeypatch.setattr(ssh_exec.subprocess, "run", run)
    return sent


def _profile() -> InfobloxSSHProfile:
    return InfobloxSSHProfile(
        user="admin",
        ssh_config=None,
        identity_file=None,
        proxy_jump=None,
        password_env=None,
        password=None,
        password_file=None,
        extra_ssh_options=(),
    )


def _ctx(*names: str) -> FeatureContext:
    instances = [
        {"instance_name": name, "port_management": [{"fixed_ips": [{"address": f"192.0.2.{10 + i}"}]}]}
        for i, name in enumerate(names or ("NS101",))
    ]
    return FeatureContext(
        dc="jfk12",
        role="ns",
        repo_root=REPO,
        compute_data={},
        instances=instances,
        probe_profile=None,
        infoblox_profile=_profile(),
        probe_hosts=[],
        anycast=None,
        options={},
        detail_max_chars=0,
    )


def _nios(monkeypatch, *outputs: tuple[int, str]) -> list[dict]:
    """Answer each ``run_infoblox_ssh`` with the next ``(returncode, stdout)``; record how it was called."""
    calls: list[dict] = []
    answers = iter(outputs)

    def run(profile, mgmt, cmd, **kwargs):
        calls.append({"mgmt": mgmt, "cmd": cmd, **kwargs})
        code, out = next(answers)
        return subprocess.CompletedProcess(args=["ssh"], returncode=code, stdout=out, stderr="")

    monkeypatch.setattr(dns_config, "run_infoblox_ssh", run)
    return calls


# ── Reading named.conf ────────────────────────────────────────────────


def test_named_conf_reads_comments_quotes_and_nested_blocks():
    conf = parse_named_conf(NAMED_CONF)

    assert conf.complete
    assert conf.values("recursion") == [("options", "yes"), ('view "authoritative"', "no"), ('view "recursive"', "yes")]
    assert conf.values("infoblox-resolver-fetch-ip-address-family") == [("options", "ipv4")]
    # A list option is a block of its own, its items inside it.
    assert (("options", "allow-recursion"), "192.0.2.10/8") in conf.statements
    # A zone's statements are the zone's, not its view's.
    assert conf.values("type") == []


@pytest.mark.parametrize(
    "text",
    [
        NAMED_CONF[: NAMED_CONF.index('view "recursive"') + 30],
        NAMED_CONF.replace("options {", "settings {"),
        'Error: The command "show config dns" is not valid.',
        "",
    ],
    ids=["cut-inside-a-block", "no-options-block", "cli-error", "empty"],
)
def test_output_cut_short_or_not_named_conf_is_not_complete(text):
    assert parse_named_conf(text).complete is False


def test_an_echoed_command_line_does_not_join_the_first_block():
    echoed = "show config dns\n" + NAMED_CONF[NAMED_CONF.index("options {") :]

    assert parse_named_conf(echoed).complete is False  # "show config dns options" is no options block
    conf = parse_named_conf(echoed, drop=("show config dns",))
    assert conf.complete and conf.values("recursion")[0] == ("options", "yes")


def test_key_secrets_are_masked_even_when_cut_off():
    masked = mask_named_conf_secrets(f'secret "{KEY_SECRET}";\n\tsecret "{KEY_SECRET[:9]}')

    assert KEY_SECRET[:9] not in masked
    assert masked.count('secret "***"') == 2


# ── The SSH session ───────────────────────────────────────────────────


def test_a_paged_command_runs_after_set_lines_0_and_comes_back_alone(monkeypatch):
    sent = _ssh(
        monkeypatch,
        _session(NAMED_CONF),
        "Infoblox > show status\r\nGrid Status: ID Grid Master\r\nInfoblox > exit\r\n",
    )

    paged = ssh_exec.run_infoblox_ssh(_profile(), "192.0.2.10", "show config dns", paged=True)
    plain = ssh_exec.run_infoblox_ssh(_profile(), "192.0.2.10", "show status")

    assert sent == ["set lines 0\nshow config dns\nexit\nexit\n", "show status\nexit\nexit\n"]
    assert paged.stdout == NAMED_CONF  # no banner, no "Number of scroll lines set to 0."
    assert plain.stdout == "Grid Status: ID Grid Master\n"


def test_a_paged_command_nios_did_not_echo_comes_back_as_the_whole_session(monkeypatch):
    raw = _session(NAMED_CONF, echoed="")
    _ssh(monkeypatch, raw)

    out = ssh_exec.run_infoblox_ssh(_profile(), "192.0.2.10", "show config dns", paged=True).stdout

    assert out == ssh_exec.sanitize_nios_cli_output(raw)
    assert out.startswith("Number of scroll lines set to 0.\n")


def test_a_pager_left_on_ends_as_a_timeout_with_the_first_page(monkeypatch):
    first_page = _session(NAMED_CONF).split("\tquery-source-v6")[0] + PAGER + "\r\n"
    _ssh(monkeypatch, subprocess.TimeoutExpired(["ssh"], 90, output=first_page.encode()))

    result = ssh_exec.run_infoblox_ssh(_profile(), "192.0.2.10", "show config dns", timeout=90, paged=True)

    assert result.returncode == 124
    assert result.stdout.startswith('include "/infoblox/var/named_conf/tsig.key";\noptions {')
    assert result.stdout.endswith(f"{PAGER}\nSSH command timed out after 90s\n")
    assert parse_named_conf(result.stdout).complete is False


# ── The checks ────────────────────────────────────────────────────────


def test_both_checks_pass_on_the_mop_lines_and_report_only_them(monkeypatch):
    calls = _nios(monkeypatch, (0, NAMED_CONF), (0, NAMED_CONF))

    allowed = recursion.run(_ctx())
    ipv4 = upstream.run(_ctx())

    assert (allowed.status, ipv4.status) == ("success", "success")
    assert allowed.subchecks[0].name == "NS101@192.0.2.10 | show config dns"
    assert allowed.subchecks[0].detail == (
        'options: recursion yes; view "authoritative": recursion no; view "recursive": recursion yes;'
    )
    assert ipv4.subchecks[0].detail == "options: infoblox-resolver-fetch-ip-address-family ipv4;"
    assert "MOP step 1" in allowed.message and "MOP step 2" in ipv4.message
    assert {(c["cmd"], c["paged"]) for c in calls} == {("show config dns", True)}
    assert KEY_SECRET not in str(allowed.as_dict()) + str(ipv4.as_dict())


@pytest.mark.parametrize(
    ("conf", "expected"),
    [
        (
            NAMED_CONF.replace("\trecursion yes;\n\tlisten-on", "\trecursion no;\n\tlisten-on"),
            "recursion is off in options",
        ),
        (
            NAMED_CONF.replace("\trecursion yes;\n", "").replace("recursion   yes", "recursion no"),
            "no 'recursion yes;' in the effective configuration: "
            'view "authoritative": recursion no; view "recursive": recursion no;',
        ),
    ],
    ids=["off-in-options", "on-nowhere"],
)
def test_recursion_fails_when_the_member_does_not_allow_it(monkeypatch, conf, expected):
    _nios(monkeypatch, (0, conf))

    result = recursion.run(_ctx())

    assert result.status == "failure"
    assert expected in result.subchecks[0].detail


@pytest.mark.parametrize(
    ("conf", "expected"),
    [
        (
            NAMED_CONF.replace("\tinfoblox-resolver-fetch-ip-address-family ipv4;\n", ""),
            "Upstream Address Family Preference is not IPv4",
        ),
        (
            NAMED_CONF.replace("address-family ipv4", "address-family ipv6"),
            "not IPv4 only: options: infoblox-resolver-fetch-ip-address-family ipv6;",
        ),
    ],
    ids=["absent", "ipv6"],
)
def test_upstream_fails_unless_every_statement_says_ipv4(monkeypatch, conf, expected):
    _nios(monkeypatch, (0, conf))

    result = upstream.run(_ctx())

    assert result.status == "failure"
    assert expected in result.subchecks[0].detail


def test_a_read_cut_short_fails_with_an_excerpt_that_masks_the_key(monkeypatch):
    cut = NAMED_CONF[: NAMED_CONF.index(KEY_SECRET) + 5]
    _nios(monkeypatch, (0, cut), (124, NAMED_CONF[:200] + PAGER + "\nSSH command timed out after 90s\n"))

    result = recursion.run(_ctx("NS101", "NS102"))

    first, second = result.subchecks
    assert result.status == "failure"
    assert first.detail.startswith("not a complete named.conf")
    assert 'secret "***"' in first.detail and KEY_SECRET[:5] not in first.detail
    assert second.detail.startswith("exit 124:") and "timed out after 90s" in second.detail


def test_one_failing_instance_fails_the_check(monkeypatch):
    _nios(monkeypatch, (0, NAMED_CONF), (0, NAMED_CONF.replace("address-family ipv4", "address-family ipv6")))

    result = upstream.run(_ctx("NS101", "NS102"))

    assert result.status == "failure"
    assert [s.status for s in result.subchecks] == ["success", "failure"]


# ── Registration, the default template and the catalog ───────────────


def test_both_checks_are_infoblox_features_with_one_step_per_instance():
    from dns_eyes.checks.registry import default_feature_targets, get
    from dns_eyes.engine.step_estimate import estimate_feature_steps

    for feature in (recursion.FEATURE_ID, upstream.FEATURE_ID):
        assert get(feature)[0] == "infoblox"
        assert feature in default_feature_targets()["infoblox"]
        assert estimate_feature_steps(feature, num_instances=3, num_probes=2, options={}, role="ns") == 3


def _starter_verify_yaml(tmp_path) -> Path:
    from dns_eyes.config.bootstrap import starter_content
    from dns_eyes.config.loader import DnsEyesConfig

    path = tmp_path / "datacenters.yaml"
    path.write_text(starter_content("datacenters.yaml", DnsEyesConfig()), encoding="utf-8")
    return path


def test_the_default_template_checks_recursive_members_only(tmp_path):
    roles = yaml.safe_load(_starter_verify_yaml(tmp_path).read_text())["templates"]["default"]["roles"]

    assert {recursion.FEATURE_ID, upstream.FEATURE_ID} <= set(roles["ns"]["features"])
    assert not {recursion.FEATURE_ID, upstream.FEATURE_ID} & set(roles["ens"]["features"])


def test_reconcile_adds_the_missing_check_definitions_and_leaves_edited_ones(tmp_path):
    from dns_eyes.config.models import CheckDefRecord
    from dns_eyes.config.portal_seed import seed_check_defs
    from dns_eyes.store.sqlite import SQLiteStore

    store = SQLiteStore(str(tmp_path / "defs.db"))
    verify_yaml = _starter_verify_yaml(tmp_path)
    try:
        store.checkdefs.save_check_def(CheckDefRecord(name="infoblox_status", description="edited by hand"))
        on_startup = seed_check_defs(store, verify_yaml, quiet=True)
        added = seed_check_defs(store, verify_yaml, quiet=True, backfill=True)
        again = seed_check_defs(store, verify_yaml, quiet=True, backfill=True)
        defs = {record.name: record for record in store.checkdefs.list_check_defs()}
    finally:
        store.close()

    assert (on_startup, again) == (0, 0)
    assert added == len(defs) - 1
    assert defs["infoblox_status"].description == "edited by hand"
    assert "recursion yes;" in defs[recursion.FEATURE_ID].description
    assert "infoblox-resolver-fetch-ip-address-family ipv4;" in defs[upstream.FEATURE_ID].description
    assert defs[upstream.FEATURE_ID].category == "infoblox"
