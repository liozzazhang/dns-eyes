"""Probe SSH transport: dropped connections and multiplexing under sshpass."""

from __future__ import annotations

import subprocess

import pytest

from dns_eyes.agents import ssh_exec
from dns_eyes.targets.profiles import ProbeSSHProfile

HOST = "192.0.2.10"
PLACEHOLDER_PASSWORD = "placeholder-not-a-secret"
_reached_through_proxy = ssh_exec._reached_through_proxy


def _profile(**overrides) -> ProbeSSHProfile:
    fields = dict(
        user="deploy",
        ssh_config=None,
        identity_file=None,
        password_env=None,
        password=None,
        password_file=None,
        extra_ssh_options=(),
        regions={},
    )
    fields.update(overrides)
    return ProbeSSHProfile(**fields)


def _proc(returncode: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["ssh"], returncode=returncode, stdout=stdout, stderr=stderr)


def _record_runs(monkeypatch, results: list[subprocess.CompletedProcess[str]]) -> list[list[str]]:
    calls: list[list[str]] = []
    queue = list(results)

    def run(cmd, **kwargs):
        calls.append(cmd)
        return queue.pop(0)

    monkeypatch.setattr(ssh_exec.subprocess, "run", run)
    return calls


def _run_true(profile: ProbeSSHProfile) -> subprocess.CompletedProcess[str]:
    return ssh_exec.run_probe_ssh(profile, HOST, user_override=None, remote_argv=["true"])


def _control_options(cmd: list[str]) -> list[str]:
    return [value for flag, value in zip(cmd, cmd[1:]) if flag == "-o" and value.startswith("Control")]


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    monkeypatch.setattr(ssh_exec, "_PROBE_SSH_DROP_RETRY_DELAY", 0)
    monkeypatch.setattr(ssh_exec, "_PROBE_SSH_AUTH_RETRY_DELAY", 0)
    _reached_through_proxy.cache_clear()
    yield
    _reached_through_proxy.cache_clear()


class TestDroppedConnection:
    def test_retried_once_then_succeeds(self, monkeypatch):
        calls = _record_runs(monkeypatch, [_proc(255), _proc(0, stdout="ok\n")])

        assert _run_true(_profile()).returncode == 0
        assert len(calls) == 2

    def test_gives_up_after_one_retry(self, monkeypatch):
        calls = _record_runs(monkeypatch, [_proc(255), _proc(255), _proc(0)])

        assert _run_true(_profile()).returncode == 255
        assert len(calls) == 2

    def test_session_noise_alone_still_counts_as_silent(self, monkeypatch):
        noise = "id: cannot find name for group ID 1234\n"
        calls = _record_runs(monkeypatch, [_proc(255, stderr=noise), _proc(0)])

        assert _run_true(_profile()).returncode == 0
        assert len(calls) == 2

    @pytest.mark.parametrize(
        "failure",
        [
            _proc(255, stderr="ssh: connect to host 192.0.2.10 port 22: Connection refused\n"),
            _proc(1),
            _proc(9, stdout=";; connection timed out; no servers could be reached\n"),
        ],
    )
    def test_other_failures_are_returned_as_is(self, monkeypatch, failure):
        calls = _record_runs(monkeypatch, [failure, _proc(0)])

        assert _run_true(_profile()) is failure
        assert len(calls) == 1


class TestMultiplexing:
    def test_password_through_proxy_starts_no_master(self, monkeypatch):
        monkeypatch.setattr(ssh_exec, "_reached_through_proxy", lambda opts, host: True)

        prefix = ssh_exec.probe_ssh_prefix(_profile(), host=HOST, secret=PLACEHOLDER_PASSWORD)

        assert _control_options(prefix) == ["ControlMaster=no"]

    def test_password_direct_keeps_multiplexing(self, monkeypatch):
        monkeypatch.setattr(ssh_exec, "_reached_through_proxy", lambda opts, host: False)

        prefix = ssh_exec.probe_ssh_prefix(_profile(), host=HOST, secret=PLACEHOLDER_PASSWORD)

        assert _control_options(prefix) == list(ssh_exec._PROBE_CONTROL_OPTS)

    def test_key_auth_through_proxy_keeps_multiplexing(self, monkeypatch):
        def unexpected(opts, host):
            raise AssertionError("the proxy lookup only matters under sshpass")

        monkeypatch.setattr(ssh_exec, "_reached_through_proxy", unexpected)

        prefix = ssh_exec.probe_ssh_prefix(_profile(), host=HOST, secret="")

        assert _control_options(prefix) == list(ssh_exec._PROBE_CONTROL_OPTS)

    def test_lookup_sees_ssh_config_and_extra_options(self, monkeypatch):
        seen: list[tuple[str, ...]] = []

        def lookup(opts, host):
            seen.append(opts)
            return False

        monkeypatch.setattr(ssh_exec, "_reached_through_proxy", lookup)
        profile = _profile(ssh_config="/cfg", extra_ssh_options=("ProxyJump=bastion",))

        ssh_exec.probe_ssh_prefix(profile, host=HOST, secret=PLACEHOLDER_PASSWORD)

        (opts,) = seen
        assert opts[0] == "ssh"
        assert ("-F", "/cfg") in zip(opts, opts[1:])
        assert ("-o", "ProxyJump=bastion") in zip(opts, opts[1:])

    def test_sshpass_probe_behind_jump_host(self, monkeypatch):
        monkeypatch.setattr(ssh_exec, "_which", lambda name: f"/usr/bin/{name}")
        calls = _record_runs(monkeypatch, [_proc(0, stdout="proxyjump jumpserver\n"), _proc(0)])

        _run_true(_profile(password=PLACEHOLDER_PASSWORD))

        lookup, command = calls
        assert lookup[:2] == ["ssh", "-G"] and lookup[-1] == HOST
        assert command[:3] == ["sshpass", "-e", "ssh"]
        assert _control_options(command) == ["ControlMaster=no"]


class TestProxyLookup:
    @pytest.mark.parametrize(
        "output, expected",
        [
            ("user deploy\nproxyjump jumpserver\n", True),
            ("proxycommand ssh -W %h:%p bastion\n", True),
            ("user deploy\nproxycommand none\n", False),
            ("user deploy\nhostname 192.0.2.10\n", False),
        ],
    )
    def test_reads_ssh_g(self, monkeypatch, output, expected):
        calls = _record_runs(monkeypatch, [_proc(0, stdout=output)])

        assert _reached_through_proxy(("ssh", "-F", "/cfg"), HOST) is expected
        assert calls == [["ssh", "-G", "-F", "/cfg", HOST]]

    def test_answer_is_cached(self, monkeypatch):
        calls = _record_runs(monkeypatch, [_proc(0, stdout="proxyjump jumpserver\n")])

        assert _reached_through_proxy(("ssh",), HOST) is True
        assert _reached_through_proxy(("ssh",), HOST) is True
        assert len(calls) == 1

    def test_ssh_missing_means_no_proxy(self, monkeypatch):
        def run(cmd, **kwargs):
            raise FileNotFoundError(cmd[0])

        monkeypatch.setattr(ssh_exec.subprocess, "run", run)

        assert _reached_through_proxy(("ssh",), HOST) is False
