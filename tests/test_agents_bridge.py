"""Tests for dns_eyes.agents — standalone import paths and functionality."""

from __future__ import annotations


def test_agent_base_protocols():
    from dns_eyes.agents.base import AgentResult, InfobloxAgent, ProbeAgent

    assert AgentResult is not None
    assert ProbeAgent is not None
    assert InfobloxAgent is not None


def test_ssh_probe_importable():
    from dns_eyes.agents.ssh_probe import probe_ssh_prefix, run_probe_ssh

    assert callable(run_probe_ssh)
    assert callable(probe_ssh_prefix)


def test_ssh_infoblox_importable():
    from dns_eyes.agents.ssh_infoblox import (
        infoblox_ssh_opts,
        run_infoblox_ssh,
        sanitize_nios_cli_output,
    )

    assert callable(run_infoblox_ssh)
    assert callable(infoblox_ssh_opts)
    assert callable(sanitize_nios_cli_output)


def test_sanitize_nios_cli_output():
    from dns_eyes.agents.ssh_infoblox import sanitize_nios_cli_output

    raw = "Welcome banner\nInfoblox > show status\nGrid Status: Running\nInfoblox > exit\n"
    cleaned = sanitize_nios_cli_output(raw)
    assert "Grid Status: Running" in cleaned
    assert "Welcome banner" not in cleaned


def test_local_agent():
    from dns_eyes.agents.local import run_local

    result = run_local(["echo", "hello"])
    assert result.returncode == 0
    assert "hello" in result.stdout


def test_pool_importable():
    from dns_eyes.agents.pool import clamp_probe_workers, map_probes_ordered

    assert callable(clamp_probe_workers)
    assert callable(map_probes_ordered)


def test_clamp_probe_workers():
    from dns_eyes.agents.pool import clamp_probe_workers

    assert clamp_probe_workers(4, 2) == 2
    assert clamp_probe_workers(4, 10) == 4
    assert clamp_probe_workers(1, 5) == 1
    assert clamp_probe_workers(4, 0) == 1


def test_map_probes_ordered_sequential():
    from dns_eyes.agents.pool import map_probes_ordered

    probes = [("host1", None), ("host2", "user2")]
    results = map_probes_ordered(
        probes,
        lambda h, u: (h, u),
        max_workers=1,
    )
    assert results == [("host1", None), ("host2", "user2")]


def test_map_probes_ordered_parallel():
    from dns_eyes.agents.pool import map_probes_ordered

    probes = [("h1", None), ("h2", None), ("h3", None)]
    results = map_probes_ordered(
        probes,
        lambda h, u: h.upper(),
        max_workers=3,
    )
    assert results == ["H1", "H2", "H3"]
