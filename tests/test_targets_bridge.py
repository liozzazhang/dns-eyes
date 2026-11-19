"""Tests for dns_eyes.targets — standalone import paths and functionality."""

from __future__ import annotations


def test_compute_importable():
    from dns_eyes.targets.compute import (
        list_instances_by_role,
        load_compute_for_verify,
        management_ip,
    )

    assert callable(load_compute_for_verify)
    assert callable(management_ip)
    assert callable(list_instances_by_role)


def test_management_ip():
    from dns_eyes.targets.compute import management_ip

    inst = {
        "instance_name": "NS101",
        "port_management": [{"fixed_ips": [{"address": "192.0.2.10"}]}],
    }
    assert management_ip(inst) == "192.0.2.10"


def test_profiles_importable():
    from dns_eyes.targets.profiles import (
        load_ssh_profiles,
        ssh_target_spec,
    )

    assert callable(load_ssh_profiles)
    assert callable(ssh_target_spec)


def test_ssh_target_spec():
    from dns_eyes.targets.profiles import ssh_target_spec

    assert ssh_target_spec("admin", "192.0.2.10") == "admin@192.0.2.10"


def test_resolver_importable():
    from dns_eyes.targets.resolver import (
        dig_argv_tcp_vc,
        dig_tcp_vc_success,
    )

    assert callable(dig_argv_tcp_vc)
    assert callable(dig_tcp_vc_success)


def test_dig_argv_tcp_vc():
    from dns_eyes.targets.resolver import dig_argv_tcp_vc

    argv = dig_argv_tcp_vc("192.0.2.10", "example.com +vc")
    assert "dig" in argv
    assert "@192.0.2.10" in argv
    assert "example.com" in argv
    assert "+vc" in argv
    assert "+vc" not in dig_argv_tcp_vc("192.0.2.10", "example.com")


def test_dig_argv_ipv6():
    from dns_eyes.targets.resolver import dig_argv_tcp_vc

    argv = dig_argv_tcp_vc("2001:db8::8", "example.com")
    assert "-6" in argv
    assert "@2001:db8::8" in argv
