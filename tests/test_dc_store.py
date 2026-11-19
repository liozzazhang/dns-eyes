"""Tests for the DC configuration store (SQLite)."""

from __future__ import annotations

from pathlib import Path

import pytest

from dns_eyes.config.models import (
    DCConfigRecord,
    InstanceRecord,
    RoleConfig,
)
from dns_eyes.store.sqlite import SQLiteStore


def _make_dc(dc_name: str, region: str = "nam") -> DCConfigRecord:
    return DCConfigRecord(
        dc_name=dc_name,
        region=region,
        roles={
            "ns": RoleConfig(
                role="ns",
                instances=[
                    InstanceRecord(hostname="ns-01", management_ip="192.0.2.10"),
                    InstanceRecord(hostname="ns-02", management_ip="192.0.2.10"),
                ],
                anycast_vips=["192.0.2.10"],
                checks=["bgp", "bfd", "resolver_tcp"],
            ),
        },
        probes=["probe-dfw-01"],
    )


@pytest.fixture()
def store(tmp_path: Path) -> SQLiteStore:
    return SQLiteStore(tmp_path / "test.db")


def test_save_and_get(store: SQLiteStore):
    dc = _make_dc("dfw14")
    store.dcs.save_dc(dc)
    got = store.dcs.get_dc("dfw14")
    assert got is not None
    assert got.dc_name == "dfw14"
    assert got.region == "nam"
    assert "ns" in got.roles
    assert len(got.roles["ns"].instances) == 2


def test_get_missing(store: SQLiteStore):
    assert store.dcs.get_dc("nonexistent") is None


def test_list_dcs(store: SQLiteStore):
    store.dcs.save_dc(_make_dc("dfw14"))
    store.dcs.save_dc(_make_dc("sjc12", region="nam"))
    disabled = _make_dc("lab01")
    disabled.enabled = False
    store.dcs.save_dc(disabled)

    all_enabled = store.dcs.list_dcs(enabled_only=True)
    assert len(all_enabled) == 2

    all_dcs = store.dcs.list_dcs(enabled_only=False)
    assert len(all_dcs) == 3


def test_update_dc(store: SQLiteStore):
    dc = _make_dc("dfw14")
    store.dcs.save_dc(dc)

    dc.region = "emea"
    store.dcs.save_dc(dc)

    got = store.dcs.get_dc("dfw14")
    assert got is not None
    assert got.region == "emea"


def test_delete_dc(store: SQLiteStore):
    store.dcs.save_dc(_make_dc("dfw14"))
    assert store.dcs.delete_dc("dfw14")
    assert store.dcs.get_dc("dfw14") is None
    assert not store.dcs.delete_dc("dfw14")


def test_count(store: SQLiteStore):
    assert store.dcs.count_dcs() == 0
    store.dcs.save_dc(_make_dc("dfw14"))
    store.dcs.save_dc(_make_dc("sjc12"))
    assert store.dcs.count_dcs() == 2


def test_from_compute_yaml():
    raw = {
        "region": "nam",
        "probes": ["probe-dfw-01"],
        "roles": {
            "ns": {
                "instances": [
                    {"hostname": "ns-01", "management_ip": "192.0.2.10"},
                    {"hostname": "ns-02", "management_ip": "192.0.2.10"},
                ],
                "anycast_vips": ["192.0.2.10"],
                "checks": ["bgp", "bfd"],
                "options": {"hostname_bind": {"samples": 8}},
            },
        },
    }
    dc = DCConfigRecord.from_compute_yaml("dfw14", raw)
    assert dc.dc_name == "dfw14"
    assert dc.region == "nam"
    assert len(dc.roles["ns"].instances) == 2
    assert dc.roles["ns"].anycast_vips == ["192.0.2.10"]
    assert dc.probes == ["probe-dfw-01"]
