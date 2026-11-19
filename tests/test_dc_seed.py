"""Tests for DC auto-seed from verify.yaml (with compute.yaml instance merging)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from dns_eyes.config.dc_seed import _build_dc_record, ensure_all_dcs, ensure_dc
from dns_eyes.store.sqlite import SQLiteStore

_SAMPLE_VERIFY = {
    "defaults": {
        "probe_region": ["nrt"],
        "roles": {
            "ns": {"features": ["infoblox_status", "infoblox_bgp"], "anycast": ["192.0.2.10"]},
            "ens": {"features": ["infoblox_status"], "anycast": ["198.51.100.8"]},
        },
    },
    "dcs": {
        "jfk12": {
            "roles": {
                "ns": {"features": ["infoblox_status", "infoblox_bgp"], "anycast": ["192.0.2.10"]},
                "ens": {"features": ["infoblox_status"], "anycast": ["198.51.100.8"]},
            },
        },
        "sjc13": {
            "roles": {
                "ns": {"features": ["infoblox_status", "infoblox_bgp"], "anycast": ["192.0.2.10"]},
                "ens": {"features": ["infoblox_status"], "anycast": ["198.51.100.8"]},
            },
        },
        "dfw14": {
            "roles": {
                "ns": {"features": ["infoblox_status"], "anycast": ["192.0.2.10"]},
                "ens": {"features": ["infoblox_status"], "anycast": ["198.51.100.1", "198.51.100.2"]},
            },
        },
    },
}

_SAMPLE_COMPUTE_JFK02 = {
    "instances": [
        {
            "instance_name": "NS101",
            "port_management": [{"fixed_ips": [{"address": "192.0.2.10"}]}],
            "port_mapping": [
                {
                    "allowed_address_pairs": [
                        {"ip_address": "192.0.2.10"},
                        {"ip_address": "192.0.2.10"},
                    ]
                }
            ],
        },
        {
            "instance_name": "NS102",
            "port_management": [{"fixed_ips": [{"address": "192.0.2.10"}]}],
            "port_mapping": [
                {
                    "allowed_address_pairs": [
                        {"ip_address": "192.0.2.10"},
                        {"ip_address": "192.0.2.10"},
                    ]
                }
            ],
        },
        {
            "instance_name": "ENS201",
            "port_management": [{"fixed_ips": [{"address": "192.0.2.10"}]}],
            "port_mapping": [
                {
                    "allowed_address_pairs": [
                        {"ip_address": "198.51.100.8"},
                    ]
                }
            ],
        },
    ],
}


@pytest.fixture()
def verify_yaml(tmp_path: Path) -> Path:
    p = tmp_path / "verify.yaml"
    p.write_text(yaml.dump(_SAMPLE_VERIFY), encoding="utf-8")
    return p


@pytest.fixture()
def dc_tree(tmp_path: Path) -> Path:
    """Create a mock dc/ directory tree with compute.yaml files."""
    dc_dir = tmp_path / "dc"
    jfk = dc_dir / "jfk12"
    jfk.mkdir(parents=True)
    (jfk / "compute.yaml").write_text(
        yaml.dump(_SAMPLE_COMPUTE_JFK02),
        encoding="utf-8",
    )
    return dc_dir


@pytest.fixture()
def store(tmp_path: Path) -> SQLiteStore:
    s = SQLiteStore(tmp_path / "test.db")
    yield s
    s.close()


# ── Without dc_root (original behavior) ─────────────────────────────


class TestWithoutDcRoot:
    """Without dc_root, only instance_overrides are captured."""

    def test_imports_all_on_empty_store(
        self,
        store: SQLiteStore,
        verify_yaml: Path,
    ) -> None:
        count = ensure_all_dcs(store, verify_yaml, quiet=True)
        assert count == 3
        assert store.dcs.count_dcs() == 3

    def test_skips_when_store_not_empty(
        self,
        store: SQLiteStore,
        verify_yaml: Path,
    ) -> None:
        ensure_all_dcs(store, verify_yaml, quiet=True)
        count = ensure_all_dcs(store, verify_yaml, quiet=True)
        assert count == 0

    def test_returns_zero_when_file_missing(
        self,
        store: SQLiteStore,
        tmp_path: Path,
    ) -> None:
        count = ensure_all_dcs(store, tmp_path / "nonexistent.yaml", quiet=True)
        assert count == 0

    def test_preserves_role_details(
        self,
        store: SQLiteStore,
        verify_yaml: Path,
    ) -> None:
        ensure_all_dcs(store, verify_yaml, quiet=True)
        dfw = store.dcs.get_dc("dfw14")
        assert dfw is not None
        assert "ns" in dfw.roles
        assert dfw.roles["ns"].anycast_vips == ["192.0.2.10"]
        assert dfw.roles["ens"].anycast_vips == ["198.51.100.1", "198.51.100.2"]

    def test_preserves_probe_region(
        self,
        store: SQLiteStore,
        verify_yaml: Path,
    ) -> None:
        ensure_all_dcs(store, verify_yaml, quiet=True)
        jfk = store.dcs.get_dc("jfk12")
        assert jfk is not None
        assert jfk.probes == ["nrt"]

    def test_ensure_dc_missing(
        self,
        store: SQLiteStore,
        verify_yaml: Path,
    ) -> None:
        rec = ensure_dc(store, "dfw14", verify_yaml, quiet=True)
        assert rec is not None
        assert rec.dc_name == "dfw14"
        assert store.dcs.count_dcs() == 1

    def test_ensure_dc_noop_when_exists(
        self,
        store: SQLiteStore,
        verify_yaml: Path,
    ) -> None:
        ensure_dc(store, "dfw14", verify_yaml, quiet=True)
        rec = ensure_dc(store, "dfw14", verify_yaml, quiet=True)
        assert rec is None
        assert store.dcs.count_dcs() == 1

    def test_ensure_dc_unknown(
        self,
        store: SQLiteStore,
        verify_yaml: Path,
    ) -> None:
        rec = ensure_dc(store, "nonexistent99", verify_yaml, quiet=True)
        assert rec is None

    def test_ensure_dc_file_missing(
        self,
        store: SQLiteStore,
        tmp_path: Path,
    ) -> None:
        rec = ensure_dc(store, "dfw14", tmp_path / "missing.yaml", quiet=True)
        assert rec is None


# ── With dc_root (compute.yaml instance merging) ────────────────────


class TestWithDcRoot:
    """When dc_root is provided, instances are loaded from compute.yaml."""

    def test_build_dc_record_loads_compute_instances(
        self,
        verify_yaml: Path,
        dc_tree: Path,
    ) -> None:
        raw = yaml.safe_load(verify_yaml.read_text())
        defaults = raw["defaults"]
        dc_data = raw["dcs"]["jfk12"]
        repo_root = dc_tree.parent

        rec = _build_dc_record("jfk12", dc_data, defaults, repo_root=repo_root)

        assert "ns" in rec.roles
        assert "ens" in rec.roles
        ns_instances = rec.roles["ns"].instances
        assert len(ns_instances) == 2
        names = {i.hostname for i in ns_instances}
        assert names == {"NS101", "NS102"}
        assert ns_instances[0].management_ip == "192.0.2.10"
        assert ns_instances[1].management_ip == "192.0.2.10"

        ens_instances = rec.roles["ens"].instances
        assert len(ens_instances) == 1
        assert ens_instances[0].hostname == "ENS201"
        assert ens_instances[0].management_ip == "192.0.2.10"

    def test_build_dc_record_no_compute_keeps_empty(
        self,
        verify_yaml: Path,
        dc_tree: Path,
    ) -> None:
        """DCs without a compute.yaml (e.g. dfw14) keep empty instances."""
        raw = yaml.safe_load(verify_yaml.read_text())
        defaults = raw["defaults"]
        dc_data = raw["dcs"]["dfw14"]
        repo_root = dc_tree.parent

        rec = _build_dc_record("dfw14", dc_data, defaults, repo_root=repo_root)
        assert rec.roles["ns"].instances == []
        assert rec.roles["ns"].anycast_vips == ["192.0.2.10"]

    def test_ensure_all_with_dc_root(
        self,
        store: SQLiteStore,
        verify_yaml: Path,
        dc_tree: Path,
    ) -> None:
        count = ensure_all_dcs(
            store,
            verify_yaml,
            dc_root=dc_tree,
            quiet=True,
        )
        assert count == 3

        jfk = store.dcs.get_dc("jfk12")
        assert jfk is not None
        ns_inst = jfk.roles["ns"].instances
        assert len(ns_inst) == 2
        assert {i.hostname for i in ns_inst} == {"NS101", "NS102"}

        dfw = store.dcs.get_dc("dfw14")
        assert dfw is not None
        assert len(dfw.roles["ns"].instances) == 0

    def test_ensure_dc_with_dc_root(
        self,
        store: SQLiteStore,
        verify_yaml: Path,
        dc_tree: Path,
    ) -> None:
        rec = ensure_dc(
            store,
            "jfk12",
            verify_yaml,
            dc_root=dc_tree,
            quiet=True,
        )
        assert rec is not None
        assert len(rec.roles["ns"].instances) == 2
        assert len(rec.roles["ens"].instances) == 1

    def test_anycast_vips_from_compute(
        self,
        verify_yaml: Path,
        dc_tree: Path,
    ) -> None:
        raw = yaml.safe_load(verify_yaml.read_text())
        rec = _build_dc_record(
            "jfk12",
            raw["dcs"]["jfk12"],
            raw["defaults"],
            repo_root=dc_tree.parent,
        )
        ns101 = rec.roles["ns"].instances[0]
        assert "192.0.2.10" in ns101.anycast_vips
        assert "192.0.2.10" in ns101.anycast_vips


# ── With instance_overrides + compute merge ──────────────────────────


_VERIFY_WITH_OVERRIDES = {
    "defaults": {"probe_region": ["nrt"]},
    "dcs": {
        "jfk12": {
            "roles": {
                "ns": {
                    "features": ["infoblox_status"],
                    "anycast": ["192.0.2.10"],
                    "instance_overrides": [
                        {"instance_name": "NS103", "management_ip": "192.0.2.10"},
                    ],
                },
            },
        },
    },
}


class TestOverrideMerge:
    """instance_overrides from verify.yaml are merged with compute.yaml."""

    @pytest.fixture()
    def verify_yaml_ov(self, tmp_path: Path) -> Path:
        p = tmp_path / "verify_ov.yaml"
        p.write_text(yaml.dump(_VERIFY_WITH_OVERRIDES), encoding="utf-8")
        return p

    def test_override_adds_lab_instance(
        self,
        verify_yaml_ov: Path,
        dc_tree: Path,
    ) -> None:
        raw = yaml.safe_load(verify_yaml_ov.read_text())
        rec = _build_dc_record(
            "jfk12",
            raw["dcs"]["jfk12"],
            raw["defaults"],
            repo_root=dc_tree.parent,
        )

        ns = rec.roles["ns"]
        names = {i.hostname for i in ns.instances}
        assert "NS101" in names
        assert "NS102" in names
        assert "NS103" in names
        assert len(ns.instances) == 3

        lab = next(i for i in ns.instances if i.hostname == "NS103")
        assert lab.management_ip == "192.0.2.10"


# ── Real verify.yaml integration ────────────────────────────────────


class TestFromRealVerifyYaml:
    """Test auto-seed against the real verify.yaml + external dc/ tree."""

    @pytest.fixture()
    def real_verify_yaml(self) -> Path:
        p = Path(__file__).resolve().parent.parent / "verification" / "config" / "verify.yaml"
        if not p.is_file():
            pytest.skip("real verify.yaml not available")
        return p

    @pytest.fixture()
    def real_dc_root(self, real_verify_yaml: Path) -> Path:
        raw = yaml.safe_load(real_verify_yaml.read_text())
        dc_root_str = (raw.get("defaults") or {}).get("dc_root")
        if not dc_root_str:
            pytest.skip("defaults.dc_root not set in verify.yaml")
        dc_root_raw = Path(dc_root_str)
        if not dc_root_raw.is_absolute():
            dc_root_raw = (Path.cwd() / dc_root_raw).resolve()
        if not dc_root_raw.is_dir():
            pytest.skip(f"dc_root directory not found: {dc_root_raw}")
        return dc_root_raw

    def test_imports_all_real_dcs(
        self,
        store: SQLiteStore,
        real_verify_yaml: Path,
    ) -> None:
        count = ensure_all_dcs(store, real_verify_yaml, quiet=True)
        assert count >= 7
        for dc_name in ("jfk12", "sjc13", "nrt15", "nrt13", "ams12", "dfw14", "dfwl2"):
            dc = store.dcs.get_dc(dc_name)
            assert dc is not None, f"DC {dc_name} not imported"

    def test_single_dc_import_real(
        self,
        store: SQLiteStore,
        real_verify_yaml: Path,
    ) -> None:
        rec = ensure_dc(store, "dfwl2", real_verify_yaml, quiet=True)
        assert rec is not None
        assert "ns" in rec.roles
        assert len(rec.roles["ns"].instances) == 2  # NS101, NS102 from overrides

    def test_jfk02_has_instances_with_dc_root(
        self,
        store: SQLiteStore,
        real_verify_yaml: Path,
        real_dc_root: Path,
    ) -> None:
        """jfk12 has no instance_overrides — instances come from compute.yaml."""
        rec = ensure_dc(
            store,
            "jfk12",
            real_verify_yaml,
            dc_root=real_dc_root,
            quiet=True,
        )
        assert rec is not None
        ns_inst = rec.roles.get("ns", None)
        assert ns_inst is not None
        assert len(ns_inst.instances) > 0, "jfk12 NS instances should come from compute.yaml"
        names = {i.hostname for i in ns_inst.instances}
        assert "NS101" in names
