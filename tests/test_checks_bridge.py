"""Tests for dns_eyes.checks — verify standalone import paths and types."""

from __future__ import annotations


def test_base_types_importable():
    from dns_eyes.checks.base import (
        Check,
        CheckContext,
        CheckResult,
        Feature,
        FeatureContext,
        FeatureResult,
        Subcheck,
    )

    assert Subcheck is not None
    assert FeatureResult is not None
    assert FeatureContext is not None
    assert Check is Feature
    assert CheckContext is FeatureContext
    assert CheckResult is FeatureResult


def test_base_types_via_package_init():
    from dns_eyes.checks import (
        CheckResult,
        FeatureResult,
        Subcheck,
    )

    assert Subcheck is not None
    assert FeatureResult is not None
    assert CheckResult is FeatureResult


def test_subcheck_creation():
    from dns_eyes.checks.base import Subcheck

    sc = Subcheck(name="test", status="success", detail="ok")
    d = sc.as_dict()
    assert d["name"] == "test"
    assert d["status"] == "success"
    assert d["detail"] == "ok"


def test_feature_result_creation():
    from dns_eyes.checks.base import FeatureResult, Subcheck

    sub = Subcheck(name="s1", status="success")
    result = FeatureResult(
        feature_id="test_check",
        status="success",
        message="all good",
        subchecks=[sub],
    )
    d = result.as_dict()
    assert d["feature_id"] == "test_check"
    assert d["status"] == "success"
    assert len(d["subchecks"]) == 1


def test_registry_importable():
    from dns_eyes.checks.registry import default_feature_targets, known_features

    features = known_features()
    assert isinstance(features, list)
    assert len(features) > 0
    targets = default_feature_targets()
    assert "probe" in targets
    assert "infoblox" in targets


def test_registry_get_known_feature():
    from dns_eyes.checks.registry import get, known_features

    features = known_features()
    for fid in features:
        target, fn = get(fid)
        assert target in ("probe", "infoblox")
        assert callable(fn)


def test_dns_checks_importable():
    from dns_eyes.checks.dns.hostname_bind import FEATURE_ID as hb_id
    from dns_eyes.checks.dns.hostname_bind import TARGET as hb_target
    from dns_eyes.checks.dns.instance_dns_service import FEATURE_ID as svc_id
    from dns_eyes.checks.dns.instance_dns_service import TARGET as svc_target
    from dns_eyes.checks.dns.instance_fqdn import FEATURE_ID as fqdn_id
    from dns_eyes.checks.dns.instance_fqdn import TARGET as fqdn_target
    from dns_eyes.checks.dns.resolver_tcp import FEATURE_ID as rtcp_id
    from dns_eyes.checks.dns.resolver_tcp import TARGET as rtcp_target

    assert rtcp_id == "probe_dig_resolver_tcp"
    assert hb_id == "probe_dig_hostname_bind"
    assert fqdn_id == "probe_dig_instance_fqdn"
    assert svc_id == "probe_dig_instance_dns_service"
    assert rtcp_target == "probe"
    assert hb_target == "probe"
    assert fqdn_target == "probe"
    assert svc_target == "probe"


def test_infoblox_checks_importable():
    from dns_eyes.checks.infoblox.bfd import FEATURE_ID as bfd_id
    from dns_eyes.checks.infoblox.bfd import TARGET as bfd_target
    from dns_eyes.checks.infoblox.bgp import FEATURE_ID as bgp_id
    from dns_eyes.checks.infoblox.bgp import TARGET as bgp_target
    from dns_eyes.checks.infoblox.status import FEATURE_ID as st_id
    from dns_eyes.checks.infoblox.status import TARGET as st_target

    assert st_id == "infoblox_status"
    assert bgp_id == "infoblox_bgp"
    assert bfd_id == "infoblox_bfd"
    assert st_target == "infoblox"
    assert bgp_target == "infoblox"
    assert bfd_target == "infoblox"


def test_all_checks_have_run_function():
    from dns_eyes.checks.dns import hostname_bind, instance_dns_service, instance_fqdn, resolver_tcp
    from dns_eyes.checks.infoblox import bfd, bgp, status

    for mod in [resolver_tcp, hostname_bind, instance_fqdn, instance_dns_service, status, bgp, bfd]:
        assert hasattr(mod, "run"), f"{mod.__name__} missing run()"
        assert callable(mod.run), f"{mod.__name__}.run is not callable"
