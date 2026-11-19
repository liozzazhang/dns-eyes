"""Tests for Pydantic result models and diff logic."""

from __future__ import annotations

from dns_eyes.config.models import (
    DCRecord,
    FeatureRecord,
    RoleRecord,
    RunRecord,
    SubcheckRecord,
    diff_runs,
)


def _make_run(
    run_id: str = "r1",
    status: str = "success",
    dc: str = "dfw14",
    features: dict[str, str] | None = None,
) -> RunRecord:
    """Helper: create a minimal RunRecord with one DC / one role."""
    if features is None:
        features = {"bgp": "success", "bfd": "success"}

    feat_map = {
        fid: FeatureRecord(
            feature_id=fid,
            status=st,
            subchecks=[SubcheckRecord(name=f"{fid}-sub1", status=st)],
        )
        for fid, st in features.items()
    }
    return RunRecord(
        run_id=run_id,
        status=status,
        dc_filter=dc,
        dcs={
            dc: DCRecord(
                dc=dc,
                status=status,
                roles={"ns": RoleRecord(role="ns", status=status, features=feat_map)},
            )
        },
    )


# ── RunRecord ─────────────────────────────────────────────────────────


def test_run_record_serialization():
    r = _make_run()
    data = r.model_dump()
    assert data["run_id"] == "r1"
    assert data["dcs"]["dfw14"]["roles"]["ns"]["features"]["bgp"]["status"] == "success"


def test_run_record_json_roundtrip():
    r = _make_run()
    j = r.model_dump_json()
    r2 = RunRecord.model_validate_json(j)
    assert r2.run_id == r.run_id
    assert r2.dcs["dfw14"].roles["ns"].features["bgp"].subchecks[0].name == "bgp-sub1"


def test_from_report():
    report = {
        "status": "failure",
        "dcs": {
            "dfw14": {
                "status": "failure",
                "roles": {
                    "ns": {
                        "status": "failure",
                        "features": {
                            "bgp": {
                                "status": "success",
                                "message": "OK",
                                "subchecks": [{"name": "peer-1", "status": "success", "detail": "up"}],
                            },
                            "bfd": {
                                "status": "failure",
                                "message": "2/3 sessions down",
                                "subchecks": [],
                            },
                        },
                    }
                },
            }
        },
    }
    rec = RunRecord.from_report(report, dc_filter="dfw14")
    assert rec.status == "failure"
    assert rec.dcs["dfw14"].roles["ns"].features["bgp"].status == "success"
    assert rec.dcs["dfw14"].roles["ns"].features["bfd"].status == "failure"
    assert rec.dc_filter == "dfw14"


# ── diff ──────────────────────────────────────────────────────────────


def test_diff_no_changes():
    r1 = _make_run("r1")
    r2 = _make_run("r2")
    d = diff_runs(r1, r2)
    assert not d.has_changes
    assert d.regressions == []
    assert d.fixes == []


def test_diff_regression():
    r1 = _make_run("r1", features={"bgp": "success", "bfd": "success"})
    r2 = _make_run("r2", status="failure", features={"bgp": "failure", "bfd": "success"})
    d = diff_runs(r1, r2)
    assert d.has_changes
    assert len(d.regressions) == 1
    assert d.regressions[0].feature_id == "bgp"
    assert d.fixes == []


def test_diff_fix():
    r1 = _make_run("r1", status="failure", features={"bgp": "failure"})
    r2 = _make_run("r2", features={"bgp": "success"})
    d = diff_runs(r1, r2)
    assert len(d.fixes) == 1
    assert d.fixes[0].feature_id == "bgp"


def test_diff_new_feature():
    r1 = _make_run("r1", features={"bgp": "success"})
    r2 = _make_run("r2", features={"bgp": "success", "status": "success"})
    d = diff_runs(r1, r2)
    new_feats = [f for f in d.features if f.old_status is None]
    assert len(new_feats) == 1
    assert new_feats[0].feature_id == "status"
