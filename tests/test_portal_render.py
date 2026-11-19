"""Tests for Jinja2 static report rendering."""

from __future__ import annotations

from pathlib import Path

from dns_eyes.config.models import (
    DCRecord,
    FeatureRecord,
    RoleRecord,
    RunRecord,
    SubcheckRecord,
    diff_runs,
)
from dns_eyes.report.render import (
    render_dc_report,
    render_diff,
    render_portal_index,
    write_report_site,
)


def _sample_run(run_id: str = "abc123", status: str = "success") -> RunRecord:
    return RunRecord(
        run_id=run_id,
        status=status,
        dc_filter="dfw14",
        dcs={
            "dfw14": DCRecord(
                dc="dfw14",
                status=status,
                roles={
                    "ns": RoleRecord(
                        role="ns",
                        status=status,
                        features={
                            "bgp": FeatureRecord(
                                feature_id="bgp",
                                status=status,
                                message="All peers up",
                                subchecks=[
                                    SubcheckRecord(name="peer-192.0.2.10", status="success", detail="Established"),
                                    SubcheckRecord(name="peer-192.0.2.10", status="success"),
                                ],
                            )
                        },
                    )
                },
            )
        },
    )


def test_render_dc_report():
    html = render_dc_report(_sample_run())
    assert "dns-eyes" in html
    assert "dfw14" in html
    assert "bgp" in html
    assert "peer-192.0.2.10" in html


def test_render_portal_index():
    runs = [_sample_run("r1"), _sample_run("r2", status="failure")]
    html = render_portal_index(runs)
    assert "Readiness Portal" in html
    assert "r1" in html
    assert "r2" in html


def test_render_diff():
    r1 = _sample_run("r1")
    r2 = _sample_run("r2", status="failure")
    r2.dcs["dfw14"].roles["ns"].features["bgp"].status = "failure"
    d = diff_runs(r1, r2)
    html = render_diff(d)
    assert "Diff" in html or "diff" in html
    assert "bgp" in html


def test_write_report_site(tmp_path: Path):
    runs = [_sample_run("r1"), _sample_run("r2")]
    written = write_report_site(runs, tmp_path / "out")
    assert len(written) == 3  # index.html + 2 run files
    assert (tmp_path / "out" / "index.html").is_file()
    assert (tmp_path / "out" / "runs" / "r1.html").is_file()
    assert (tmp_path / "out" / "runs" / "r2.html").is_file()
