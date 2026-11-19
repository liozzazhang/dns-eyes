"""Tests for GitHub Pages report generation."""

from __future__ import annotations

from pathlib import Path

from dns_eyes.report.render import scan_ghpages_reports, write_ghpages_portal


def _write_fake_reports(src_dir: Path, dc: str, count: int = 3) -> None:
    src_dir.mkdir(parents=True, exist_ok=True)
    for i in range(count):
        ts = f"2026032{i}T060000Z"
        stem = f"verify-{dc}-{ts}"
        (src_dir / f"{stem}.html").write_text("<html><body>report</body></html>", encoding="utf-8")
        (src_dir / f"{stem}.yaml").write_text(f"status: {'success' if i % 2 == 0 else 'failure'}\n", encoding="utf-8")


def test_scan_ghpages_reports(tmp_path: Path):
    src = tmp_path / "src"
    _write_fake_reports(src, "dfw14", count=3)
    entries = scan_ghpages_reports(src)
    assert len(entries) == 3
    assert entries[0].dc == "dfw14"
    assert entries[0].ts_key > entries[1].ts_key


def test_scan_empty_dir(tmp_path: Path):
    entries = scan_ghpages_reports(tmp_path / "nonexistent")
    assert entries == []


def test_write_ghpages_portal(tmp_path: Path):
    portal = tmp_path / "docs"
    src = portal / "src"
    _write_fake_reports(src, "dfw14", count=2)
    _write_fake_reports(src, "sjc12", count=1)

    written = write_ghpages_portal(portal)
    assert (portal / "index.html").is_file()
    assert (portal / "dfw14" / "index.html").is_file()
    assert (portal / "sjc12" / "index.html").is_file()
    assert len(written) == 3

    idx_html = (portal / "index.html").read_text()
    assert "dfw14" in idx_html
    assert "sjc12" in idx_html

    dc_html = (portal / "dfw14" / "index.html").read_text()
    assert "verify-dfw14" in dc_html


def test_write_ghpages_custom_reports_dir(tmp_path: Path):
    portal = tmp_path / "docs"
    reports = tmp_path / "reports"
    _write_fake_reports(reports, "lab01")

    write_ghpages_portal(portal, reports_dir=reports)
    assert (portal / "index.html").is_file()
    assert (portal / "lab01" / "index.html").is_file()
