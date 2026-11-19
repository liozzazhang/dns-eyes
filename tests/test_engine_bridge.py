"""Tests for dns_eyes.engine — standalone import paths and functionality."""

from __future__ import annotations


def test_runner_importable():
    from dns_eyes.engine.runner import (
        run_dc,
        run_verify_file,
        run_verify_matrix_for_dc,
    )

    assert callable(run_dc)
    assert callable(run_verify_file)
    assert callable(run_verify_matrix_for_dc)


def test_preflight_importable():
    from dns_eyes.engine.preflight import (
        format_preflight_table,
        run_preflight,
    )

    assert callable(run_preflight)
    assert callable(format_preflight_table)


def test_preflight_row():
    from dns_eyes.engine.preflight import PreflightRow

    row = PreflightRow(target="192.0.2.10", kind="probe", ok=True, detail="ok")
    assert row.ok
    assert row.target == "192.0.2.10"


def test_preflight_all_targets_failed():
    from dns_eyes.engine.preflight import PreflightRow, preflight_all_targets_failed

    rows = [
        PreflightRow(target="h1", kind="probe", ok=False, detail="fail"),
        PreflightRow(target="h2", kind="probe", ok=False, detail="fail"),
    ]
    assert preflight_all_targets_failed(rows) is True

    rows_mixed = [
        PreflightRow(target="h1", kind="probe", ok=True, detail="ok"),
        PreflightRow(target="h2", kind="probe", ok=False, detail="fail"),
    ]
    assert preflight_all_targets_failed(rows_mixed) is False


def test_format_preflight_table():
    from dns_eyes.engine.preflight import PreflightRow, format_preflight_table

    rows = [
        PreflightRow(target="192.0.2.10", kind="probe (sjc/sjc14)", ok=True, detail="ok"),
        PreflightRow(target="192.0.2.10", kind="infoblox mgmt", ok=False, detail="timeout"),
    ]
    table = format_preflight_table(rows)
    assert "192.0.2.10" in table
    assert "OK" in table
    assert "FAIL" in table


def test_aggregator_functions():
    from dns_eyes.engine.aggregator import (
        aggregate_dc_status,
        aggregate_feature_status,
        aggregate_global_status,
        aggregate_role_status,
        count_by_status,
    )

    assert aggregate_feature_status([]) == "failure"
    assert aggregate_feature_status([{"status": "success"}]) == "success"
    assert aggregate_feature_status([{"status": "success"}, {"status": "failure"}]) == "failure"
    assert aggregate_feature_status([{"status": "skipped"}, {"status": "skipped"}]) == "skipped"

    assert aggregate_role_status({}) == "failure"
    assert aggregate_role_status({"bgp": {"status": "success"}}) == "success"
    assert aggregate_role_status({"bgp": {"status": "success"}, "bfd": {"status": "failure"}}) == "failure"

    assert aggregate_dc_status({}) == "failure"
    assert aggregate_dc_status({"ns": {"status": "success"}}) == "success"

    assert aggregate_global_status({}) == "failure"
    assert aggregate_global_status({"dfw14": {"status": "success"}}) == "success"

    counts = count_by_status([{"status": "success"}, {"status": "failure"}, {"status": "success"}])
    assert counts["success"] == 2
    assert counts["failure"] == 1


def test_report_export_importable():
    from dns_eyes.report.report_export import export_report

    assert callable(export_report)
