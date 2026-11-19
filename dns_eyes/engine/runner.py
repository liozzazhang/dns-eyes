"""Execute verify plan: DC -> role -> feature -> aggregated statuses."""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

FeatureTarget = Literal["probe", "infoblox"]

log = logging.getLogger(__name__)

from dns_eyes.agents.pool import clamp_probe_workers
from dns_eyes.checks.base import FeatureContext, FeatureResult
from dns_eyes.checks.registry import get
from dns_eyes.config.verify_config import DCPlan, VerifyConfig, expand_probe_hosts
from dns_eyes.engine.step_estimate import estimate_dc_steps_for_run
from dns_eyes.targets.compute import (
    list_instances_for_role,
    load_compute_for_verify,
    management_ip,
    resolve_anycast_for_role,
    resolve_anycast_list_for_role,
    resolve_dc_data_root,
)
from dns_eyes.targets.profiles import load_ssh_profiles
from dns_eyes.utils.progress import ProgressTracker

OverallStatus = Literal["success", "failure"]


def _apply_db_probe_hosts(
    probe_prof: Any,
    store: Any,
    secret_resolver: Callable[[str], str | None] | None = None,
) -> None:
    """Overlay probe_prof.regions with active probes from the DB store.

    For every (region, dc_name) pair that has active probes in the DB,
    replace the yaml-sourced host list so that portal hostname edits
    take effect immediately in verify runs.  Probes with status
    ``"disabled"`` or missing region/dc_name/hostname are skipped.
    Auth settings (password, ssh_config, etc.) remain from the yaml.

    Also populates ``probe_prof.key_only_hosts`` with hostnames whose
    DB config has ``key_only: true``, so ``run_probe_ssh`` can suppress
    the global password and use SSH key auth instead.

    When *secret_resolver* is provided, probes carrying a ``key_secret_ref``
    have their (encrypted) SSH key decrypted and recorded in
    ``probe_prof.key_secret_files`` so ``run_probe_ssh`` can authenticate with
    that key.  Without a resolver those probes fall back to ambient key auth.
    Likewise a ``password_secret_ref`` is resolved into
    ``probe_prof.host_passwords``.
    """
    if store is None or not hasattr(store, "probes"):
        return
    from collections import defaultdict

    grouped: dict[tuple[str, str], list[tuple[str, str | None]]] = defaultdict(list)
    for p in store.probes.list_probes():
        if p.status == "disabled" or not p.hostname or not p.region or not p.dc_name:
            continue
        if getattr(p, "probe_type", "ssh") != "ssh":
            continue  # infoblox probes are not SSH probes used by the runner
        user_override: str | None = (p.config.get("user") or None) if p.config else None
        grouped[(p.region.lower(), p.dc_name.lower())].append((p.hostname, user_override))
        if p.config and p.config.get("key_only"):
            if hasattr(probe_prof, "key_only_hosts"):
                probe_prof.key_only_hosts.add(p.hostname)
        key_ref = (p.config or {}).get("key_secret_ref") if p.config else None
        if key_ref and secret_resolver is not None and hasattr(probe_prof, "key_secret_files"):
            try:
                key_text = secret_resolver(str(key_ref).strip())
            except Exception:
                key_text = None
                log.debug("key_secret_ref %r resolution failed for %s", key_ref, p.hostname, exc_info=True)
            if key_text:
                probe_prof.key_secret_files[p.hostname] = key_text
        pw_ref = (p.config or {}).get("password_secret_ref")
        if pw_ref and secret_resolver is not None and hasattr(probe_prof, "host_passwords"):
            try:
                pw = secret_resolver(str(pw_ref).strip())
            except Exception:
                pw = None
                log.debug("password_secret_ref %r resolution failed for %s", pw_ref, p.hostname, exc_info=True)
            if pw:
                probe_prof.host_passwords[p.hostname] = pw

    for (region, dc_name), hosts in grouped.items():
        if region not in probe_prof.regions:
            probe_prof.regions[region] = {}
        probe_prof.regions[region][dc_name] = hosts


def format_feature_targets_block(vcfg: VerifyConfig) -> str:
    ft = vcfg.feature_targets
    probe = ", ".join(ft.get("probe", []))
    infoblox = ", ".join(ft.get("infoblox", []))
    return f"Feature targets (probe vs Infoblox):\n  probe:    {probe}\n  infoblox: {infoblox}"


def format_run_plan(
    dc_plan: DCPlan,
    vcfg: VerifyConfig,
    compute: dict[str, Any],
    probe_prof: Any,
    *,
    total_steps: int,
    passed_probe_keys: set[tuple[str, str | None]] | None = None,
    passed_mgmt_ips: set[str] | None = None,
    probe_region_override: Any | None = None,
) -> str:
    """Human-readable summary: DC, machine counts, features per role."""
    lines = [
        f"=== Plan: DC={dc_plan.dc} ===",
        f"Total remote steps (this run): {total_steps}",
    ]
    if passed_probe_keys is not None or passed_mgmt_ips is not None:
        lines.append("(after preflight: using only targets that passed SSH checks)")
    probe_union: set[str] = set()
    mgmt_union: set[str] = set()
    role_lines: list[str] = []
    for role_name, rplan in sorted(dc_plan.roles.items()):
        insts = list_instances_for_role(compute, role_name, rplan.instance_overrides)
        if passed_mgmt_ips is not None:
            insts = [i for i in insts if management_ip(i) in passed_mgmt_ips]
        try:
            ph = expand_probe_hosts(probe_prof, vcfg, rplan, dc_plan.dc, probe_region_override=probe_region_override)
        except (KeyError, ValueError, TypeError) as e:
            ph = []
            reg_s = f"(probe region error: {e})"
            log.warning("format_run_plan: probe region expansion error for role=%s dc=%s: %s", role_name, dc_plan.dc, e)
        else:
            reg_s = "probe_region expanded"
        if passed_probe_keys is not None:
            ph = [(h, u) for h, u in ph if (h, u) in passed_probe_keys]
        for h, _u in ph:
            probe_union.add(h)
        for inst in insts:
            mgmt_union.add(management_ip(inst))
        role_lines.append(
            f"  role={role_name}: {len(insts)} Infoblox instance(s), {len(ph)} probe host(s), "
            f"{len(rplan.features)} feature(s) [{reg_s}]"
        )
    lines.append(f"Probe hosts (this DC, union across roles): {len(probe_union)}")
    lines.append(f"Infoblox mgmt IPs (this DC, compute.yaml +/- instance_overrides): {len(mgmt_union)}")
    lines.append("")
    lines.append(format_feature_targets_block(vcfg))
    lines.extend(role_lines)
    return "\n".join(lines)


def run_dc(
    dc_plan: DCPlan,
    vcfg: VerifyConfig,
    *,
    repo_root: Path | None,
    ssh_profiles_path: Path,
    progress: ProgressTracker | None,
    debug: Callable[[str], None] | None = None,
    passed_probe_keys: set[tuple[str, str | None]] | None = None,
    passed_mgmt_ips: set[str] | None = None,
    target_filter: frozenset[FeatureTarget] | None = None,
    probe_region_override: Any | None = None,
    instance_name_filter: str | None = None,
    role_filter: frozenset[str] | None = None,
    feature_filter: frozenset[str] | None = None,
    probe_store: Any | None = None,
    secret_resolver: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    log.info(
        "run_dc: starting DC=%s roles=%s target_filter=%s feature_filter=%s",
        dc_plan.dc,
        sorted(dc_plan.roles),
        target_filter,
        feature_filter,
    )
    _t0 = time.monotonic()
    root = resolve_dc_data_root(vcfg.dc_root, repo_root)
    compute = load_compute_for_verify(root, dc_plan.dc)
    probe_prof, ib_prof = load_ssh_profiles(ssh_profiles_path)
    _apply_db_probe_hosts(probe_prof, probe_store, secret_resolver)

    roles_out: dict[str, Any] = {}
    dc_failed = False

    for role_name, rplan in dc_plan.roles.items():
        if role_filter and role_name not in role_filter:
            continue
        raw_instances = list_instances_for_role(compute, role_name, rplan.instance_overrides)
        instances = raw_instances
        if passed_mgmt_ips is not None:
            instances = [i for i in instances if management_ip(i) in passed_mgmt_ips]
        if instance_name_filter:
            want = instance_name_filter.strip().upper()
            instances = [i for i in instances if str(i.get("instance_name", "")).upper() == want]
        try:
            raw_probe_hosts = expand_probe_hosts(
                probe_prof, vcfg, rplan, dc_plan.dc, probe_region_override=probe_region_override
            )
        except (KeyError, ValueError, TypeError) as e:
            log.warning(
                "run_dc: DC=%s role=%s — failed to expand probe hosts: %s",
                dc_plan.dc,
                role_name,
                e,
            )
            roles_out[role_name] = {
                "status": "failure",
                "error": str(e),
                "features": {},
            }
            dc_failed = True
            continue

        probe_hosts = list(raw_probe_hosts)
        if passed_probe_keys is not None:
            probe_hosts = [(h, u) for h, u in probe_hosts if (h, u) in passed_probe_keys]

        anycast = resolve_anycast_for_role(rplan.anycast, raw_instances, role_name)
        anycast_list = resolve_anycast_list_for_role(rplan.anycast, raw_instances, role_name)

        feats_out: dict[str, Any] = {}
        role_failed = False

        if progress:
            progress.section(
                f"dc={dc_plan.dc} role={role_name.upper()} · "
                f"instances={len(instances)} · probes={len(probe_hosts)} · features={len(rplan.features)}"
            )

        verbose_progress = bool(debug) or os.environ.get("VERIFICATION_PROGRESS_VERBOSE", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )

        for feat_id in rplan.features:
            # Hard guard: skip features not in the requested filter even if plan
            # mutation above was somehow bypassed.
            if feature_filter is not None and feat_id not in feature_filter:
                continue
            try:
                target, fn = get(feat_id)
            except KeyError as e:
                log.warning(
                    "run_dc: DC=%s role=%s — unknown feature_id=%r: %s",
                    dc_plan.dc,
                    role_name,
                    feat_id,
                    e,
                )
                feats_out[feat_id] = {
                    "feature_id": feat_id,
                    "status": "failure",
                    "message": str(e),
                    "subchecks": [],
                }
                role_failed = True
                continue

            if target_filter is not None and target not in target_filter:
                continue

            if target == "infoblox" and not instances:
                if instance_name_filter:
                    # Instance doesn't belong to this role — record as skipped so
                    # the user can see why Infoblox features are absent here.
                    available = [i.get("instance_name") for i in raw_instances if i.get("instance_name")]
                    if available:
                        skip_msg = (
                            f"instance '{instance_name_filter}' not found in {role_name.upper()} role "
                            f"(role has: {available[:5]})"
                        )
                    else:
                        skip_msg = f"no {role_name.upper()} instances in compute.yaml"
                    feats_out[feat_id] = FeatureResult(feat_id, "skipped", message=skip_msg).as_dict()
                    continue
                rn = role_name.upper()
                if raw_instances and passed_mgmt_ips is not None:
                    msg = (
                        f"no {rn} instances left after preflight — mgmt SSH failed or excluded for all "
                        f"{len(raw_instances)} instance(s) listed in compute.yaml"
                    )
                else:
                    msg = f"no {rn} instances in compute.yaml"
                feats_out[feat_id] = FeatureResult(feat_id, "failure", message=msg).as_dict()
                role_failed = True
                continue

            if target == "probe" and not probe_hosts:
                if raw_probe_hosts and passed_probe_keys is not None:
                    msg = (
                        "no probe hosts left after preflight — SSH failed for all "
                        f"{len(raw_probe_hosts)} host(s) configured for this region/DC"
                    )
                else:
                    msg = "no probe hosts resolved for region/dc"
                feats_out[feat_id] = FeatureResult(feat_id, "failure", message=msg).as_dict()
                role_failed = True
                continue

            probe_workers = clamp_probe_workers(vcfg.probe_concurrency, len(probe_hosts))
            ctx = FeatureContext(
                dc=dc_plan.dc,
                role=role_name,
                repo_root=root,
                compute_data=compute,
                instances=instances,
                probe_profile=probe_prof,
                infoblox_profile=ib_prof.for_dc(dc_plan.dc),
                probe_hosts=probe_hosts,
                anycast=anycast,
                options=dict(rplan.options or {}),
                anycast_list=anycast_list,
                progress=progress,
                debug=debug,
                verbose_progress=verbose_progress,
                detail_max_chars=vcfg.output.detail_max_chars,
                probe_concurrency=probe_workers,
            )
            result = fn(ctx)
            feats_out[feat_id] = result.as_dict()
            if result.status not in ("success", "skipped"):
                role_failed = True

        rs: OverallStatus = "failure" if role_failed else "success"
        if rs == "failure":
            dc_failed = True
        roles_out[role_name] = {"status": rs, "features": feats_out, "anycast_vips": anycast_list}

    dc_status: OverallStatus = "failure" if dc_failed else "success"
    elapsed = time.monotonic() - _t0
    log.info(
        "run_dc: finished DC=%s status=%s roles=%d elapsed=%.1fs",
        dc_plan.dc,
        dc_status,
        len(roles_out),
        elapsed,
    )
    return {
        "dc": dc_plan.dc,
        "status": dc_status,
        "roles": roles_out,
    }


def run_verify_file(
    vcfg: VerifyConfig,
    *,
    dc_filter: str | None,
    repo_root: Path | None,
    ssh_profiles_path: Path,
    progress_stream: Any | None,
    debug: Callable[[str], None] | None = None,
    preflight_filters: dict[str, tuple[set[tuple[str, str | None]], set[str]]] | None = None,
    target_filter: frozenset[FeatureTarget] | None = None,
    probe_region_override: Any | None = None,
    instance_name_filter: str | None = None,
    role_filter: frozenset[str] | None = None,
    feature_filter: frozenset[str] | None = None,
    probe_store: Any | None = None,
    secret_resolver: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Run all DCs in config or a single ``dc_filter``."""
    log.info(
        "run_verify_file: starting dc_filter=%s target_filter=%s role_filter=%s feature_filter=%s",
        dc_filter,
        target_filter,
        role_filter,
        feature_filter,
    )
    _t0 = time.monotonic()
    dc_data_root = resolve_dc_data_root(vcfg.dc_root, repo_root)
    probe_prof, _ib = load_ssh_profiles(ssh_profiles_path)
    _apply_db_probe_hosts(probe_prof, probe_store, secret_resolver)

    dcs = vcfg.dcs
    if dc_filter:
        dc_l = dc_filter.lower()
        if dc_l not in dcs:
            log.warning("run_verify_file: DC %r not found in verify config (have: %s)", dc_filter, sorted(dcs))
            raise KeyError(f"DC {dc_filter!r} not in verify config (have: {sorted(dcs)})")
        dcs = {dc_l: dcs[dc_l]}

    reports: list[dict[str, Any]] = []
    for plan in dcs.values():
        compute = load_compute_for_verify(dc_data_root, plan.dc)
        pprobe: set[tuple[str, str | None]] | None = None
        pmgmt: set[str] | None = None
        if preflight_filters and plan.dc in preflight_filters:
            pprobe, pmgmt = preflight_filters[plan.dc]
        total = estimate_dc_steps_for_run(
            plan,
            vcfg,
            compute=compute,
            probe_prof=probe_prof,
            passed_probe_keys=pprobe,
            passed_mgmt_ips=pmgmt,
            target_filter=target_filter,
            probe_region_override=probe_region_override,
            instance_name_filter=instance_name_filter,
            role_filter=role_filter,
        )
        progress: ProgressTracker | None = None
        if total > 0 and progress_stream is not None:
            progress = ProgressTracker(total, stream=progress_stream)

        rep = run_dc(
            plan,
            vcfg,
            repo_root=repo_root,
            ssh_profiles_path=ssh_profiles_path,
            progress=progress,
            debug=debug,
            passed_probe_keys=pprobe,
            passed_mgmt_ips=pmgmt,
            target_filter=target_filter,
            probe_region_override=probe_region_override,
            instance_name_filter=instance_name_filter,
            role_filter=role_filter,
            feature_filter=feature_filter,
            probe_store=probe_store,
            secret_resolver=secret_resolver,
        )
        reports.append(rep)

    overall: OverallStatus = "failure" if any(r["status"] == "failure" for r in reports) else "success"
    elapsed = time.monotonic() - _t0
    log.info(
        "run_verify_file: finished status=%s dcs=%d elapsed=%.1fs",
        overall,
        len(reports),
        elapsed,
    )
    return {"status": overall, "dcs": {r["dc"]: r for r in reports}}


def run_verify_matrix_for_dc(
    verify_config_path: Path,
    dc: str,
    ssh_profiles_path: Path,
    *,
    repo_root: Path | None = None,
    target_filter: frozenset[FeatureTarget],
    run_preflight: bool = True,
    preflight_progress: Callable[[str], None] | None = None,
    progress_stream: Any | None = None,
    debug: Callable[[str], None] | None = None,
    probe_region_override: Any | None = None,
    instance_name_filter: str | None = None,
    dc_root_override: Path | None = None,
    role_filter: frozenset[str] | None = None,
    feature_filter: frozenset[str] | None = None,
    dc_plan_override: Any | None = None,
    probe_store: Any | None = None,
    secret_resolver: Callable[[str], str | None] | None = None,
) -> tuple[int, dict[str, Any], list[Any] | None]:
    """Load ``datacenters.yaml``, optionally preflight, then run one DC.

    ``dc_plan_override`` allows callers (e.g. the scheduler) to supply a
    ``DCPlan`` built from the DB instead of the one parsed from datacenters.yaml.
    When provided it replaces the YAML-derived plan for the requested DC so
    the DB is the single source of truth for roles / options / anycast.
    """
    from dns_eyes.config.verify_config import load_verify_config
    from dns_eyes.engine.preflight import preflight_all_targets_failed, preflight_pass_sets
    from dns_eyes.engine.preflight import run_preflight as _run_preflight

    log.info(
        "run_verify_matrix_for_dc: starting DC=%s target_filter=%s run_preflight=%s feature_filter=%s",
        dc,
        target_filter,
        run_preflight,
        feature_filter,
    )
    _t0 = time.monotonic()

    try:
        vcfg = load_verify_config(verify_config_path)
    except (OSError, ValueError) as e:
        log.error("run_verify_matrix_for_dc: failed to load verify config %s: %s", verify_config_path, e)
        return 2, {"status": "failure", "error": str(e)}, None

    if dc_root_override is not None:
        vcfg.dc_root = dc_root_override

    dc_l = dc.lower()

    # Inject the DB-resolved plan when supplied — this is the fix for the
    # single-source-of-truth problem: the DB (not datacenters.yaml) is canonical.
    if dc_plan_override is not None:
        vcfg.dcs[dc_l] = dc_plan_override

    if dc_l not in vcfg.dcs:
        log.warning(
            "run_verify_matrix_for_dc: DC %r not in verify config (have: %s)",
            dc,
            sorted(vcfg.dcs),
        )
        return (
            2,
            {
                "status": "failure",
                "error": f"DC {dc!r} not in verify config (have: {sorted(vcfg.dcs)})",
            },
            None,
        )

    root = resolve_dc_data_root(vcfg.dc_root, repo_root)
    plan = vcfg.dcs[dc_l]
    # Apply feature filter when retrying only specific failed features.
    # This mutates the plan in-place so preflight and execution both see the filtered list.
    # The filter is also applied per-feature in run_dc as a hard guard.
    if feature_filter:
        log.info(
            "DC %s: applying feature_filter=%s to plan roles %s",
            dc,
            sorted(feature_filter),
            sorted(plan.roles),
        )
        for rp in plan.roles.values():
            before = list(rp.features)
            rp.features = [f for f in rp.features if f in feature_filter]
            log.info("DC %s role=%s: features %s → %s", dc, rp.role, before, rp.features)
    probe_prof, ib_prof = load_ssh_profiles(ssh_profiles_path)
    _apply_db_probe_hosts(probe_prof, probe_store, secret_resolver)  # DB overrides yaml hostnames

    preflight_filters: dict[str, tuple[set[tuple[str, str | None]], set[str]]] | None = None
    preflight_rows_out: list[Any] | None = None
    if run_preflight:
        probes_only = target_filter == frozenset({"probe"})
        infoblox_only = target_filter == frozenset({"infoblox"})
        rows = _run_preflight(
            dc_plan=plan,
            probe_prof=probe_prof,
            ib_prof=ib_prof,
            repo_root=root,
            progress=preflight_progress,
            probes_only=probes_only,
            infoblox_only=infoblox_only,
            vcfg=vcfg,
            probe_region_override=probe_region_override,
            infoblox_instance_name=instance_name_filter,
        )
        preflight_rows_out = rows
        if instance_name_filter and infoblox_only and not rows:
            return (
                2,
                {
                    "status": "failure",
                    "error": f"no Infoblox mgmt preflight target for instance {instance_name_filter!r} "
                    f"(check datacenters.yaml / compute for DC {dc_l!r})",
                },
                rows,
            )
        if progress_stream is not None and preflight_rows_out is not None:
            from dns_eyes.engine.preflight import format_preflight_table

            print(file=progress_stream)
            print(format_preflight_table(preflight_rows_out), file=progress_stream)
            print(file=progress_stream)

        if preflight_all_targets_failed(rows):
            log.warning(
                "run_verify_matrix_for_dc: DC=%s preflight — all SSH targets failed, aborting run",
                dc,
            )
            return (
                3,
                {"status": "failure", "error": "preflight: all SSH targets failed", "preflight_rows": rows},
                rows,
            )
        preflight_filters = {plan.dc: preflight_pass_sets(rows)}

    report = run_verify_file(
        vcfg,
        dc_filter=dc,
        repo_root=repo_root,
        ssh_profiles_path=ssh_profiles_path,
        progress_stream=progress_stream,
        debug=debug,
        preflight_filters=preflight_filters,
        target_filter=target_filter,
        probe_region_override=probe_region_override,
        instance_name_filter=instance_name_filter,
        role_filter=role_filter,
        feature_filter=feature_filter,
        probe_store=probe_store,
        secret_resolver=secret_resolver,
    )
    rc = 0 if report["status"] == "success" else 1
    elapsed = time.monotonic() - _t0
    if rc == 0:
        log.info(
            "run_verify_matrix_for_dc: DC=%s completed successfully in %.1fs",
            dc,
            elapsed,
        )
    else:
        log.warning(
            "run_verify_matrix_for_dc: DC=%s finished with failures (rc=%d) in %.1fs",
            dc,
            rc,
            elapsed,
        )
    return rc, report, preflight_rows_out
