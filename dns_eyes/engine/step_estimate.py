"""Estimate total remote steps for progress [n/total]."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from dns_eyes.config.verify_config import DCPlan, RolePlan, VerifyConfig

from dns_eyes.targets.resolver import count_resolver_queries, count_resolver_tcp_steps_for_anycast_list


def estimate_feature_steps(
    feature_id: str,
    *,
    num_instances: int,
    num_probes: int,
    options: dict[str, Any],
    role: str,
    num_anycast: int = 1,
    anycast_addresses: list[str] | None = None,
    instance_names: list[str] | None = None,
) -> int:
    ni = num_instances
    np = num_probes
    if feature_id == "probe_dig_instance_fqdn":
        from dns_eyes.checks.dns.instance_fqdn import count_filtered_instance_names

        if not options.get("instance_fqdn_enabled", True):
            return 0
        names_list = instance_names if instance_names is not None else []
        n_targets = count_filtered_instance_names(options, names_list)
        if n_targets <= 0 and instance_names is None and ni > 0:
            inc = options.get("instance_fqdn_include_instances")
            exc = options.get("instance_fqdn_exclude_instances") or []
            if inc is None and not exc:
                n_targets = ni
        nac = len(anycast_addresses) if anycast_addresses is not None else num_anycast
        if nac <= 0 or n_targets <= 0:
            return 0
        return np * nac * n_targets
    if feature_id == "probe_dig_instance_dns_service":
        from dns_eyes.checks.dns.instance_dns_service import count_filtered_for_dns_service
        from dns_eyes.targets.resolver import resolver_query_items_for_probe_tcp

        if not options.get("instance_dns_service_enabled", True):
            return 0
        names_list = instance_names if instance_names is not None else []
        n_targets = count_filtered_for_dns_service(options, names_list)
        if n_targets <= 0 and instance_names is None and ni > 0:
            inc = options.get("instance_dns_service_include_instances")
            if inc is None:
                inc = options.get("instance_fqdn_include_instances")
            exc = options.get("instance_dns_service_exclude_instances")
            if exc is None:
                exc = options.get("instance_fqdn_exclude_instances") or []
            if inc is None and not exc:
                n_targets = ni
        if n_targets <= 0:
            return 0
        nq = len(resolver_query_items_for_probe_tcp(options, anycast="0.0.0.0"))
        if nq <= 0:
            return 0
        return np * n_targets * nq
    if feature_id == "infoblox_bgp":
        family = str(options.get("bgp_family", "both")).lower()
        n_cmds = 1 if family == "ipv6" else (2 if family == "ipv4" else 3)
        return ni * n_cmds
    if feature_id == "infoblox_bfd":
        return ni
    if feature_id == "infoblox_ping":
        return ni
    if feature_id == "infoblox_status":
        return ni
    if feature_id in ("infoblox_dns_recursion", "infoblox_dns_upstream_ipv4"):
        return ni
    if feature_id == "probe_dig_hostname_bind":
        if num_anycast <= 0:
            return 0
        raw_ov = options.get("hostname_bind_samples_overrides")
        if isinstance(raw_ov, dict) and anycast_addresses:
            # Sum per-anycast samples when overrides are provided
            n_default = int(options.get("hostname_bind_samples", 6))
            total_samples = sum(
                max(1, int(raw_ov.get(ac, n_default))) if ac in raw_ov else n_default for ac in anycast_addresses
            )
            return np * total_samples
        n = int(options.get("hostname_bind_samples", 6))
        return np * n * num_anycast
    if feature_id == "probe_dig_resolver_tcp":
        if anycast_addresses is not None:
            subs = count_resolver_tcp_steps_for_anycast_list(options, anycast_addresses)
            if subs <= 0:
                return 0
            return np * subs
        if num_anycast <= 0:
            return 0
        return np * num_anycast * count_resolver_queries(options)
    return 1


def estimate_role_steps(
    features: list[str],
    *,
    num_instances: int,
    num_probes: int,
    options: dict[str, Any],
    role: str,
    num_anycast: int = 1,
    anycast_addresses: list[str] | None = None,
    instance_names: list[str] | None = None,
) -> int:
    return sum(
        estimate_feature_steps(
            fid,
            num_instances=num_instances,
            num_probes=num_probes,
            options=options,
            role=role,
            num_anycast=num_anycast,
            anycast_addresses=anycast_addresses,
            instance_names=instance_names,
        )
        for fid in features
    )


def estimate_dc_steps(
    roles_plans: dict[str, RolePlan],
    *,
    instances_by_role: dict[str, list],
    probe_hosts_by_role: dict[str, list],
) -> int:
    from dns_eyes.targets.compute import resolve_anycast_list_for_role

    total = 0
    for role_name, rplan in roles_plans.items():
        inst = instances_by_role.get(role_name, [])
        ph = probe_hosts_by_role.get(role_name, [])
        ac_list = resolve_anycast_list_for_role(rplan.anycast, inst, role_name)
        nac = len(ac_list)
        inames = [str(i.get("instance_name", "")).strip() for i in inst if i.get("instance_name")]
        total += estimate_role_steps(
            rplan.features,
            num_instances=len(inst),
            num_probes=len(ph),
            options=rplan.options,
            role=role_name,
            num_anycast=nac,
            anycast_addresses=ac_list,
            instance_names=inames,
        )
    return total


def estimate_dc_steps_for_run(
    dc_plan: DCPlan,
    vcfg: VerifyConfig,
    *,
    compute: dict,
    probe_prof: Any,
    passed_probe_keys: set[tuple[str, str | None]] | None = None,
    passed_mgmt_ips: set[str] | None = None,
    target_filter: frozenset[str] | None = None,
    probe_region_override: Any | None = None,
    instance_name_filter: str | None = None,
    role_filter: frozenset[str] | None = None,
) -> int:
    """Remote steps that ``runner.run_dc`` will actually execute (matches skip logic)."""
    from dns_eyes.checks.registry import get
    from dns_eyes.config.verify_config import expand_probe_hosts
    from dns_eyes.targets.compute import list_instances_for_role, management_ip, resolve_anycast_list_for_role

    total = 0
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
            probe_hosts = expand_probe_hosts(
                probe_prof, vcfg, rplan, dc_plan.dc, probe_region_override=probe_region_override
            )
        except (KeyError, ValueError, TypeError):
            continue
        if passed_probe_keys is not None:
            probe_hosts = [(h, u) for h, u in probe_hosts if (h, u) in passed_probe_keys]
        # Use raw_instances for anycast resolution to match runner.run_dc behaviour
        ac_list = resolve_anycast_list_for_role(rplan.anycast, raw_instances, role_name)
        nac = len(ac_list)
        for feat_id in rplan.features:
            try:
                target, _fn = get(feat_id)
            except KeyError:
                continue
            if target_filter is not None and target not in target_filter:
                continue
            if target == "infoblox" and not instances:
                continue
            if target == "probe" and not probe_hosts:
                continue
            inames = [str(i.get("instance_name", "")).strip() for i in instances if i.get("instance_name")]
            total += estimate_feature_steps(
                feat_id,
                num_instances=len(instances),
                num_probes=len(probe_hosts),
                options=rplan.options,
                role=role_name,
                num_anycast=nac,
                anycast_addresses=ac_list,
                instance_names=inames,
            )
    return total
