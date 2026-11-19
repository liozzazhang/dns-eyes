"""Per-instance DNS service: ``dig @<instance>.<dc>.<suffix> <resolver_queries> +vc`` from probes.

Uses the same ``resolver_queries`` / ``resolver_queries_ipv4`` / ``resolver_queries_ipv6`` selection as
``probe_dig_resolver_tcp``, but the ``@`` target is each instance's service FQDN (not anycast VIPs).
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from dns_eyes.agents.pool import map_probes_ordered
from dns_eyes.agents.ssh_exec import run_probe_ssh
from dns_eyes.checks.base import FeatureContext, FeatureResult, Status, Subcheck
from dns_eyes.checks.dns.instance_fqdn import instance_fqdn
from dns_eyes.engine.step_estimate import estimate_feature_steps
from dns_eyes.targets.resolver import (
    dig_argv_tcp_vc,
    dig_tcp_vc_success,
    is_dig_servfail,
    is_dig_timeout,
    parse_dig_query_time,
    resolver_query_items_for_probe_tcp,
)
from dns_eyes.utils.detail_clip import clip_detail
from dns_eyes.utils.probe_session_noise import strip_ssh_session_stderr_noise
from dns_eyes.utils.term_out import fail_badge, ok_badge, short_probe_hostname

FEATURE_ID = "probe_dig_instance_dns_service"
_DIG_TRANSIENT_RETRY = 1
_DIG_TRANSIENT_RETRY_DELAY = 2

# Maximum concurrent instance targets per probe. Each instance runs all its
# queries in one goroutine, sharing the ControlMaster channel with other instances.
_MAX_INSTANCE_WORKERS = 4

TARGET = "probe"


def filtered_instance_names_for_dns_service(options: dict, instance_names: list[str]) -> list[str]:
    """Same semantics as instance FQDN filter, but ``instance_dns_service_*`` keys; include/exclude fall back to ``instance_fqdn_*``."""
    if not options.get("instance_dns_service_enabled", True):
        return []
    raw = [str(x).strip() for x in instance_names if str(x).strip()]
    if not raw:
        return []
    inc = options.get("instance_dns_service_include_instances")
    if inc is None:
        inc = options.get("instance_fqdn_include_instances")
    exc = options.get("instance_dns_service_exclude_instances")
    if exc is None:
        exc = options.get("instance_fqdn_exclude_instances") or []
    exc_u = {str(x).strip().upper() for x in exc if str(x).strip()}
    out: list[str] = []
    for n in raw:
        u = n.upper()
        if u in exc_u:
            continue
        if inc is not None:
            allow = {str(x).strip().upper() for x in inc if str(x).strip()}
            if u not in allow:
                continue
        out.append(n)
    return out


def count_filtered_for_dns_service(options: dict, instance_names: list[str]) -> int:
    return len(filtered_instance_names_for_dns_service(options, instance_names))


def run(ctx: FeatureContext) -> FeatureResult:
    names = [str(i.get("instance_name", "")).strip() for i in ctx.instances if i.get("instance_name")]
    n_steps = estimate_feature_steps(
        FEATURE_ID,
        num_instances=len(ctx.instances),
        num_probes=len(ctx.probe_hosts),
        options=ctx.options,
        role=ctx.role,
        num_anycast=1,
        anycast_addresses=["0.0.0.0"],
        instance_names=names,
    )

    if not ctx.options.get("instance_dns_service_enabled", True):
        if ctx.progress:
            ctx.progress.fast_forward(n_steps, f"{FEATURE_ID}: skipped (disabled)")
        return FeatureResult(
            FEATURE_ID,
            "skipped",
            message="per-instance DNS service checks disabled (instance_dns_service_enabled=false)",
        )

    targets = filtered_instance_names_for_dns_service(ctx.options, names)
    if not targets:
        if ctx.progress:
            ctx.progress.fast_forward(n_steps, f"{FEATURE_ID}: skipped (no instances)")
        return FeatureResult(
            FEATURE_ID,
            "skipped",
            message="no instance names after include/exclude (instance_dns_service_* / instance_fqdn_*)",
        )

    workers = max(1, ctx.probe_concurrency)

    def work_one_probe(host: str, uov: str | None) -> tuple[list[Subcheck], bool]:
        def _work_instance(inst_name: str) -> tuple[list[Subcheck], bool]:
            local: list[Subcheck] = []
            local_failed = False
            fqdn = instance_fqdn(inst_name, ctx.dc, ctx.options)
            queries = resolver_query_items_for_probe_tcp(ctx.options, anycast=fqdn)
            for q in queries:
                argv = dig_argv_tcp_vc(fqdn, q)
                if ctx.debug:
                    ctx.debug(f"probe {host} — {' '.join(argv)}")
                t0 = time.monotonic()
                proc = run_probe_ssh(
                    ctx.probe_profile,
                    host,
                    user_override=uov,
                    remote_argv=argv,
                    timeout=60,
                )
                elapsed_ms = (time.monotonic() - t0) * 1000
                out = proc.stdout or ""
                err = proc.stderr or ""
                ok = dig_tcp_vc_success(out, err, proc.returncode, q)
                # SERVFAIL on first query is transient (cold recursive cache).
                # TIMEOUT is also transient (brief network hiccup).  Retry once.
                if not ok and (is_dig_servfail(out) or is_dig_timeout(out, err)):
                    for _attempt in range(_DIG_TRANSIENT_RETRY):
                        time.sleep(_DIG_TRANSIENT_RETRY_DELAY)
                        if ctx.debug:
                            ctx.debug(f"probe {host} — retry after SERVFAIL/TIMEOUT — {' '.join(argv)}")
                        t0 = time.monotonic()
                        proc = run_probe_ssh(
                            ctx.probe_profile,
                            host,
                            user_override=uov,
                            remote_argv=argv,
                            timeout=60,
                        )
                        elapsed_ms = (time.monotonic() - t0) * 1000
                        out = proc.stdout or ""
                        err = proc.stderr or ""
                        ok = dig_tcp_vc_success(out, err, proc.returncode, q)
                        if ok:
                            break
                if not ok:
                    local_failed = True
                badge = ok_badge() if ok else fail_badge()
                dig_ms = parse_dig_query_time(out)
                if ctx.progress:
                    sh = short_probe_hostname(host)
                    timing = f"{dig_ms:.0f}ms" if dig_ms is not None else f"{elapsed_ms:.0f}ms"
                    ctx.progress.tick(f"{ctx.role.upper()}·instance_dns | {sh} | @{fqdn} | {q} | {badge} | {timing}")
                den = strip_ssh_session_stderr_noise(err)
                if out.strip():
                    detail_src = out
                elif den.strip():
                    detail_src = den
                elif err.strip() and not den.strip():
                    detail_src = "(no stdout; stderr was NSS/session noise only)"
                else:
                    detail_src = err.strip() or f"(no output, exit {proc.returncode})"
                detail = clip_detail(detail_src, ctx.detail_max_chars)
                label = f"{host} @{fqdn} {q}"
                report_ms = dig_ms if dig_ms is not None else elapsed_ms
                local.append(
                    Subcheck(name=label, status="success" if ok else "failure", detail=detail, latency_ms=report_ms)
                )
            return local, local_failed

        # Run each instance concurrently — queries to different instance FQDNs
        # are independent and share the same ControlMaster channel.
        n_inst = len(targets)
        if n_inst <= 1:
            inst_chunks = [_work_instance(n) for n in targets]
        else:
            max_w = min(n_inst, _MAX_INSTANCE_WORKERS)
            with ThreadPoolExecutor(max_workers=max_w) as pool:
                inst_chunks = list(pool.map(_work_instance, targets))

        local: list[Subcheck] = []
        failed = False
        for lc, lf in inst_chunks:
            local.extend(lc)
            failed = failed or lf
        return local, failed

    if workers <= 1:
        chunks = [work_one_probe(h, u) for h, u in ctx.probe_hosts]
    else:
        chunks = map_probes_ordered(
            ctx.probe_hosts,
            work_one_probe,
            max_workers=workers,
        )
    sub: list[Subcheck] = []
    any_failed = False
    for part_sub, part_fail in chunks:
        sub.extend(part_sub)
        any_failed = any_failed or part_fail
    st: Status = "failure" if any_failed or not sub else "success"
    nq = len(resolver_query_items_for_probe_tcp(ctx.options, anycast="0.0.0.0"))
    if st == "success":
        msg = (
            f"probe: dig +vc @<instance-FQDN> resolver_queries — "
            f"{len(targets)} instance(s) × {nq} query step(s) × probes — rc=0 and RDATA required"
        )
    else:
        msg = (
            f"probe: dig +vc @<instance-FQDN> resolver_queries — FAILED "
            f"({len(targets)} instance(s) × {nq} query step(s) × probes)"
        )
    return FeatureResult(
        FEATURE_ID,
        st,
        message=msg,
        subchecks=sub,
    )
