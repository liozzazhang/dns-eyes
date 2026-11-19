"""Resolver dig check — anycast x per-family ``resolver_queries`` Cartesian product.  TCP (``+vc``) when specified in the query."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from dns_eyes.agents.pool import map_probes_ordered
from dns_eyes.agents.ssh_exec import run_probe_ssh
from dns_eyes.checks.base import FeatureContext, FeatureResult, Status, Subcheck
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

_DIG_TRANSIENT_RETRY = 1
_DIG_TRANSIENT_RETRY_DELAY = 2

# Maximum concurrent anycast targets per probe. Running anycasts in parallel
# shares the ControlMaster connection and cuts wall-clock time proportionally
# to the number of anycasts (e.g. 6 anycasts → ~6x faster resolver_tcp phase).
_MAX_ANYCAST_WORKERS = 6

FEATURE_ID = "probe_dig_resolver_tcp"
TARGET = "probe"


def run(ctx: FeatureContext) -> FeatureResult:
    ac_list = ctx.anycast_list or ([ctx.anycast] if ctx.anycast else [])
    n_ac = len(ac_list)
    n_steps = estimate_feature_steps(
        FEATURE_ID,
        num_instances=len(ctx.instances),
        num_probes=len(ctx.probe_hosts),
        options=ctx.options,
        role=ctx.role,
        num_anycast=n_ac,
        anycast_addresses=ac_list,
    )
    if not ac_list:
        if ctx.progress:
            ctx.progress.fast_forward(n_steps, f"{FEATURE_ID}: skipped (no anycast)")
        return FeatureResult(
            FEATURE_ID,
            "failure",
            message="no anycast (set role.anycast in datacenters.yaml or allowed_address_pairs in compute)",
        )

    workers = max(1, ctx.probe_concurrency)

    def work_one_probe(host: str, uov: str | None) -> tuple[list[Subcheck], bool]:
        def _work_anycast(ac: str) -> tuple[list[Subcheck], bool]:
            local: list[Subcheck] = []
            local_failed = False
            queries = resolver_query_items_for_probe_tcp(ctx.options, anycast=ac)
            for q in queries:
                argv = dig_argv_tcp_vc(ac, q)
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
                # Retry SERVFAIL (cold-cache transient) and connection TIMEOUT
                # (transient network hiccup). TCP connection failures that are
                # not pure timeouts indicate real problems and are not retried.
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
                    ctx.progress.tick(f"{ctx.role.upper()}·resolver_tcp | {sh} | @{ac} | {q} | {badge} | {timing}")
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
                label = f"{host} @{ac} {q}"
                report_ms = dig_ms if dig_ms is not None else elapsed_ms
                local.append(
                    Subcheck(name=label, status="success" if ok else "failure", detail=detail, latency_ms=report_ms)
                )
            return local, local_failed

        # Run each anycast target concurrently — independent queries share the
        # same ControlMaster channel so concurrent connections are cheap.
        if n_ac <= 1:
            ac_chunks = [_work_anycast(ac) for ac in ac_list]
        else:
            max_w = min(n_ac, _MAX_ANYCAST_WORKERS)
            with ThreadPoolExecutor(max_workers=max_w) as pool:
                ac_chunks = list(pool.map(_work_anycast, ac_list))

        local: list[Subcheck] = []
        failed = False
        for lc, lf in ac_chunks:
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
    total_pairs = sum(len(resolver_query_items_for_probe_tcp(ctx.options, anycast=a)) for a in ac_list)
    qmsg = f"{n_ac} anycast × resolver_queries (family-specific) = {total_pairs} dig step(s) per probe"
    if st == "success":
        msg = f"probe: dig +vc @anycast resolver_queries — {qmsg}"
    else:
        msg = f"probe: dig +vc @anycast resolver_queries — FAILED ({qmsg})"
    return FeatureResult(FEATURE_ID, st, message=msg, subchecks=sub)
