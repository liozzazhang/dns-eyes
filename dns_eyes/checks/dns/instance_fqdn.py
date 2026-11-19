"""Per-instance DNS identity: ``dig @anycast <instance>.<dc>.<suffix>`` over TCP (+vc), optional subset."""

from __future__ import annotations

import time

from dns_eyes.agents.pool import map_probes_ordered
from dns_eyes.agents.ssh_exec import run_probe_ssh
from dns_eyes.checks.base import FeatureContext, FeatureResult, Status, Subcheck
from dns_eyes.engine.step_estimate import estimate_feature_steps
from dns_eyes.targets.resolver import dig_argv_tcp_vc, dig_tcp_vc_success, parse_dig_query_time, strip_dig_stats
from dns_eyes.utils.detail_clip import clip_detail
from dns_eyes.utils.probe_session_noise import strip_ssh_session_stderr_noise
from dns_eyes.utils.term_out import fail_badge, ok_badge, short_probe_hostname

FEATURE_ID = "probe_dig_instance_fqdn"
TARGET = "probe"


def _domain_suffix(options: dict) -> str:
    s = str(options.get("instance_fqdn_domain_suffix") or "example.com").strip()
    return s.lstrip(".")


def instance_fqdn(instance_name: str, dc: str, options: dict) -> str:
    """Build instance FQDN with resolution order: override → template → default ``<instance>.<dc>.<suffix>``."""
    name_l = str(instance_name).lower()
    dc_l = str(dc).lower()
    suf = _domain_suffix(options)

    overrides = options.get("instance_fqdn_override")
    if isinstance(overrides, dict):
        lookup = {str(k).upper(): str(v) for k, v in overrides.items()}
        exact = lookup.get(str(instance_name).upper())
        if exact:
            return exact.lower()

    tpl = options.get("instance_fqdn_template")
    if tpl and isinstance(tpl, str):
        return tpl.format(name=name_l, dc=dc_l, suffix=suf).lower()

    return f"{name_l}.{dc_l}.{suf}"


def filtered_instance_names(options: dict, instance_names: list[str]) -> list[str]:
    """Apply ``instance_fqdn_enabled`` / include / exclude to ``instance_names`` (order preserved)."""
    if not options.get("instance_fqdn_enabled", True):
        return []
    raw = [str(x).strip() for x in instance_names if str(x).strip()]
    if not raw:
        return []
    inc = options.get("instance_fqdn_include_instances")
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


def count_filtered_instance_names(options: dict, instance_names: list[str]) -> int:
    return len(filtered_instance_names(options, instance_names))


def _fqdn_dig_success(stdout: str, stderr: str, returncode: int, query_token: str) -> bool:
    """Like ``dig_tcp_vc_success`` but forward ``+short`` must yield non-empty RDATA."""
    ok = dig_tcp_vc_success(stdout, stderr, returncode, query_token)
    if not ok:
        return False
    if "+short" in query_token.lower():
        return bool(strip_dig_stats(stdout or ""))
    return True


def run(ctx: FeatureContext) -> FeatureResult:
    ac_list = ctx.anycast_list or ([ctx.anycast] if ctx.anycast else [])
    names = [str(i.get("instance_name", "")).strip() for i in ctx.instances if i.get("instance_name")]
    n_ac = len(ac_list)
    n_steps = estimate_feature_steps(
        FEATURE_ID,
        num_instances=len(ctx.instances),
        num_probes=len(ctx.probe_hosts),
        options=ctx.options,
        role=ctx.role,
        num_anycast=n_ac,
        anycast_addresses=ac_list,
        instance_names=names,
    )

    if not ctx.options.get("instance_fqdn_enabled", True):
        if ctx.progress:
            ctx.progress.fast_forward(n_steps, f"{FEATURE_ID}: skipped (disabled)")
        return FeatureResult(
            FEATURE_ID,
            "skipped",
            message="instance FQDN checks disabled (instance_fqdn_enabled=false)",
        )

    targets = filtered_instance_names(ctx.options, names)

    if not ac_list:
        if ctx.progress:
            ctx.progress.fast_forward(n_steps, f"{FEATURE_ID}: skipped (no anycast)")
        return FeatureResult(
            FEATURE_ID,
            "failure",
            message="no anycast (set role.anycast in datacenters.yaml or allowed_address_pairs in compute)",
        )

    if not targets:
        if ctx.progress:
            ctx.progress.fast_forward(n_steps, f"{FEATURE_ID}: skipped (no instances)")
        return FeatureResult(
            FEATURE_ID,
            "skipped",
            message="no instance names after include/exclude filter (instance_fqdn_include_instances / exclude)",
        )

    workers = max(1, ctx.probe_concurrency)

    def work_one_probe(host: str, uov: str | None) -> tuple[list[Subcheck], bool]:
        local: list[Subcheck] = []
        failed = False
        for ac in ac_list:
            for inst_name in targets:
                fqdn = instance_fqdn(inst_name, ctx.dc, ctx.options)
                query_token = fqdn
                argv = dig_argv_tcp_vc(ac, query_token)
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
                ok = _fqdn_dig_success(out, err, proc.returncode, query_token)
                if not ok:
                    failed = True
                badge = ok_badge() if ok else fail_badge()
                dig_ms = parse_dig_query_time(out)
                if ctx.progress:
                    sh = short_probe_hostname(host)
                    timing = f"{dig_ms:.0f}ms" if dig_ms is not None else f"{elapsed_ms:.0f}ms"
                    ctx.progress.tick(f"{ctx.role.upper()}·instance_fqdn | {sh} | @{ac} | {fqdn} | {badge} | {timing}")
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
                label = f"{host} @{ac} {fqdn}"
                report_ms = dig_ms if dig_ms is not None else elapsed_ms
                local.append(
                    Subcheck(name=label, status="success" if ok else "failure", detail=detail, latency_ms=report_ms)
                )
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
    n_pairs = len(targets) * n_ac
    if st == "success":
        msg = (
            f"probe: dig +vc @anycast <instance>.<dc>.suffix — "
            f"{n_pairs} FQDN(s) × {n_ac} anycast × probes — non-empty RDATA required"
        )
    else:
        msg = f"probe: dig +vc @anycast <instance>.<dc>.suffix — FAILED ({n_pairs} FQDN(s) × {n_ac} anycast × probes)"
    return FeatureResult(
        FEATURE_ID,
        st,
        message=msg,
        subchecks=sub,
    )
