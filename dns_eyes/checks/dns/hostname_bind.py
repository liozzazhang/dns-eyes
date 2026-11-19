"""Sample ``dig @anycast hostname.bind ch txt`` from probes (ECMP / node diversity)."""

from __future__ import annotations

import subprocess
import time

from dns_eyes.agents.pool import map_probes_ordered
from dns_eyes.agents.ssh_exec import run_probe_ssh
from dns_eyes.checks.base import FeatureContext, FeatureResult, Status, Subcheck
from dns_eyes.engine.step_estimate import estimate_feature_steps
from dns_eyes.targets.resolver import parse_dig_query_time, strip_dig_stats
from dns_eyes.utils.probe_session_noise import strip_ssh_session_stderr_noise
from dns_eyes.utils.term_out import fail_badge, ok_badge, short_probe_hostname

FEATURE_ID = "probe_dig_hostname_bind"
TARGET = "probe"

_DEFAULT_SAMPLES = 6
_DEFAULT_MIN_DISTINCT = 2


def _parse_min_distinct(raw: object, *, samples: int) -> int:
    """Minimum distinct hostname.bind answers when ECMP applies; capped by *samples*."""
    try:
        n = int(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        n = _DEFAULT_MIN_DISTINCT
    n = max(1, n)
    return min(n, samples)


def _dig_hostname_bind_argv(ac: str) -> list[str]:
    fam = ["-6"] if ":" in ac else ["-4"]
    return [
        "dig",
        *fam,
        f"@{ac}",
        "hostname.bind",
        "ch",
        "txt",
        "+short",
        "+stats",
        "+time=3",
        "+tries=1",
    ]


def _hostname_bind_sample_ok(proc: subprocess.CompletedProcess[str]) -> bool:
    """Treat as success if dig returned usable stdout; tolerate spurious rc!=0 when stderr is only NSS/id noise."""
    if proc.returncode == 0:
        return True
    out = strip_dig_stats(proc.stdout or "")
    if not out:
        return False
    return not strip_ssh_session_stderr_noise(proc.stderr).strip()


def _snippet_from_txt_stdout(raw: str, limit: int = 120) -> str:
    s = (raw or "").strip()
    if not s:
        return "(empty)"
    line = s.splitlines()[0].strip()
    if len(line) > limit:
        return line[: limit - 3] + "..."
    return line


def run(ctx: FeatureContext) -> FeatureResult:
    ac_list = ctx.anycast_list or ([ctx.anycast] if ctx.anycast else [])
    n_steps = estimate_feature_steps(
        FEATURE_ID,
        num_instances=len(ctx.instances),
        num_probes=len(ctx.probe_hosts),
        options=ctx.options,
        role=ctx.role,
        num_anycast=len(ac_list),
    )
    if not ac_list:
        if ctx.progress:
            ctx.progress.fast_forward(n_steps, f"{FEATURE_ID}: skipped (no anycast)")
        return FeatureResult(
            FEATURE_ID,
            "failure",
            message=(
                "no anycast (set role.anycast in datacenters.yaml, "
                "or ensure compute has allowed_address_pairs on instances for this role)"
            ),
        )
    n_global = int(ctx.options.get("hostname_bind_samples", _DEFAULT_SAMPLES))
    # Per-anycast sample overrides: hostname_bind_samples_overrides: {"1.2.3.4": 10, "5.6.7.8": 3}
    samples_overrides: dict[str, int] = {}
    raw_ov = ctx.options.get("hostname_bind_samples_overrides")
    if isinstance(raw_ov, dict):
        for _ac, _n in raw_ov.items():
            try:
                samples_overrides[str(_ac)] = max(1, int(_n))
            except (TypeError, ValueError):
                pass

    # Always require at least hostname_bind_min_distinct (default 2) distinct
    # hostname.bind answers to verify ECMP load-balancing is functional.
    # Set hostname_bind_min_distinct: 1 in role options when there is only a
    # single DNS instance behind the anycast (no ECMP expected).
    md_global = ctx.options.get("hostname_bind_min_distinct", _DEFAULT_MIN_DISTINCT)
    min_distinct_overrides: dict[str, int] = {}
    raw_md_ov = ctx.options.get("hostname_bind_min_distinct_overrides")
    if isinstance(raw_md_ov, dict):
        for _ac, _md in raw_md_ov.items():
            try:
                min_distinct_overrides[str(_ac)] = max(1, int(_md))
            except (TypeError, ValueError):
                pass

    # For progress/step estimate, use the global n as representative
    n = n_global
    need_distinct = _parse_min_distinct(md_global, samples=n)

    workers = max(1, ctx.probe_concurrency)

    def work_one_probe(host: str, uov: str | None) -> tuple[list[Subcheck], bool]:
        local_sub: list[Subcheck] = []
        probe_failed = False
        for ac in ac_list:
            n = samples_overrides.get(ac, n_global)
            need_distinct = _parse_min_distinct(min_distinct_overrides.get(ac, md_global), samples=n)
            bodies: list[str] = []
            bad: list[str] = []
            early_reason: str | None = None
            samples_used = 0

            last_dig_ms: float | None = None
            last_elapsed_ms: float = 0
            for i in range(n):
                t0 = time.monotonic()
                proc = run_probe_ssh(
                    ctx.probe_profile,
                    host,
                    user_override=uov,
                    remote_argv=_dig_hostname_bind_argv(ac),
                    timeout=30,
                )
                last_elapsed_ms = (time.monotonic() - t0) * 1000
                raw_out = proc.stdout or ""
                last_dig_ms = parse_dig_query_time(raw_out)
                samples_used = i + 1
                if not _hostname_bind_sample_ok(proc):
                    raw_err = proc.stderr or raw_out
                    err_tail = strip_ssh_session_stderr_noise(raw_err).strip()[:200] or raw_err.strip()[:200]
                    bad.append(err_tail or f"rc={proc.returncode}")
                    snippet = f"err rc={proc.returncode}"
                    if err_tail:
                        snippet += f" {err_tail[:80]!r}"
                else:
                    line = strip_dig_stats(raw_out)
                    bodies.append(line)
                    snippet = _snippet_from_txt_stdout(line)

                if ctx.debug:
                    ctx.debug(f"probe {host} — dig @{ac} hostname.bind ch txt +short sample {i + 1}/{n} -> {snippet!r}")
                if ctx.progress:
                    sh = short_probe_hostname(host)
                    tick = f"{ctx.role.upper()}·hostname.bind | {sh} | @{ac} | sample {i + 1}/{n}"
                    if ctx.verbose_progress:
                        tick += f" | {snippet}"
                    ctx.progress.tick(tick)

                nonempty_bodies = [b for b in bodies if b.strip()]
                uniq_nonempty = len(set(nonempty_bodies))

                if bad:
                    early_reason = "dig failure (subcheck cannot pass)"
                    if ctx.progress and i + 1 < n:
                        ctx.progress.skip_steps(n - i - 1)
                    break

                # Stop early once we have enough distinct answers
                if uniq_nonempty >= need_distinct:
                    early_reason = f"≥{need_distinct} distinct hostname.bind answers observed"
                    if ctx.progress and i + 1 < n:
                        ctx.progress.skip_steps(n - i - 1)
                    break

            nonempty_bodies = [b for b in bodies if b.strip()]
            ok = not bad and len(set(nonempty_bodies)) >= need_distinct
            if not ok:
                probe_failed = True
            nonempty_final = [b for b in bodies if b.strip()]
            detail_parts = [
                f"anycast={ac}",
                f"samples_used={samples_used}/{n}",
                f"distinct_outputs={len(set(nonempty_final))}/{need_distinct}_required",
            ]
            if early_reason:
                detail_parts.append(f"early_stop={early_reason}")
            if bodies:
                detail_parts.append(f"answers={list(dict.fromkeys(bodies))[:5]!r}")
            if bad:
                detail_parts.append(f"errors={bad[:3]!r}")
            if ctx.progress:
                sh = short_probe_hostname(host)
                if ok:
                    ctx.progress.note(f"  → {ok_badge()} @{ac} {sh} hostname.bind")
                else:
                    fail_msg = (
                        f"only {len(set(nonempty_final))} distinct answer(s), "
                        f"need ≥{need_distinct} (set hostname_bind_min_distinct: 1 if single-instance)"
                        if not bad
                        else "hostname.bind sampling failed"
                    )
                    ctx.progress.note(f"  → {fail_badge()} @{ac} {sh} hostname.bind ({fail_msg})")

            report_ms = last_dig_ms if last_dig_ms is not None else last_elapsed_ms
            local_sub.append(
                Subcheck(
                    name=f"{host} dig @{ac} hostname.bind ch txt +short",
                    status="success" if ok else "failure",
                    detail="; ".join(detail_parts),
                    latency_ms=report_ms,
                )
            )
        return local_sub, probe_failed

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
    if st == "success":
        msg = (
            f"probe: dig @anycast hostname.bind ch txt +short — "
            f"{n} sample(s) per probe, ≥{need_distinct} distinct answers required (all pass)"
        )
    else:
        msg = (
            f"probe: dig @anycast hostname.bind ch txt +short — "
            f"FAILED: need ≥{need_distinct} distinct hostname.bind answers per probe "
            f"({n} samples; set hostname_bind_min_distinct: 1 for single-instance roles)"
        )
    return FeatureResult(FEATURE_ID, st, message=msg, subchecks=sub)
