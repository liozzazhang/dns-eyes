"""SSH reachability: probe hosts used for this DC's verify plan + Infoblox mgmt."""

from __future__ import annotations

import logging
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

from dns_eyes.agents.ssh_exec import run_infoblox_ssh, run_probe_ssh
from dns_eyes.config.verify_config import DCPlan, VerifyConfig, expand_probe_hosts
from dns_eyes.targets.compute import (
    list_instances_for_role,
    load_compute_for_verify,
    management_ip,
    resolve_dc_data_root,
)
from dns_eyes.targets.profiles import InfobloxSSHProfile, InfobloxSSHProfileBundle, ProbeSSHProfile

_SSH_AUTH_MARKERS = (
    "permission denied",
    "too many authentication",
    "authentication failed",
    "no supported authentication methods",
    "keyboard-interactive",
)
_INFOBLOX_PREFLIGHT_RETRIES = 2
_INFOBLOX_PREFLIGHT_RETRY_DELAY_S = 1.5


def _ssh_text_likely_auth_failure(text: str) -> bool:
    tl = (text or "").lower()
    return any(m in tl for m in _SSH_AUTH_MARKERS)


def _run_infoblox_preflight_ssh(
    ib_prof: InfobloxSSHProfile,
    mgmt: str,
) -> subprocess.CompletedProcess[str]:
    """``show status`` with limited retries only when failure does not look like bad credentials."""
    last: subprocess.CompletedProcess[str] | None = None
    for attempt in range(_INFOBLOX_PREFLIGHT_RETRIES + 1):
        proc = run_infoblox_ssh(ib_prof, mgmt, "show status", timeout=45)
        last = proc
        out = proc.stdout or ""
        if proc.returncode == 0:
            return proc
        if _ssh_text_likely_auth_failure(out):
            return proc
        if attempt < _INFOBLOX_PREFLIGHT_RETRIES:
            time.sleep(_INFOBLOX_PREFLIGHT_RETRY_DELAY_S)
    assert last is not None
    return last


def _detail_infoblox_preflight(proc: subprocess.CompletedProcess[str]) -> str:
    tail = (proc.stdout or "").strip()
    if proc.returncode == 0:
        return "ok"
    head = f"exit {proc.returncode}: {tail[:340]}" if tail else f"exit {proc.returncode} (no ssh output)"
    if _ssh_text_likely_auth_failure(tail):
        return (
            head + " · auth (user/key/password or ~/.ssh/config Host match for this mgmt IP); not intermittent network"
        )
    return head + " · transient? retried; still failing"


@dataclass
class PreflightRow:
    target: str
    kind: str
    ok: bool
    detail: str
    probe_key: tuple[str, str | None] | None = None
    mgmt_ip: str | None = None


def list_deduped_probe_keys(probe_prof: ProbeSSHProfile) -> list[tuple[str, str | None]]:
    """Ordered unique ``(host, user_override)`` across all regions/DC keys."""
    seen: set[tuple[str, str | None]] = set()
    out: list[tuple[str, str | None]] = []
    for region in sorted(probe_prof.regions.keys()):
        dc_map = probe_prof.regions[region]
        for dc_key in sorted(dc_map.keys()):
            for host, uov in dc_map[dc_key]:
                key = (host, uov)
                if key in seen:
                    continue
                seen.add(key)
                out.append(key)
    return out


def list_probe_keys_for_dc_plan(
    probe_prof: ProbeSSHProfile,
    vcfg: VerifyConfig,
    dc_plan: DCPlan,
    *,
    probe_region_override: Any | None = None,
) -> list[tuple[str, str | None]]:
    """Probe hosts that verification would use for this DC (union over roles), deduped in stable order."""
    seen: set[tuple[str, str | None]] = set()
    out: list[tuple[str, str | None]] = []
    for _role_name, rplan in dc_plan.roles.items():
        try:
            hosts = expand_probe_hosts(probe_prof, vcfg, rplan, dc_plan.dc, probe_region_override=probe_region_override)
        except (KeyError, ValueError, TypeError) as e:
            log.warning(
                "list_probe_keys_for_dc_plan: DC=%s role=%s — skipping probe key expansion: %s",
                dc_plan.dc,
                _role_name,
                e,
            )
            continue
        for h in hosts:
            if h not in seen:
                seen.add(h)
                out.append(h)
    return out


def _probe_kind_for_key(probe_prof: ProbeSSHProfile, key: tuple[str, str | None]) -> str:
    host, uov = key
    for region in sorted(probe_prof.regions.keys()):
        for dc_key in sorted(probe_prof.regions[region].keys()):
            for h, u in probe_prof.regions[region][dc_key]:
                if h == host and u == uov:
                    return f"probe ({region}/{dc_key})"
    return "probe"


def list_infoblox_preflight_targets(
    dc_plan: DCPlan,
    repo_root: Path,
    *,
    dc_root: Path | None = None,
) -> list[tuple[str, str]]:
    """``(mgmt_ip, instance_name)`` unique per DC compute."""
    root = resolve_dc_data_root(dc_root, repo_root)
    compute = load_compute_for_verify(root, dc_plan.dc)
    seen_mgmt: set[str] = set()
    rows: list[tuple[str, str]] = []
    for role_name, rplan in dc_plan.roles.items():
        for inst in list_instances_for_role(compute, role_name, rplan.instance_overrides):
            mgmt = management_ip(inst)
            if mgmt in seen_mgmt:
                continue
            seen_mgmt.add(mgmt)
            name = str(inst.get("instance_name", ""))
            rows.append((mgmt, name))
    return rows


def run_preflight(
    *,
    dc_plan: DCPlan,
    probe_prof: ProbeSSHProfile,
    ib_prof: InfobloxSSHProfileBundle,
    repo_root: Path,
    progress: Callable[[str], None] | None = None,
    probes_only: bool = False,
    infoblox_only: bool = False,
    vcfg: VerifyConfig | None = None,
    probe_region_override: Any | None = None,
    infoblox_instance_name: str | None = None,
    dc_root: Path | None = None,
) -> list[PreflightRow]:
    """Probe SSH checks + Infoblox mgmt for this DC."""
    if probes_only and infoblox_only:
        raise ValueError("probes_only and infoblox_only cannot both be true")

    rows: list[PreflightRow] = []
    _t0 = time.monotonic()

    if infoblox_only:
        probe_keys: list[tuple[str, str | None]] = []
    elif vcfg is not None:
        probe_keys = list_probe_keys_for_dc_plan(probe_prof, vcfg, dc_plan, probe_region_override=probe_region_override)
    else:
        probe_keys = list_deduped_probe_keys(probe_prof)
    effective_dc_root = dc_root if dc_root is not None else (vcfg.dc_root if vcfg is not None else None)
    mgmt_targets = [] if probes_only else list_infoblox_preflight_targets(dc_plan, repo_root, dc_root=effective_dc_root)
    if infoblox_instance_name and mgmt_targets:
        want = infoblox_instance_name.strip().upper()
        mgmt_targets = [(m, n) for m, n in mgmt_targets if str(n).upper() == want]
    total = len(probe_keys) + len(mgmt_targets)

    if progress and total > 0:
        scoped = " (scoped to verify plan for this DC)" if vcfg is not None else ""
        if probes_only:
            desc = f"{len(probe_keys)} probe host(s) only{scoped}"
        elif infoblox_only:
            desc = f"{len(mgmt_targets)} Infoblox mgmt IP(s) only"
        else:
            desc = f"{len(probe_keys)} probe host(s){scoped} + {len(mgmt_targets)} Infoblox mgmt IP(s)"
        progress(f"[preflight] DC={dc_plan.dc} starting {total} SSH check(s): {desc}")

    log.info(
        "run_preflight: DC=%s starting — probes=%d infoblox_targets=%d probes_only=%s infoblox_only=%s",
        dc_plan.dc,
        len(probe_keys),
        len(mgmt_targets),
        probes_only,
        infoblox_only,
    )

    for i, (host, uov) in enumerate(probe_keys, start=1):
        if progress:
            progress(f"[preflight] ({i}/{total}) probe {host}")
        try:
            proc = run_probe_ssh(
                probe_prof,
                host,
                user_override=uov,
                remote_argv=["true"],
                timeout=20,
            )
        except subprocess.TimeoutExpired:
            ok = False
            detail = "ssh timed out after 20s (preflight)"
            kind_l = _probe_kind_for_key(probe_prof, (host, uov))
            log.warning("run_preflight: DC=%s probe host=%s — %s", dc_plan.dc, host, detail)
            rows.append(
                PreflightRow(
                    target=host,
                    kind=kind_l,
                    ok=ok,
                    detail=detail,
                    probe_key=(host, uov),
                )
            )
            continue
        ok = proc.returncode == 0
        detail = (proc.stderr or proc.stdout or "").strip()[:200]
        kind_l = _probe_kind_for_key(probe_prof, (host, uov))
        if not ok:
            log.warning(
                "run_preflight: DC=%s probe host=%s — SSH failed (rc=%d): %s",
                dc_plan.dc,
                host,
                proc.returncode,
                (detail or "no output")[:120],
            )
        rows.append(
            PreflightRow(
                target=host,
                kind=kind_l,
                ok=ok,
                detail="ok" if ok else detail or "ssh failed",
                probe_key=(host, uov),
            )
        )

    offset = len(probe_keys)
    for j, (mgmt, name) in enumerate(mgmt_targets, start=1):
        cur = offset + j
        if progress:
            progress(f"[preflight] ({cur}/{total}) Infoblox mgmt {mgmt} ({name})")
        proc = _run_infoblox_preflight_ssh(ib_prof.for_dc(dc_plan.dc), mgmt)
        ok = proc.returncode == 0
        detail = _detail_infoblox_preflight(proc) if not ok else "ok"
        if not ok:
            log.warning(
                "run_preflight: DC=%s Infoblox mgmt=%s (%s) — SSH failed: %s",
                dc_plan.dc,
                mgmt,
                name,
                (detail or "no detail")[:120],
            )
        rows.append(
            PreflightRow(
                target=f"{mgmt} ({name})",
                kind="infoblox mgmt",
                ok=ok,
                detail=detail or "ssh failed",
                mgmt_ip=mgmt,
            )
        )

    passed = sum(1 for r in rows if r.ok)
    elapsed = time.monotonic() - _t0
    log.info(
        "run_preflight: DC=%s finished — %d/%d passed in %.1fs",
        dc_plan.dc,
        passed,
        len(rows),
        elapsed,
    )
    return rows


def preflight_all_targets_failed(rows: list[PreflightRow]) -> bool:
    if not rows:
        return False
    return all(not r.ok for r in rows)


def preflight_pass_sets(
    rows: list[PreflightRow],
) -> tuple[set[tuple[str, str | None]] | None, set[str] | None]:
    """Return sets of passing targets."""
    probes: set[tuple[str, str | None]] = set()
    mgmts: set[str] = set()
    saw_probe_row = False
    saw_mgmt_row = False
    for r in rows:
        if r.probe_key is not None:
            saw_probe_row = True
            if r.ok:
                probes.add(r.probe_key)
        if r.mgmt_ip is not None:
            saw_mgmt_row = True
            if r.ok:
                mgmts.add(r.mgmt_ip)
    return (
        probes if saw_probe_row else None,
        mgmts if saw_mgmt_row else None,
    )


def format_preflight_table(rows: list[PreflightRow]) -> str:
    lines = [
        "Target".ljust(42) + "Kind".ljust(28) + "Result".ljust(10) + "Detail",
        "-" * 120,
    ]
    for r in rows:
        res = "OK" if r.ok else "FAIL"
        lines.append(
            r.target[:40].ljust(42) + r.kind[:26].ljust(28) + res.ljust(10) + (r.detail[:70] if r.detail else "")
        )
    return "\n".join(lines)
