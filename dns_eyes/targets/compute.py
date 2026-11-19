"""Load `dc/<dc>/compute.yaml` and resolve management IP / anycast addresses."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml


def repo_root_from(start: Path | None = None) -> Path:
    """Return repository root (parent of `dc/`)."""
    p = (start or Path.cwd()).resolve()
    for cand in [p, *p.parents]:
        if (cand / "dc").is_dir():
            return cand
    raise FileNotFoundError(f"No 'dc/' directory found upward from {p}")


def resolve_dc_data_root(
    dc_root: Path | None = None,
    repo_root: Path | None = None,
) -> Path:
    """Return the **parent** of ``dc/`` for compute data loading.

    *dc_root* points to the ``dc/`` directory itself (e.g.
    ``/path/to/infoblox-dc-config/dc``).  This function returns its
    parent so that callers can keep using ``root / "dc" / dc_name / …``.

    Priority: explicit *dc_root* > *repo_root* discovery via :func:`repo_root_from`.
    """
    if dc_root is not None:
        p = dc_root if dc_root.is_absolute() else Path.cwd() / dc_root
        p = p.resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"dc_root directory does not exist: {p}")
        return p.parent
    return repo_root_from(repo_root)


def load_compute(repo_root: Path, dc: str) -> dict[str, Any]:
    path = repo_root / "dc" / dc.lower() / "compute.yaml"
    if not path.is_file():
        raise FileNotFoundError(f"Missing compute file: {path}")
    with path.open(encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict) or "instances" not in data:
        raise ValueError(f"Invalid compute.yaml structure: {path}")
    return data


def load_compute_for_verify(repo_root: Path, dc: str) -> dict[str, Any]:
    """Like ``load_compute`` but returns ``{\"instances\": []}`` if ``dc/.../compute.yaml`` is missing.

    Lab DCs can rely entirely on ``datacenters.yaml`` ``instance_overrides`` without a compute file.
    """
    path = repo_root / "dc" / dc.lower() / "compute.yaml"
    if not path.is_file():
        return {"instances": []}
    with path.open(encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid compute.yaml structure: {path}")
    if "instances" not in data:
        data = {**data, "instances": []}
    return data


def find_instance(data: dict[str, Any], instance_name: str) -> dict[str, Any]:
    want = instance_name.strip().upper()
    for inst in data.get("instances", []):
        if str(inst.get("instance_name", "")).upper() == want:
            return inst
    raise KeyError(f"Instance {instance_name!r} not found in compute.yaml")


def list_instances_union_verify(
    repo_root: Path,
    dc: str,
    verify_config_path: Path | None,
) -> list[dict[str, Any]]:
    """All instances for ``dc`` after merging ``datacenters.yaml`` role ``instance_overrides`` (same as cli_verify)."""
    data = load_compute_for_verify(repo_root, dc)
    if not verify_config_path or not verify_config_path.is_file():
        return list(data.get("instances") or [])
    from dns_eyes.config.verify_config import load_verify_config

    vcfg = load_verify_config(verify_config_path)
    plan = vcfg.dcs.get(dc.lower())
    if not plan:
        return list(data.get("instances") or [])
    by_name: dict[str, dict[str, Any]] = {}
    for role_name, rplan in plan.roles.items():
        for inst in list_instances_for_role(data, role_name, rplan.instance_overrides):
            by_name[str(inst.get("instance_name", "")).upper()] = inst
    return sorted(by_name.values(), key=lambda i: str(i.get("instance_name", "")))


def find_instance_for_cli(
    repo_root: Path,
    dc: str,
    instance_name: str,
    verify_config_path: Path | None,
) -> dict[str, Any]:
    """Resolve ``instance_name`` using ``compute.yaml`` + ``datacenters.yaml`` overrides (lab instances)."""
    want = instance_name.strip().upper()
    for inst in list_instances_union_verify(repo_root, dc, verify_config_path):
        if str(inst.get("instance_name", "")).upper() == want:
            return inst
    raise KeyError(
        f"Instance {instance_name!r} not found in compute.yaml or datacenters.yaml instance_overrides for dc={dc!r}"
    )


def management_ip(instance: dict[str, Any]) -> str:
    ports = instance.get("port_management") or []
    if not ports:
        raise ValueError("instance has no port_management")
    fixed = ports[0].get("fixed_ips") or []
    if not fixed:
        raise ValueError("port_management has no fixed_ips")
    addr = fixed[0].get("address")
    if not addr:
        raise ValueError("fixed_ip has no address")
    return str(addr)


def allowed_anycast_ips(instance: dict[str, Any]) -> list[str]:
    """IPv4/IPv6 anycast-style addresses from port_mapping.allowed_address_pairs."""
    out: list[str] = []
    for pm in instance.get("port_mapping") or []:
        for pair in pm.get("allowed_address_pairs") or []:
            ip = pair.get("ip_address")
            if ip:
                out.append(str(ip))
    return out


def list_instances_by_role(data: dict[str, Any], role: str) -> list[dict[str, Any]]:
    """role: ``ns`` / ``ens`` — match ``instance_name`` prefix."""
    want = role.strip().lower()
    pref = "NS" if want == "ns" else "ENS" if want == "ens" else None
    if pref is None:
        raise ValueError(f"Unknown role {role!r} (expected ns or ens)")
    out: list[dict[str, Any]] = []
    for inst in data.get("instances", []):
        name = str(inst.get("instance_name", "")).upper()
        if name.startswith(pref) and name[len(pref) : len(pref) + 1].isdigit():
            out.append(inst)
    return sorted(out, key=lambda i: str(i.get("instance_name", "")))


def _role_name_prefix(role: str) -> str:
    r = role.strip().lower()
    if r == "ns":
        return "NS"
    if r == "ens":
        return "ENS"
    raise ValueError(f"Unknown role {role!r} (expected ns or ens)")


def _merge_instance_overlay(base: dict[str, Any], ov: dict[str, Any]) -> dict[str, Any]:
    """Overlay lab fields onto an instance from ``compute.yaml``."""
    out = dict(base)
    mgmt = ov.get("management_ip") or ov.get("mgmt_ip")
    if mgmt:
        out["port_management"] = [{"fixed_ips": [{"address": str(mgmt).strip()}]}]
    anycast = ov.get("anycast")
    if anycast is None:
        anycast = ov.get("anycast_ipv4")
    if anycast is not None:
        if isinstance(anycast, str):
            anycast = [anycast]
        pairs = [{"ip_address": str(x).strip()} for x in anycast if str(x).strip()]
        if pairs:
            pm = list(out.get("port_mapping") or [])
            if not pm:
                pm = [{}]
            pm0 = dict(pm[0])
            pm0["allowed_address_pairs"] = pairs
            pm[0] = pm0
            out["port_mapping"] = pm
    return out


def _instance_from_lab_only(ov: dict[str, Any], role: str) -> dict[str, Any]:
    """Build instance when ``instance_overrides`` names a host not present in ``dc/.../compute.yaml``."""
    name = str(ov.get("instance_name") or ov.get("name", "")).strip()
    mgmt = str(ov.get("management_ip") or ov.get("mgmt_ip") or "").strip()
    if not name or not mgmt:
        raise ValueError("instance_overrides entry requires instance_name and management_ip (or mgmt_ip)")
    pref = _role_name_prefix(role)
    nu = name.upper()
    if not (nu.startswith(pref) and len(nu) > len(pref) and nu[len(pref)].isdigit()):
        raise ValueError(f"instance_name {name!r} must match role {role!r} (e.g. {pref}101)")
    inst: dict[str, Any] = {
        "instance_name": name,
        "port_management": [{"fixed_ips": [{"address": mgmt}]}],
    }
    anycast = ov.get("anycast")
    if anycast is None:
        anycast = ov.get("anycast_ipv4")
    if anycast is not None:
        if isinstance(anycast, str):
            anycast = [anycast]
        pairs = [{"ip_address": str(x).strip()} for x in anycast if str(x).strip()]
        if pairs:
            inst["port_mapping"] = [{"allowed_address_pairs": pairs}]
    return inst


def list_instances_for_role(
    data: dict[str, Any],
    role: str,
    overrides: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Instances for ``role``: ``dc/<dc>/compute.yaml`` merged with optional ``instance_overrides`` from datacenters.yaml.

    Matching rule: ``instance_name`` (case-insensitive). Existing compute rows are updated; unknown names are
    appended (lab-only boxes). Per-instance ``anycast`` / ``anycast_ipv4`` in an override updates
    ``allowed_address_pairs`` for dig; role-level ``anycast`` in datacenters.yaml still wins in the runner when set.
    """
    base = list_instances_by_role(data, role)
    if not overrides:
        return base
    pref = _role_name_prefix(role)
    by_name = {str(i.get("instance_name", "")).upper(): dict(i) for i in base}
    for ov in overrides:
        name = str(ov.get("instance_name") or ov.get("name", "")).strip().upper()
        if not name:
            continue
        if not name.startswith(pref):
            raise ValueError(f"instance_overrides {name!r} does not match role {role!r}")
        if name in by_name:
            by_name[name] = _merge_instance_overlay(by_name[name], ov)
        else:
            by_name[name] = _instance_from_lab_only(ov, role)
    return sorted(by_name.values(), key=lambda i: str(i.get("instance_name", "")))


def collect_unique_anycast_from_instances(instances: Sequence[dict[str, Any]]) -> list[str]:
    """Union of ``allowed_address_pairs`` across instances (role is already scoped); stable, de-duplicated."""
    seen: set[str] = set()
    out: list[str] = []
    for inst in instances:
        for ip in allowed_anycast_ips(inst):
            ip = str(ip).strip()
            if not ip or ip in seen:
                continue
            seen.add(ip)
            out.append(ip)
    return out


def preferred_anycast_for_dig(instances: Sequence[dict[str, Any]], role: str) -> str | None:
    """Single preferred address: prefer ``*.8`` IPv4 for ns/ens when present, else first IPv4, else first IPv6."""
    lst = collect_unique_anycast_from_instances(instances)
    v4 = [a for a in lst if ":" not in a]
    v6 = [a for a in lst if ":" in a]
    if role.lower() in ("ns", "ens"):
        for a in v4:
            if a.endswith(".8"):
                return a
    if v4:
        return v4[0]
    if v6:
        return v6[0]
    return None


def resolve_anycast_list_for_role(
    explicit: list[str] | None,
    instances: Sequence[dict[str, Any]],
    role: str,
) -> list[str]:
    """All anycast addresses for ``dig @…`` (IPv4 and IPv6).

    Explicit ``anycast`` / ``anycast_ipv4`` in datacenters.yaml lists every address in order.
    When unset, collect **all** unique ``allowed_address_pairs`` from instances for this **role** (NS vs ENS
    already implied by *instances*).
    """
    if explicit:
        return [x.strip() for x in explicit if x.strip()]
    return collect_unique_anycast_from_instances(instances)


def resolve_anycast_for_role(
    explicit: list[str] | None,
    instances: Sequence[dict[str, Any]],
    role: str,
) -> str | None:
    """First anycast (legacy single-address helpers)."""
    if explicit:
        lst = [x.strip() for x in explicit if x.strip()]
        return lst[0] if lst else None
    return preferred_anycast_for_dig(instances, role)
