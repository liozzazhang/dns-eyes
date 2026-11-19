"""Auto-seed DC configurations from ``datacenters.yaml`` into the store.

Two entry points:

* :func:`ensure_all_dcs` — import **every** DC when the store is empty
  (first-run bootstrap).
* :func:`ensure_dc` — import a **single** missing DC on demand
  (e.g. a verification run for a DC that is not yet in the store).

Both are idempotent: existing DC records are never overwritten.

Instance merging
~~~~~~~~~~~~~~~~
When *dc_root* is provided, each DC's ``compute.yaml`` is loaded and its
instances are merged with any ``instance_overrides`` from ``datacenters.yaml``
(using :func:`dns_eyes.targets.compute.list_instances_for_role`).  This is
the same logic the verification runner uses, so the store reflects reality.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

import yaml

from dns_eyes.config.models import DCConfigRecord, InstanceRecord
from dns_eyes.store.base import StoreBase

log = logging.getLogger(__name__)


def load_verify_yaml(path: Path) -> dict[str, Any]:
    """Load and return the raw dict from a ``datacenters.yaml`` file."""
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid datacenters.yaml structure: {path}")
    return data


def _resolve_repo_root(
    explicit_dc_root: Path | None,
    verify_defaults: dict[str, Any],
) -> Path | None:
    """Resolve the ``repo_root`` (parent of ``dc/``) for compute data loading.

    Priority: explicit CLI *dc_root* > datacenters.yaml ``defaults.dc_root``
    > dns-eyes.yaml ``dc_root``.  Returns ``None`` when unavailable.
    """
    dc_root = explicit_dc_root

    if dc_root is None:
        raw_val = verify_defaults.get("dc_root")
        if raw_val:
            dc_root = Path(str(raw_val))

    if dc_root is None:
        try:
            from dns_eyes.config.loader import load_config

            cfg = load_config()
            if cfg.dc_root:
                dc_root = cfg.dc_root
        except Exception:
            pass

    if dc_root is None:
        return None

    try:
        from dns_eyes.targets.compute import resolve_dc_data_root

        return resolve_dc_data_root(dc_root)
    except (ImportError, FileNotFoundError):
        return None


def _enrich_instances_from_compute(
    rec: DCConfigRecord,
    dc_name: str,
    dc_data: dict[str, Any],
    repo_root: Path,
) -> None:
    """Load ``dc/<dc>/compute.yaml`` and merge instances into each role."""
    try:
        from dns_eyes.targets.compute import (
            allowed_anycast_ips,
            list_instances_for_role,
            load_compute_for_verify,
        )
        from dns_eyes.targets.compute import (
            management_ip as _mgmt_ip,
        )
    except ImportError:
        return

    compute_data = load_compute_for_verify(repo_root, dc_name)

    for role_name, role_config in rec.roles.items():
        role_data = (dc_data.get("roles") or {}).get(role_name)
        overrides = role_data.get("instance_overrides") if isinstance(role_data, dict) else None

        try:
            raw_instances = list_instances_for_role(
                compute_data,
                role_name,
                overrides,
            )
        except ValueError:
            continue

        instances: list[InstanceRecord] = []
        for inst in raw_instances:
            name = str(inst.get("instance_name", ""))
            try:
                mgmt = _mgmt_ip(inst)
            except (ValueError, IndexError, KeyError):
                mgmt = ""
            vips = allowed_anycast_ips(inst)

            ports: list[dict[str, object]] = []
            for pm in inst.get("port_management", []):
                ports.append(
                    {
                        "name": pm.get("name", ""),
                        "network": pm.get("network", ""),
                        "type": "management",
                        "fixed_ips": [ip.get("address", "") for ip in pm.get("fixed_ips", [])],
                    }
                )
            for pm in inst.get("port_mapping", []):
                entry: dict[str, object] = {
                    "name": pm.get("name", ""),
                    "network": pm.get("network", ""),
                    "type": "lan",
                    "fixed_ips": [ip.get("address", "") for ip in pm.get("fixed_ips", [])],
                }
                aap = pm.get("allowed_address_pairs", [])
                if aap:
                    entry["allowed_address_pairs"] = [p.get("ip_address", "") for p in aap]
                ports.append(entry)

            instances.append(
                InstanceRecord(
                    hostname=name,
                    management_ip=mgmt,
                    anycast_vips=vips,
                    image=str(inst.get("image_name", "")),
                    flavor=str(inst.get("flavor_name", "")),
                    license_code=str(inst.get("license_code", "")),
                    fqdn=str(inst.get("hypervisor_hostname", "")),
                    ports=ports,
                    metadata={
                        k: v
                        for k, v in inst.items()
                        if k
                        not in (
                            "instance_name",
                            "port_management",
                            "port_mapping",
                            "image_name",
                            "flavor_name",
                            "license_code",
                            "hypervisor_hostname",
                        )
                    },
                )
            )

        role_config.instances = instances


def _extract_named_templates(
    raw: dict[str, Any],
    defaults: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Extract named templates: ``templates.<name>.roles`` → role dict.

    Falls back to ``defaults.roles`` as the ``default`` template.
    """
    templates_section = raw.get("templates") or {}
    if not isinstance(templates_section, dict):
        templates_section = {}
    result: dict[str, dict[str, Any]] = {}
    for tpl_name, tpl_body in templates_section.items():
        if isinstance(tpl_body, dict) and isinstance(tpl_body.get("roles"), dict):
            result[str(tpl_name)] = tpl_body["roles"]
    if "default" not in result:
        dr = defaults.get("roles")
        if isinstance(dr, dict):
            result["default"] = dr
    return result


def _resolve_dc_defaults(
    dc_data: dict[str, Any],
    defaults: dict[str, Any],
    named_templates: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Build an effective defaults dict for a DC, resolving ``template:`` refs.

    If the DC has ``template: <name>`` and the name exists in *named_templates*,
    the template roles are used as the default roles.  Otherwise, falls back to
    ``defaults.roles`` (the original behavior).
    """
    tpl_name = dc_data.get("template") if isinstance(dc_data, dict) else None
    if tpl_name and str(tpl_name) in named_templates:
        effective = dict(defaults)
        effective["roles"] = named_templates[str(tpl_name)]
        return effective
    return defaults


def _build_dc_record(
    dc_name: str,
    dc_data: dict[str, Any],
    defaults: dict[str, Any],
    *,
    repo_root: Path | None = None,
    named_templates: dict[str, dict[str, Any]] | None = None,
) -> DCConfigRecord:
    if not isinstance(dc_data, dict):
        dc_data = {}
    effective_defaults = _resolve_dc_defaults(
        dc_data,
        defaults,
        named_templates or {},
    )
    rec = DCConfigRecord.from_verify_yaml_dc(
        dc_name,
        dc_data,
        defaults=effective_defaults,
    )
    if repo_root is not None:
        _enrich_instances_from_compute(rec, dc_name, dc_data, repo_root)
    return rec


def ensure_all_dcs(
    store: StoreBase,
    verify_yaml_path: Path,
    *,
    dc_root: Path | None = None,
    quiet: bool = False,
) -> int:
    """If the store has **zero** DCs, import all DCs from *verify_yaml_path*.

    Returns the number of DCs imported (0 if the store already had data).
    """
    if store.dcs.count_dcs() > 0:
        return 0

    if not verify_yaml_path.is_file():
        if not quiet:
            print(
                f"warning: datacenters.yaml not found at {verify_yaml_path}, skipping DC auto-seed",
                file=sys.stderr,
            )
        return 0

    raw = load_verify_yaml(verify_yaml_path)
    defaults = raw.get("defaults", {})
    named_templates = _extract_named_templates(raw, defaults)
    dcs_section = raw.get("dcs", {})
    if not isinstance(dcs_section, dict):
        return 0

    repo_root = _resolve_repo_root(dc_root, defaults)

    count = 0
    for dc_name, dc_data in dcs_section.items():
        rec = _build_dc_record(
            dc_name,
            dc_data,
            defaults,
            repo_root=repo_root,
            named_templates=named_templates,
        )
        store.dcs.save_dc(rec)
        count += 1

    if not quiet and count:
        print(
            f"  Auto-imported {count} DC(s) from {verify_yaml_path}",
            file=sys.stderr,
        )
    return count


def backfill_dc_probes(
    store: StoreBase,
    verify_yaml_path: Path,
    *,
    quiet: bool = False,
) -> int:
    """Populate ``probes`` from datacenters.yaml ``defaults.probe_region`` for DCs that have an empty list.

    This handles DCs seeded before the ``probes`` field was introduced.
    """
    if not verify_yaml_path.is_file():
        return 0
    raw = load_verify_yaml(verify_yaml_path)
    defaults = raw.get("defaults", {})
    probe_region = defaults.get("probe_region", [])
    if isinstance(probe_region, str):
        probe_region = [probe_region]
    if not isinstance(probe_region, list) or not probe_region:
        return 0

    count = 0
    for dc in store.dcs.list_dcs():
        if not dc.probes:
            dc.probes = list(probe_region)
            store.dcs.save_dc(dc)
            count += 1
    if not quiet and count:
        log.info("Backfilled probe_region for %d DC(s) from datacenters.yaml defaults", count)
    return count


def role_overrides_from_verify(dc_data: Any) -> dict[str, dict[str, bool]]:
    """Role fields a datacenters.yaml DC entry sets itself, so its template must not replace them."""
    dc_roles_raw = (dc_data.get("roles") if isinstance(dc_data, dict) else None) or {}
    role_overrides: dict[str, dict[str, bool]] = {}
    for role_name, role_data in (dc_roles_raw if isinstance(dc_roles_raw, dict) else {}).items():
        if not isinstance(role_data, dict):
            continue
        ovr: dict[str, bool] = {}
        if "features" in role_data:
            ovr["checks"] = True
        if "anycast" in role_data or "anycast_ipv4" in role_data:
            ovr["anycast_vips"] = True
        if "options" in role_data:
            ovr["options"] = True
        if ovr:
            role_overrides[str(role_name)] = ovr
    return role_overrides


def backfill_role_overrides(
    store: StoreBase,
    verify_yaml_path: Path,
    *,
    quiet: bool = False,
) -> int:
    """Set ``metadata._role_overrides`` on DCs based on datacenters.yaml DC-level roles.

    For DCs that reference a template, any ``roles:`` keys present in the
    datacenters.yaml DC entry are marked as overrides so template inheritance
    works correctly.  DCs that already have ``_role_overrides`` are skipped.
    """
    if not verify_yaml_path.is_file():
        return 0
    raw = load_verify_yaml(verify_yaml_path)
    dcs_section = raw.get("dcs", {})
    if not isinstance(dcs_section, dict):
        return 0

    count = 0
    for dc_name_raw, dc_data in dcs_section.items():
        dc = store.dcs.get_dc(str(dc_name_raw))
        if dc is None:
            continue
        if "_role_overrides" in dc.metadata:
            continue
        dc.metadata["_role_overrides"] = role_overrides_from_verify(dc_data)
        store.dcs.save_dc(dc)
        count += 1

    if not quiet and count:
        log.info("Backfilled _role_overrides for %d DC(s) from datacenters.yaml", count)
    return count


def ensure_dc(
    store: StoreBase,
    dc_name: str,
    verify_yaml_path: Path,
    *,
    dc_root: Path | None = None,
    quiet: bool = False,
) -> DCConfigRecord | None:
    """If *dc_name* is missing from the store, import it from *verify_yaml_path*.

    Returns the imported record, or ``None`` if:
    - the DC already exists in the store, or
    - the DC is not defined in datacenters.yaml.
    """
    existing = store.dcs.get_dc(dc_name)
    if existing is not None:
        return None

    if not verify_yaml_path.is_file():
        return None

    raw = load_verify_yaml(verify_yaml_path)
    defaults = raw.get("defaults", {})
    named_templates = _extract_named_templates(raw, defaults)
    dcs_section = raw.get("dcs", {})
    if not isinstance(dcs_section, dict):
        return None

    dc_data = dcs_section.get(dc_name) or dcs_section.get(dc_name.lower())
    if dc_data is None:
        return None

    repo_root = _resolve_repo_root(dc_root, defaults)

    rec = _build_dc_record(
        dc_name,
        dc_data,
        defaults,
        repo_root=repo_root,
        named_templates=named_templates,
    )
    store.dcs.save_dc(rec)
    if not quiet:
        print(
            f"  Auto-imported DC '{dc_name}' from {verify_yaml_path}",
            file=sys.stderr,
        )
    return rec
