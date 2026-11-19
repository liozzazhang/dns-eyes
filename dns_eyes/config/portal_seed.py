"""Auto-seed portal data from datacenters.yaml and ssh.yaml.

On portal startup (when ``portal.auto_seed`` is True), this module
populates the store with:

* **DCs** — from ``datacenters.yaml`` (delegates to :mod:`dns_eyes.config.dc_seed`)
* **Probes** — from ``ssh.yaml`` ``probe.regions``
* **Check definitions** — from ``datacenters.yaml`` role features
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from dns_eyes.config.models import CheckDefRecord, CheckTemplateRecord, CheckTemplateRole, ProbeRecord
from dns_eyes.store.base import StoreBase

if TYPE_CHECKING:
    from dns_eyes.config.dc_source import Snapshot

log = logging.getLogger(__name__)


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def _resolve_dc_root(verify_yaml_path: Path, explicit: Path | None) -> Path | None:
    """Resolve dc_root from explicit value, datacenters.yaml defaults, or dns-eyes.yaml."""
    if explicit is not None:
        p = Path(explicit)
        if not p.is_absolute():
            p = (verify_yaml_path.parent / p).resolve()
        return p if p.is_dir() else None

    data = _load_yaml(verify_yaml_path)
    raw_val = (data.get("defaults") or {}).get("dc_root")
    if raw_val:
        p = (verify_yaml_path.parent / str(raw_val)).resolve()
        if p.is_dir():
            return p

    return None


def seed_dcs(
    store: StoreBase,
    verify_yaml_path: Path,
    *,
    dc_root: Path | None = None,
    quiet: bool = False,
) -> int:
    """Seed DCs from datacenters.yaml (delegates to dc_seed.ensure_all_dcs).

    Also backfills ``probes`` from ``defaults.probe_region`` for DCs
    seeded before that field was introduced.
    """
    from dns_eyes.config.dc_seed import backfill_dc_probes, backfill_role_overrides, ensure_all_dcs

    resolved_dc_root = _resolve_dc_root(verify_yaml_path, dc_root)
    count = ensure_all_dcs(store, verify_yaml_path, dc_root=resolved_dc_root, quiet=quiet)
    backfill_dc_probes(store, verify_yaml_path, quiet=quiet)
    backfill_role_overrides(store, verify_yaml_path, quiet=quiet)
    return count


def seed_probes(
    store: StoreBase,
    ssh_profiles_path: Path,
    *,
    quiet: bool = False,
) -> int:
    """Seed probe records from ``ssh.yaml`` ``probe.regions``.

    Each host in each DC slot becomes a :class:`ProbeRecord`.
    Existing probes (matched by hostname) are skipped; only new entries are added.
    This allows re-running import after adding hosts to the yaml without wiping
    existing probe state (health, status, config overrides).
    """
    data = _load_yaml(ssh_profiles_path)
    probe_section = data.get("probe", {})
    if not isinstance(probe_section, dict):
        return 0

    regions = probe_section.get("regions", {})
    if not isinstance(regions, dict):
        return 0

    all_probes = store.probes.list_probes()
    existing_hostnames: set[str] = {p.hostname for p in all_probes}
    # Secondary index: name → probe record (for updating hostname on re-import)
    existing_by_name: dict[str, Any] = {p.name: p for p in all_probes if p.name}
    default_user = probe_section.get("user", "")
    count = 0
    updated = 0

    for region_name, dc_map in regions.items():
        if not isinstance(dc_map, dict):
            continue
        for dc_name, hosts in dc_map.items():
            if not isinstance(hosts, list):
                continue
            for entry in hosts:
                hostname: str
                user: str = str(default_user) if default_user else ""
                probe_type: str = "ssh"
                instance_name: str = ""

                name: str = ""

                if isinstance(entry, str):
                    hostname = entry
                elif isinstance(entry, dict):
                    hostname = str(entry.get("host", ""))
                    if entry.get("name"):
                        name = str(entry["name"])
                    if entry.get("user"):
                        user = str(entry["user"])
                    if entry.get("type"):
                        probe_type = str(entry["type"])
                    if entry.get("instance_name"):
                        instance_name = str(entry["instance_name"])
                else:
                    continue

                if not hostname:
                    continue

                # Match by name first (stable identity): update hostname if it changed.
                if name and name in existing_by_name:
                    existing = existing_by_name[name]
                    changed = False
                    if existing.hostname != hostname:
                        log.info(
                            "Probe %r: hostname changed %r → %r (matched by name)",
                            name,
                            existing.hostname,
                            hostname,
                        )
                        existing_hostnames.discard(existing.hostname)
                        existing.hostname = hostname
                        existing_hostnames.add(hostname)
                        changed = True
                    if user and existing.config.get("user") != user:
                        existing.config["user"] = user
                        changed = True
                    if changed:
                        store.probes.save_probe(existing)
                        updated += 1
                    continue

                if hostname in existing_hostnames:
                    continue  # skip already-registered probes

                cfg: dict = {}
                if user:
                    cfg["user"] = user
                if instance_name:
                    cfg["instance_name"] = instance_name

                record = ProbeRecord(
                    hostname=hostname,
                    name=name,
                    region=str(region_name),
                    dc_name=str(dc_name),
                    probe_type=probe_type,
                    status="active",
                    config=cfg,
                )
                store.probes.save_probe(record)
                existing_hostnames.add(hostname)
                if name:
                    existing_by_name[name] = record
                count += 1

    if not quiet:
        parts = []
        if count:
            parts.append(f"{count} new")
        if updated:
            parts.append(f"{updated} updated")
        if parts:
            log.info("Probe import from %s: %s", ssh_profiles_path, ", ".join(parts))
        else:
            log.info("No probe changes from %s (all entries already registered)", ssh_profiles_path)
    return count + updated


def seed_infoblox_probes(
    store: StoreBase,
    verify_yaml_path: Path,
    *,
    dc_root: Path | None = None,
    quiet: bool = False,
) -> int:
    """Seed Infoblox probe records from DC compute.yaml management IPs.

    For each DC in ``datacenters.yaml``, reads ``<dc_root>/<dc>/compute.yaml`` and
    creates a :class:`ProbeRecord` with ``probe_type="infoblox"`` for every
    instance management IP.  Skips hostnames that are already registered.
    """
    from dns_eyes.targets.compute import management_ip

    resolved_dc_root = _resolve_dc_root(verify_yaml_path, dc_root)
    if not resolved_dc_root:
        return 0

    data = _load_yaml(verify_yaml_path)
    dcs_section = data.get("dcs", {})
    if not isinstance(dcs_section, dict):
        return 0

    existing_hostnames = {p.hostname for p in store.probes.list_probes()}
    count = 0

    for dc_name in dcs_section:
        compute_path = resolved_dc_root / dc_name / "compute.yaml"
        if not compute_path.is_file():
            continue

        with compute_path.open(encoding="utf-8") as fh:
            import yaml as _yaml

            compute_data = _yaml.safe_load(fh) or {}

        instances = compute_data.get("instances", [])
        if not isinstance(instances, list):
            continue

        for instance in instances:
            mgmt_ip = management_ip(instance)
            if not mgmt_ip or mgmt_ip in existing_hostnames:
                continue

            instance_name = str(instance.get("instance_name", ""))
            record = ProbeRecord(
                hostname=mgmt_ip,
                region="",
                dc_name=str(dc_name),
                probe_type="infoblox",
                status="active",
                config={"instance_name": instance_name} if instance_name else {},
            )
            store.probes.save_probe(record)
            existing_hostnames.add(mgmt_ip)
            count += 1

    if not quiet and count:
        log.info("Auto-imported %d Infoblox probe(s) from compute.yaml", count)
    return count


def seed_check_defs(
    store: StoreBase,
    verify_yaml_path: Path,
    *,
    quiet: bool = False,
    backfill: bool = False,
) -> int:
    """Seed check definitions from ``datacenters.yaml`` role features.

    Extracts unique feature names from ``defaults.roles.*.features``
    and creates a :class:`CheckDefRecord` for each.
    Only seeds when the store has zero check definitions, unless *backfill*:
    then each feature without a definition (matched by name) gets one and
    the existing definitions are left as edited.
    """
    existing = {record.name for record in store.checkdefs.list_check_defs()}
    if existing and not backfill:
        return 0

    data = _load_yaml(verify_yaml_path)
    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict):
        defaults = {}

    roles: dict = {}
    templates_section = data.get("templates", {})
    if isinstance(templates_section, dict):
        for _tpl_name, tpl_body in templates_section.items():
            if isinstance(tpl_body, dict) and isinstance(tpl_body.get("roles"), dict):
                for rn, rd in tpl_body["roles"].items():
                    if rn not in roles and isinstance(rd, dict):
                        roles[rn] = rd

    if not roles:
        fallback = defaults.get("roles", {})
        if isinstance(fallback, dict):
            roles = fallback

    if not roles:
        return 0

    seen: set[str] = set()
    count = 0

    for role_name, role_data in roles.items():
        if not isinstance(role_data, dict):
            continue
        features = role_data.get("features", [])
        if not isinstance(features, list):
            continue
        options = role_data.get("options", {})
        if not isinstance(options, dict):
            options = {}

        for feat_name in features:
            feat_str = str(feat_name)
            if feat_str in seen or feat_str in existing:
                continue
            seen.add(feat_str)

            category = _infer_category(feat_str)
            description = _infer_description(feat_str, str(role_name))
            feat_options = options.get(feat_str, {})

            record = CheckDefRecord(
                name=feat_str,
                category=category,
                enabled=True,
                description=description,
                default_options=feat_options if isinstance(feat_options, dict) else {},
            )
            store.checkdefs.save_check_def(record)
            count += 1

    if not quiet and count:
        log.info("Auto-imported %d check definition(s) from %s", count, verify_yaml_path)
    return count


_CATEGORY_MAP = {
    "infoblox_": "infoblox",
    "probe_dig_": "probe_dig",
    "probe_": "probe",
    "bgp": "routing",
    "bfd": "routing",
}


def _infer_category(name: str) -> str:
    for prefix, cat in _CATEGORY_MAP.items():
        if name.startswith(prefix) or name == prefix:
            return cat
    return "general"


_DESCRIPTION_MAP = {
    "infoblox_status": (
        "SSH into each Infoblox NIOS instance and run 'show status' to verify "
        "the node is online, HA state, and services are running."
    ),
    "infoblox_bgp": (
        "SSH into each Infoblox instance and run 'show bgp summary' to verify "
        "BGP sessions are Established with expected peers."
    ),
    "infoblox_bfd": (
        "SSH into each Infoblox instance and check BFD session state, ensuring "
        "bidirectional forwarding detection sessions are Up."
    ),
    "infoblox_ping": (
        "SSH into each Infoblox instance and ping an external IPv4 target:\n"
        "  ping <target> count <count>\n"
        "Every instance must get at least one reply (internet reachable). "
        "Options: target (default 8.8.8.8), count (default 3)."
    ),
    "infoblox_dns_recursion": (
        "Step 1 of the recursive-member MOP. SSH into each Infoblox instance and read "
        "its effective DNS configuration with 'show config dns':\n"
        "  recursion yes;\n"
        "must be there (in options or a view) and options must not say recursion no;. "
        "The Grid Manager value alone is not evidence; a DNS restart may be needed first."
    ),
    "infoblox_dns_upstream_ipv4": (
        "Step 2 of the recursive-member MOP. SSH into each Infoblox instance and read "
        "its effective DNS configuration with 'show config dns':\n"
        "  infoblox-resolver-fetch-ip-address-family ipv4;\n"
        "must be there: recursive queries go upstream over IPv4 only (Upstream Address "
        "Family Preference = IPv4). A DNS restart may be needed first."
    ),
    "probe_dig_hostname_bind": (
        "From each probe host, run:\n"
        "  dig @<anycast> hostname.bind CH TXT +short\n"
        "Verifies which physical resolver answers behind the anycast VIP. "
        "Multiple samples detect load-balancing across nodes."
    ),
    "probe_dig_resolver_tcp": (
        "From each probe host, run TCP dig queries against anycast resolvers:\n"
        "  dig -4 @<anycast> <domain> +vc +time=10 +tries=2\n"
        "Tests forward lookups, reverse lookups (PTR), SOA, AAAA records "
        "over TCP to verify resolver is answering correctly."
    ),
    "probe_dig_instance_fqdn": (
        "From each probe host, resolve the FQDN of every Infoblox instance:\n"
        "  dig @<anycast> <instance-fqdn> +short\n"
        "Verifies that each instance's hostname resolves to the correct IP."
    ),
    "probe_dig_instance_dns_service": (
        "From each probe host, query the DNS service address of every instance:\n"
        "  dig @<instance-vip> <test-domain> +short\n"
        "Verifies each individual DNS instance is serving queries correctly."
    ),
}


def _infer_description(name: str, role: str) -> str:
    desc = _DESCRIPTION_MAP.get(name, "")
    if not desc:
        desc = f"Check '{name}' for role {role}"
    return desc


_IATA_REGION_MAP = {
    # North America
    "dfw": "NAM",
    "dfwl": "NAM",
    "sjc": "NAM",
    "jfk": "NAM",
    "iad": "NAM",
    "ord": "NAM",
    "atl": "NAM",
    "lax": "NAM",
    "den": "NAM",
    "yyz": "NAM",
    "yul": "NAM",
    # Europe
    "ams": "EMEA",
    "fra": "EMEA",
    "lhr": "EMEA",
    # Asia Pacific
    "nrt": "APAC",
    "sin": "APAC",
    "hkg": "APAC",
    "syd": "APAC",
    "bom": "APAC",
    "maa": "APAC",
    "mel": "APAC",
    # Middle East / Africa
    "dxb": "MEA",
    "jnb": "MEA",
    "jed": "MEA",
    "ruh": "MEA",
    # Latin America
    "gru": "LATAM",
}


def _iata_prefix(dc_name: str) -> str:
    """Strip trailing digits to get the IATA prefix."""
    import re

    return re.sub(r"\d+$", "", dc_name.lower())


_IATA_COORDS_MAP: dict[str, dict[str, object]] = {
    "jfk": {"lat": 40.64, "lon": -73.78, "label": "New York (JFK)"},
    "iad": {"lat": 38.95, "lon": -77.45, "label": "Washington DC"},
    "atl": {"lat": 33.64, "lon": -84.43, "label": "Atlanta"},
    "yyz": {"lat": 43.68, "lon": -79.63, "label": "Toronto"},
    "yul": {"lat": 45.47, "lon": -73.74, "label": "Montreal"},
    "ord": {"lat": 41.98, "lon": -87.90, "label": "Chicago"},
    "dfw": {"lat": 32.90, "lon": -97.04, "label": "Dallas/Fort Worth"},
    "dfwl": {"lat": 32.93, "lon": -96.84, "label": "Dallas Lab"},
    "sjc": {"lat": 37.36, "lon": -121.93, "label": "San Jose"},
    "lax": {"lat": 33.94, "lon": -118.41, "label": "Los Angeles"},
    "den": {"lat": 39.86, "lon": -104.67, "label": "Denver"},
    "ams": {"lat": 52.31, "lon": 4.76, "label": "Amsterdam"},
    "fra": {"lat": 50.03, "lon": 8.57, "label": "Frankfurt"},
    "lhr": {"lat": 51.47, "lon": -0.46, "label": "London"},
    "nrt": {"lat": 35.77, "lon": 139.78, "label": "Tokyo (Narita)"},
    "sin": {"lat": 1.36, "lon": 103.99, "label": "Singapore"},
    "hkg": {"lat": 22.31, "lon": 113.91, "label": "Hong Kong"},
    "syd": {"lat": -33.95, "lon": 151.18, "label": "Sydney"},
    "mel": {"lat": -37.67, "lon": 144.84, "label": "Melbourne"},
    "bom": {"lat": 19.09, "lon": 72.87, "label": "Mumbai"},
    "maa": {"lat": 12.99, "lon": 80.17, "label": "Chennai"},
    "gru": {"lat": -23.43, "lon": -46.47, "label": "São Paulo"},
    "dxb": {"lat": 25.25, "lon": 55.36, "label": "Dubai"},
    "jed": {"lat": 21.49, "lon": 39.19, "label": "Jeddah"},
    "ruh": {"lat": 24.96, "lon": 46.70, "label": "Riyadh"},
    "jnb": {"lat": -26.13, "lon": 28.24, "label": "Johannesburg"},
}


def enrich_dc_regions(store: StoreBase) -> int:
    """Fill in empty region fields on existing DCs using IATA prefix mapping."""
    dcs = store.dcs.list_dcs(enabled_only=False)
    count = 0
    for dc in dcs:
        dirty = False
        prefix = _iata_prefix(dc.dc_name)

        if not dc.region:
            region = _IATA_REGION_MAP.get(prefix, "")
            if region:
                dc.region = region
                dirty = True

        if "lat" not in dc.metadata or "lon" not in dc.metadata:
            coords = _IATA_COORDS_MAP.get(prefix)
            if coords:
                dc.metadata.update(coords)
                dirty = True

        if dirty:
            store.dcs.save_dc(dc)
            count += 1

    if count:
        log.info("Enriched %d DC(s) via IATA prefix mapping (region + coordinates)", count)
    return count


_PROBE_COORD_OFFSET_LAT = 1.2
_PROBE_COORD_OFFSET_LON = 1.2


def enrich_probe_coordinates(store: StoreBase) -> int:
    """Fill lat/lon on probes using their dc_name → IATA prefix → coords + offset.

    The offset places probe markers near but visually distinct from DC markers.
    Only enriches probes that lack coordinates.
    """
    probes = store.probes.list_probes()
    count = 0
    for probe in probes:
        if "lat" in probe.config and "lon" in probe.config:
            continue

        prefix = _iata_prefix(probe.dc_name) if probe.dc_name else ""
        coords = _IATA_COORDS_MAP.get(prefix)
        if not coords:
            continue

        probe.config["lat"] = float(coords["lat"]) + _PROBE_COORD_OFFSET_LAT
        probe.config["lon"] = float(coords["lon"]) + _PROBE_COORD_OFFSET_LON
        probe.config["label"] = coords.get("label", prefix.upper())
        store.probes.save_probe(probe)
        count += 1

    if count:
        log.info("Enriched %d probe(s) with coordinates from IATA mapping", count)
    return count


def seed_check_templates(
    store: StoreBase,
    verify_yaml_path: Path,
    *,
    quiet: bool = False,
) -> int:
    """Seed the default check template from datacenters.yaml defaults.roles.

    Only seeds when the store has zero check templates.
    """
    if len(store.check_templates.list_templates()) > 0:
        return 0

    data = _load_yaml(verify_yaml_path)
    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict):
        defaults = {}

    templates_section = data.get("templates", {})
    if not isinstance(templates_section, dict):
        templates_section = {}

    settings: dict = {}
    for key in ("probe_region", "probe_concurrency", "output", "dc_root"):
        if key in defaults:
            settings[key] = defaults[key]

    count = 0
    sources: dict[str, dict] = {}
    for tpl_name, tpl_body in templates_section.items():
        if isinstance(tpl_body, dict) and isinstance(tpl_body.get("roles"), dict):
            sources[str(tpl_name)] = tpl_body["roles"]

    if not sources:
        roles_data = defaults.get("roles", {})
        if isinstance(roles_data, dict) and roles_data:
            sources["default"] = roles_data

    for tpl_name, roles_data in sources.items():
        roles: dict[str, CheckTemplateRole] = {}
        for role_name, role_data in roles_data.items():
            if not isinstance(role_data, dict):
                continue
            roles[str(role_name)] = CheckTemplateRole(
                features=role_data.get("features", []),
                anycast=role_data.get("anycast", []),
                options=role_data.get("options", {}),
            )
        if not roles:
            continue

        record = CheckTemplateRecord(
            name=str(tpl_name),
            description=f"Auto-generated from datacenters.yaml templates.{tpl_name}",
            roles=roles,
            settings=settings if tpl_name == "default" else {},
        )
        store.check_templates.save_template(record)
        count += 1

    if not quiet and count:
        log.info("Auto-created %d check template(s) from %s", count, verify_yaml_path)
    return count


def seed_all(
    store: StoreBase,
    verify_yaml_path: Path,
    ssh_profiles_path: Path,
    *,
    dc_root: Path | None = None,
    quiet: bool = False,
) -> dict[str, int]:
    """Run all seeders. Returns counts of items seeded per category."""
    dc_count = seed_dcs(store, verify_yaml_path, dc_root=dc_root, quiet=quiet)
    probe_count = seed_probes(store, ssh_profiles_path, quiet=quiet)
    check_count = seed_check_defs(store, verify_yaml_path, quiet=quiet)
    tpl_count = seed_check_templates(store, verify_yaml_path, quiet=quiet)
    enrich_dc_regions(store)
    enrich_probe_coordinates(store)

    total = dc_count + probe_count + check_count + tpl_count
    if not quiet and total:
        log.info(
            "Portal seed complete: %d DC(s), %d probe(s), %d check(s), %d template(s)",
            dc_count,
            probe_count,
            check_count,
            tpl_count,
        )

    return {"dcs": dc_count, "probes": probe_count, "checks": check_count, "templates": tpl_count}


def _smart_merge_dc(existing, fresh):
    """Merge datacenters.yaml snapshot into existing DC, preserving explicit overrides."""
    fresh.dc_id = existing.dc_id
    fresh.created_at = existing.created_at
    fresh.enabled = existing.enabled
    if existing.region and not fresh.region:
        fresh.region = existing.region

    meta = dict(existing.metadata or {})
    for k, v in (fresh.metadata or {}).items():
        if k not in meta:
            meta[k] = v
    fresh.metadata = meta

    probes_override = meta.get("_probes_override")
    if probes_override:
        fresh.probes = existing.probes
    elif not fresh.probes:
        fresh.probes = existing.probes

    role_overrides: dict = meta.get("_role_overrides", {})
    for rname, fresh_role in fresh.roles.items():
        old_role = existing.roles.get(rname)
        if old_role is None:
            continue
        ovr = role_overrides.get(rname, {})
        if ovr.get("checks"):
            fresh_role.checks = old_role.checks
        if ovr.get("anycast_vips"):
            fresh_role.anycast_vips = old_role.anycast_vips
        if ovr.get("options"):
            fresh_role.options = old_role.options
    return fresh


def _json_eq(a: Any, b: Any) -> bool:
    return a == b


def _short_value(v: Any, limit: int = 260) -> str:
    try:
        text = str(v if isinstance(v, (str, int, float, bool)) or v is None else yaml.safe_dump(v, sort_keys=True))
    except Exception:
        text = str(v)
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _collect_template_overwrite_changes(
    existing, roles: dict[str, CheckTemplateRole], tpl_settings: dict[str, Any], tpl_name: str
) -> list[dict[str, str]]:
    changes: list[dict[str, str]] = []
    existing_roles = existing.roles or {}
    role_names = sorted(set(existing_roles.keys()) | set(roles.keys()))
    for role_name in role_names:
        old_role = existing_roles.get(role_name)
        new_role = roles.get(role_name)
        if old_role is None and new_role is not None:
            changes.append(
                {
                    "scope": "template",
                    "path": f"{tpl_name}.roles.{role_name}",
                    "db": "(missing)",
                    "file": _short_value(new_role.model_dump()),
                }
            )
            continue
        if old_role is not None and new_role is None:
            changes.append(
                {
                    "scope": "template",
                    "path": f"{tpl_name}.roles.{role_name}",
                    "db": _short_value(old_role.model_dump()),
                    "file": "(missing)",
                }
            )
            continue
        assert old_role is not None and new_role is not None
        if not _json_eq(old_role.features, new_role.features):
            changes.append(
                {
                    "scope": "template",
                    "path": f"{tpl_name}.roles.{role_name}.features",
                    "db": _short_value(old_role.features),
                    "file": _short_value(new_role.features),
                }
            )
        if not _json_eq(old_role.anycast, new_role.anycast):
            changes.append(
                {
                    "scope": "template",
                    "path": f"{tpl_name}.roles.{role_name}.anycast",
                    "db": _short_value(old_role.anycast),
                    "file": _short_value(new_role.anycast),
                }
            )
        if not _json_eq(old_role.options, new_role.options):
            changes.append(
                {
                    "scope": "template",
                    "path": f"{tpl_name}.roles.{role_name}.options",
                    "db": _short_value(old_role.options),
                    "file": _short_value(new_role.options),
                }
            )
    if not _json_eq(existing.settings or {}, tpl_settings):
        changes.append(
            {
                "scope": "template",
                "path": f"{tpl_name}.settings",
                "db": _short_value(existing.settings or {}),
                "file": _short_value(tpl_settings),
            }
        )
    return changes


def _collect_dc_overwrite_changes(existing, fresh) -> list[dict[str, str]]:
    """Changes that would be overwritten by reconcile smart-merge (non-override fields)."""
    changes: list[dict[str, str]] = []
    overrides = (existing.metadata or {}).get("_role_overrides", {}) or {}
    probes_override = bool((existing.metadata or {}).get("_probes_override"))

    role_names = sorted(set((existing.roles or {}).keys()) | set((fresh.roles or {}).keys()))
    for role_name in role_names:
        old_role = (existing.roles or {}).get(role_name)
        new_role = (fresh.roles or {}).get(role_name)
        if old_role is None or new_role is None:
            continue
        ovr = overrides.get(role_name, {})
        if not ovr.get("checks") and not _json_eq(old_role.checks, new_role.checks):
            changes.append(
                {
                    "scope": "dc",
                    "path": f"{existing.dc_name}.roles.{role_name}.checks",
                    "db": _short_value(old_role.checks),
                    "file": _short_value(new_role.checks),
                }
            )
        if not ovr.get("anycast_vips") and not _json_eq(old_role.anycast_vips, new_role.anycast_vips):
            changes.append(
                {
                    "scope": "dc",
                    "path": f"{existing.dc_name}.roles.{role_name}.anycast_vips",
                    "db": _short_value(old_role.anycast_vips),
                    "file": _short_value(new_role.anycast_vips),
                }
            )
        if not ovr.get("options") and not _json_eq(old_role.options, new_role.options):
            changes.append(
                {
                    "scope": "dc",
                    "path": f"{existing.dc_name}.roles.{role_name}.options",
                    "db": _short_value(old_role.options),
                    "file": _short_value(new_role.options),
                }
            )
    if not probes_override and not _json_eq(existing.probes, fresh.probes):
        changes.append(
            {
                "scope": "dc",
                "path": f"{existing.dc_name}.probes",
                "db": _short_value(existing.probes),
                "file": _short_value(fresh.probes),
            }
        )
    return changes


def reconcile_from_source(
    store: StoreBase,
    verify_yaml_path: Path,
    ssh_profiles_path: Path,
    *,
    dc_root: Path | None = None,
    source: Snapshot | None = None,
    quiet: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Synchronize DB from config files, not just bootstrap missing rows.

    Single source of truth is file config. This function updates existing rows:
    - Check templates: upsert from datacenters.yaml templates/default by template name.
    - DCs: import from datacenters.yaml + compute.yaml; smart-merge if already present.
    - Probes: keep existing seed behavior (add new hosts, follow a renamed one).
    - Check-defs: add a definition for each datacenters.yaml feature that has none,
      leave the rest as edited.

    *source*, when given, is the DC source snapshot compute.yaml is read from;
    it takes the place of *dc_root*.

    When ``dry_run=True``, compute and return overwrite/change summary only,
    without persisting any data.
    """
    from dns_eyes.config.dc_seed import (
        _build_dc_record,
        _extract_named_templates,
        _resolve_repo_root,
        load_verify_yaml,
    )
    from dns_eyes.config.dc_source import local_provenance

    if source is not None:
        dc_root = source.dc_root

    if not verify_yaml_path.is_file():
        raise FileNotFoundError(f"datacenters.yaml not found: {verify_yaml_path}")

    raw = load_verify_yaml(verify_yaml_path)
    defaults = raw.get("defaults", {})
    named_templates = _extract_named_templates(raw, defaults)
    dcs_section = raw.get("dcs", {})
    if not isinstance(dcs_section, dict):
        dcs_section = {}

    repo_root = _resolve_repo_root(dc_root, defaults)
    now = datetime.now(UTC)

    synced_templates = 0
    overwrite_changes: list[dict[str, str]] = []
    existing_templates = {t.name: t for t in store.check_templates.list_templates()}
    template_sources: dict[str, dict] = {}
    templates_section = raw.get("templates", {})
    if isinstance(templates_section, dict):
        for tpl_name, tpl_body in templates_section.items():
            if isinstance(tpl_body, dict) and isinstance(tpl_body.get("roles"), dict):
                template_sources[str(tpl_name)] = tpl_body["roles"]
    if not template_sources:
        roles_data = defaults.get("roles", {})
        if isinstance(roles_data, dict) and roles_data:
            template_sources["default"] = roles_data

    settings: dict[str, Any] = {}
    for key in ("probe_region", "probe_concurrency", "output", "dc_root"):
        if key in defaults:
            settings[key] = defaults[key]

    for tpl_name, roles_data in template_sources.items():
        roles: dict[str, CheckTemplateRole] = {}
        for role_name, role_data in roles_data.items():
            if not isinstance(role_data, dict):
                continue
            roles[str(role_name)] = CheckTemplateRole(
                features=role_data.get("features", []),
                anycast=role_data.get("anycast", []),
                options=role_data.get("options", {}),
            )
        if not roles:
            continue

        existing = existing_templates.get(tpl_name)
        if existing is not None:
            overwrite_changes.extend(
                _collect_template_overwrite_changes(
                    existing,
                    roles,
                    settings if tpl_name == "default" else {},
                    tpl_name,
                )
            )
            if not dry_run:
                existing.roles = roles
                existing.settings = settings if tpl_name == "default" else {}
                existing.description = f"Auto-generated from datacenters.yaml templates.{tpl_name}"
                existing.updated_at = now
                store.check_templates.save_template(existing)
        else:
            if not dry_run:
                record = CheckTemplateRecord(
                    name=str(tpl_name),
                    description=f"Auto-generated from datacenters.yaml templates.{tpl_name}",
                    roles=roles,
                    settings=settings if tpl_name == "default" else {},
                    updated_at=now,
                )
                store.check_templates.save_template(record)
        synced_templates += 1

    synced_dcs = 0
    for dc_name, dc_data in dcs_section.items():
        rec = _build_dc_record(
            dc_name,
            dc_data if isinstance(dc_data, dict) else {},
            defaults,
            repo_root=repo_root,
            named_templates=named_templates,
        )
        existing = store.dcs.get_dc(dc_name)
        if existing is not None:
            overwrite_changes.extend(_collect_dc_overwrite_changes(existing, rec))
            rec = _smart_merge_dc(existing, rec)
        if not dry_run:
            rec.metadata["compute_source"] = (
                source.provenance(dc_name) if source is not None else local_provenance(repo_root)
            )
            rec.updated_at = now
            store.dcs.save_dc(rec)
        synced_dcs += 1

    probe_count = 0
    check_count = 0
    if not dry_run:
        probe_count = seed_probes(store, ssh_profiles_path, quiet=quiet)
        check_count = seed_check_defs(store, verify_yaml_path, quiet=quiet, backfill=True)
        enrich_dc_regions(store)
        enrich_probe_coordinates(store)

    if not quiet:
        if overwrite_changes:
            log.warning("Reconcile will overwrite %d DB-leading field(s) from file source", len(overwrite_changes))
            for item in overwrite_changes[:30]:
                log.warning("overwrite %s :: DB=%s :: FILE=%s", item["path"], item["db"], item["file"])
            if len(overwrite_changes) > 30:
                log.warning("... and %d more overwrite items", len(overwrite_changes) - 30)
        if dry_run:
            log.info(
                "Reconcile dry-run: %d DC(s), %d template(s), overwrite=%d",
                synced_dcs,
                synced_templates,
                len(overwrite_changes),
            )
        else:
            log.info(
                "Reconciled from source: %d DC(s), %d template(s), %d probe(s seeded), %d check(s seeded)",
                synced_dcs,
                synced_templates,
                probe_count,
                check_count,
            )
    return {
        "dry_run": dry_run,
        "dcs_synced": synced_dcs,
        "templates_synced": synced_templates,
        "probes_seeded": probe_count,
        "checks_seeded": check_count,
        "db_ahead_total": len(overwrite_changes),
        "db_ahead_items": overwrite_changes[:200],
        "db_ahead_truncated": max(0, len(overwrite_changes) - 200),
    }
