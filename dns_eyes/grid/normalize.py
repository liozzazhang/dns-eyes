"""Normalization helpers for Infoblox WAPI payloads."""

from __future__ import annotations

import logging
from collections import Counter
from datetime import datetime
from typing import Any

log = logging.getLogger(__name__)

from dns_eyes.config.models import (
    GridLicenseRecord,
    GridLicenseSummaryRecord,
    GridMemberRecord,
    GridNsGroupRecord,
    GridSnapshotRecord,
    GridZoneRecord,
    GridZoneSummaryRecord,
)
from dns_eyes.grid.models import GridSyncPayload


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _member_ref(raw: dict[str, Any]) -> str:
    return str(
        raw.get("_ref") or raw.get("member_ref") or raw.get("member") or raw.get("host_name") or raw.get("name") or ""
    ).strip()


def _hostname(raw: dict[str, Any]) -> str:
    return str(raw.get("host_name") or raw.get("hostname") or raw.get("name") or "").strip()


# ── Status severity: WARNING > INACTIVE > WORKING ────────────────────

_STATUS_SEVERITY = {
    "WORKING": 0,
    "INACTIVE": 1,
    "WARNING": 3,
    "FAILED": 4,
    "ERROR": 5,
}


def _is_node_online(node_info_list: list[dict]) -> bool:
    """Check if NODE_STATUS is WORKING in any node_info entry.

    An empty service_status list means the node is unreachable/offline.
    """
    for node in node_info_list:
        if not isinstance(node, dict):
            continue
        svc_list = _as_list(node.get("service_status"))
        if not svc_list:
            return False
        for svc in svc_list:
            if not isinstance(svc, dict):
                continue
            if str(svc.get("service") or "").upper() == "NODE_STATUS":
                return str(svc.get("status") or "").upper() == "WORKING"
    return False


def _extract_member_status(node_info_list: list[dict]) -> str:
    """Return the worst service_status description string.

    If service_status is empty (node offline/unreachable), return "Offline".
    If NODE_STATUS is not WORKING, return its description.
    Otherwise find the worst non-WORKING entry.
    """
    has_any_svc = False
    worst_sev = -1
    worst_desc = ""

    for node in node_info_list:
        if not isinstance(node, dict):
            continue
        for svc in _as_list(node.get("service_status")):
            if not isinstance(svc, dict):
                continue
            has_any_svc = True
            status_str = str(svc.get("status") or "").upper()
            sev = _STATUS_SEVERITY.get(status_str, 0)
            if sev > worst_sev:
                worst_sev = sev
                desc = str(svc.get("description") or "").strip()
                if desc:
                    worst_desc = desc

    if not has_any_svc:
        return "Offline"
    if worst_sev <= 0:
        return "Running"
    return worst_desc or "Warning"


def _extract_enabled_services(raw: dict[str, Any], node_info_list: list[dict]) -> list[str]:
    """Derive running services from the member-level ``service_status`` field.

    The ``member`` object's own ``service_status`` (NOT inside ``node_info``)
    contains entries like ``{service: "DNS", status: "WORKING"}``.  This is
    exactly what the NIOS Grid console "Services" column displays.

    Per WAPI docs, valid service names include: DNS, DHCP, NTP, FTP, TFTP,
    HTTP_FILE_DIST, REPORTING, DISCOVERY, etc.  Valid statuses are: WORKING,
    FAILED, WARNING, INACTIVE, OFFLINE, UNKNOWN.

    A service is considered *running* if its status is WORKING, FAILED, or
    WARNING (the process is active, possibly degraded).  INACTIVE/OFFLINE
    means the service is not running.

    If the node is offline, return an empty list.
    """
    if not _is_node_online(node_info_list):
        return []

    _RUNNING_STATUSES = {"WORKING", "FAILED", "WARNING"}
    _FRIENDLY_NAMES: dict[str, str] = {
        "DNS": "DNS",
        "DHCP": "DHCP",
        "NTP": "NTP",
        "HTTP_FILE_DIST": "HTTP",
        "FTP": "FTP",
        "TFTP": "TFTP",
        "DNS_CACHE_ACCELERATION": "DNS Cache",
    }

    services: list[str] = []
    seen: set[str] = set()

    for svc_entry in _as_list(raw.get("service_status")):
        if not isinstance(svc_entry, dict):
            continue
        svc_name = str(svc_entry.get("service") or "").upper()
        status = str(svc_entry.get("status") or "").upper()
        if status not in _RUNNING_STATUSES:
            continue
        friendly = _FRIENDLY_NAMES.get(svc_name, svc_name)
        if friendly and friendly not in seen:
            seen.add(friendly)
            services.append(friendly)

    return services


def _extract_mgmt_ipv4(node_info_list: list[dict]) -> str:
    """Return the IPv4 management address from ``node_info[*].mgmt_network_setting``.

    WAPI exposes the dedicated MGMT NIC under each node entry, e.g.::

        node_info[0].mgmt_network_setting = {address: "10.x.x.x", gateway: ..., subnet_mask: ...}

    We return the first non-empty ``address`` encountered.  Empty string when
    no MGMT NIC is configured (older grids, single-interface deployments).
    """
    for node in node_info_list:
        if not isinstance(node, dict):
            continue
        mgmt = node.get("mgmt_network_setting")
        if isinstance(mgmt, dict):
            addr = str(mgmt.get("address") or "").strip()
            if addr:
                return addr
    return ""


def _extract_anycast(raw: dict[str, Any], node_info_list: list[dict]) -> list[dict[str, Any]]:
    """Extract anycast IP entries from additional_ip_list.

    WAPI returns nested structures like:
      {anycast: true, enable_bgp: false, ipv4_network_setting: {address: "10.x.x.x"}}
      {anycast: true, enable_bgp: false, ipv6_network_setting: {virtual_ip: "2607:..."}}

    Returns a list of dicts: [{address: str, bgp: str}, …].
    """
    out: list[dict[str, Any]] = []

    for item in _as_list(raw.get("additional_ip_list")):
        if not isinstance(item, dict):
            continue
        if not item.get("anycast"):
            continue

        addr = ""
        v4 = item.get("ipv4_network_setting")
        v6 = item.get("ipv6_network_setting")
        if isinstance(v4, dict):
            addr = str(v4.get("address") or "").strip()
        if not addr and isinstance(v6, dict):
            addr = str(v6.get("virtual_ip") or v6.get("address") or "").strip()
        if not addr:
            addr = str(item.get("ipv4addr") or item.get("ipv6addr") or item.get("address") or "").strip()

        if not addr:
            continue

        bgp_enabled = item.get("enable_bgp", False)
        out.append({"address": addr, "bgp": "Enable" if bgp_enabled else "Disable"})

    return out


def _server_name(item: Any) -> str:
    """Extract the usable identifier from a Member Server or External Server struct."""
    if isinstance(item, dict):
        return str(
            item.get("name")
            or item.get("host_name")
            or item.get("address")
            or item.get("_ref")
            or item.get("member_ref")
            or ""
        ).strip()
    if isinstance(item, str):
        return item.strip()
    return ""


def _extract_group_members(raw: dict[str, Any]) -> list[str]:
    """Return all member identifiers from any nsgroup subtype payload.

    Kept for backward-compat; use ``_extract_group_member_details`` for rich data.
    """
    return [t[0] for t in _extract_group_member_details(raw)]


# Mapping from WAPI nsgroup field → display member_type key.
# Ordered so that more-specific roles win in the deduplication set:
# secondary / stub / forwarding / delegate come BEFORE primary so that if
# the same host somehow appears in both grid_primary and grid_secondaries
# (non-standard but seen on some NIOS versions), the secondary label prevails.
_NSG_FIELD_TYPE: dict[str, str] = {
    "grid_secondaries": "grid_secondary",
    "external_secondaries": "external_secondary",
    "stub_members": "stub_member",
    "forwarding_servers": "forwarding_server",
    "external_servers": "external_server",
    "delegate_to": "delegate_to",
    "grid_primary": "grid_primary",
    "external_primaries": "external_primary",
}


def _extract_group_member_details(
    raw: dict[str, Any],
) -> list[tuple[str, str, bool, bool, str]]:
    """Return per-member detail tuples from any nsgroup subtype payload.

    Each tuple is ``(name, member_type, stealth, lead, tsig_key_name)`` where:
    * *name*          — hostname / address identifying the server
    * *member_type*   — one of the ``_NSG_FIELD_TYPE`` values (e.g. "grid_primary")
    * *stealth*       — True if the member is stealth (not published as NS record)
    * *lead*          — True if this is the Lead Secondary
    * *tsig_key_name* — TSIG key name if configured, else empty string
    """
    out: list[tuple[str, str, bool, bool, str]] = []
    seen: set[str] = set()

    for field, mtype in _NSG_FIELD_TYPE.items():
        for item in _as_list(raw.get(field)):
            name = _server_name(item)
            if not name or name in seen:
                continue
            seen.add(name)
            stealth = False
            lead = False
            tsig_key_name = ""
            if isinstance(item, dict):
                stealth = bool(item.get("stealth", False))
                lead = bool(item.get("lead", False))
                # tsig_key_name is a direct string field on the memberserver struct.
                # tsig_key may be an embedded struct {name, algorithm, …} or absent/empty.
                tsig_key_name = str(item.get("tsig_key_name") or "").strip()
                if not tsig_key_name:
                    tsig_key_obj = item.get("tsig_key")
                    if isinstance(tsig_key_obj, dict):
                        tsig_key_name = str(tsig_key_obj.get("name") or tsig_key_obj.get("key_name") or "").strip()
            out.append((name, mtype, stealth, lead, tsig_key_name))

    return out


_AUTO_CREATED_FQDNS = frozenset(
    {
        "0.0.127.in-addr.arpa",
    }
)

_AUTO_CREATED_SUFFIXES = (".0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",)


def _extract_zone_ns_info(raw: dict[str, Any]) -> tuple[str, str, list[str]]:
    """Determine the name-server assignment mode for a zone.

    Maps to the three Infoblox UI choices for zone_auth:
      * "none"   — no NS group and no explicit server list
      * "group"  — ns_group field is set → "Use this Name Server Group"
      * "custom" — grid_primary / grid_secondaries (or external equivalents)
                   are set directly → "Use this set of name servers"

    For zone_forward: ns_group references a forwarding-type NS group;
      forward_to holds the explicit forwarding-target list when no group is set.
    For zone_stub: stub_members holds the explicit stub-server list.

    Returns ``(ns_mode, ns_group_name, ns_server_list)``.
    """
    ns_group = str(raw.get("ns_group") or "").strip()
    if ns_group:
        return "group", ns_group, []

    servers: list[str] = []
    for field in (
        "grid_primary",
        "grid_secondaries",
        "external_primaries",
        "external_secondaries",
        "forwarding_servers",  # zone_auth with per-zone forwarding
        "forward_to",  # zone_forward explicit forwarding targets
        "stub_members",  # zone_stub explicit stub servers
    ):
        for item in _as_list(raw.get(field)):
            name = _server_name(item)
            if name:
                servers.append(name)

    # Deduplicate while preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for s in servers:
        if s not in seen:
            seen.add(s)
            unique.append(s)

    if unique:
        return "custom", "", unique
    return "none", "", []


def _zone_kind(raw: dict[str, Any]) -> str:
    """Derive the human-readable zone Type matching the Infoblox Grid console.

    WAPI object types map to display types as follows:
    - zone_stub   → Stub
    - zone_forward → Forward
    - zone_auth   → depends on ``zone_format``:
        FORWARD  → Delegation
        IPv4/IPv6 + auto-created pattern → Auto-created
        Otherwise → Authoritative
    """
    wapi_kind = str(raw.get("__zone_kind") or "")
    if not wapi_kind:
        ref = str(raw.get("_ref", ""))
        if "/" in ref:
            wapi_kind = ref.split("/", 1)[0]

    if wapi_kind == "zone_stub":
        return "Stub"
    if wapi_kind == "zone_forward":
        return "Forward"

    # zone_auth: use zone_format to distinguish Delegation vs Authoritative
    zone_format = str(raw.get("zone_format") or "").upper()
    if zone_format == "FORWARD":
        return "Delegation"

    fqdn = str(raw.get("fqdn") or "").strip().lower()
    if _is_auto_created(fqdn, zone_format):
        return "Auto-created"

    return "Authoritative"


def _is_auto_created(fqdn: str, zone_format: str) -> bool:
    """Detect NIOS auto-created reverse zones.

    Auto-created zones are placeholder reverse zones that NIOS creates
    automatically for every view:
    - ``0.0.127.in-addr.arpa``
    - ``1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa``

    When ``zone_format`` is ``IPV4`` or ``IPV6``, we check whether the fqdn
    matches the well-known auto-created patterns.
    """
    if fqdn in _AUTO_CREATED_FQDNS:
        return True
    for suffix in _AUTO_CREATED_SUFFIXES:
        if fqdn.endswith(suffix):
            return True
    # IPv6 all-zeros: 1.0.0.0...0.0.0.0.ip6.arpa with 32 nibble groups
    if fqdn.endswith(".ip6.arpa"):
        nibbles = fqdn.replace(".ip6.arpa", "").split(".")
        if len(nibbles) == 32 and all(n == "0" for n in nibbles[1:]):
            return True
    return False


# ── License helpers ──────────────────────────────────────────────────


def _parse_expiry(lic: dict[str, Any]) -> str:
    """Extract a human-readable expiration date from a WAPI license object."""
    raw_expiry = lic.get("expiry_date") or lic.get("expiration_date")
    if isinstance(raw_expiry, (int, float)) and raw_expiry > 0:
        try:
            return datetime.fromtimestamp(raw_expiry).strftime("%Y-%m-%d")
        except (OSError, ValueError):
            return str(raw_expiry)
    if isinstance(raw_expiry, str) and raw_expiry:
        return raw_expiry
    exp_status = str(lic.get("expiration_status") or "").strip()
    if exp_status == "PERMANENT":
        return "Permanent"
    return ""


def _build_licenses_from_raw_objects(
    raw_licenses: list[dict[str, Any]],
    snapshot_id: str,
    member_hostnames: set[str],
) -> list[GridLicenseRecord]:
    """Build license records from WAPI license objects.

    Handles two formats:
    - license:gridwide (grid-wide, assigned to all members):
        type, expiry_date, expiration_status, limit, limit_context
    - license / memberserverlicense (per-member):
        type, expiry_date, member (hostname), hardware_type/kind

    When both per-member and grid-wide data are collected (no longer early-exit),
    per-member records are authoritative: the same (member_ref, license_type) pair
    coming from a grid-wide record is skipped so we don't double-count.
    """
    # Separate per-member vs grid-wide objects.  Process per-member first so
    # that they take precedence in the deduplication set.
    per_member = [lic for lic in raw_licenses if isinstance(lic, dict) and lic.get("member")]
    grid_wide = [lic for lic in raw_licenses if isinstance(lic, dict) and not lic.get("member")]

    out: list[GridLicenseRecord] = []
    seen: set[tuple[str, str]] = set()  # (member_ref, license_type)

    def _append(member_ref: str, lic_type: str, type_detail: str, expiration: str) -> None:
        key = (member_ref, lic_type)
        if key in seen:
            return
        seen.add(key)
        out.append(
            GridLicenseRecord(
                snapshot_id=snapshot_id,
                member_ref=member_ref,
                license_type=lic_type,
                type_detail=type_detail,
                expiration=expiration,
            )
        )

    for lic in per_member:
        lic_type = str(lic.get("type") or lic.get("license_type") or "").strip()
        if not lic_type:
            continue
        _append(
            str(lic.get("member") or "").strip(),
            lic_type,
            str(lic.get("limit") or lic.get("hardware_type") or lic.get("kind") or "").strip(),
            _parse_expiry(lic),
        )

    for lic in grid_wide:
        lic_type = str(lic.get("type") or lic.get("license_type") or "").strip()
        if not lic_type:
            continue
        expiration = _parse_expiry(lic)
        type_detail = str(lic.get("limit") or lic.get("hardware_type") or lic.get("kind") or "").strip()
        for hostname in member_hostnames:
            _append(hostname, lic_type, type_detail, expiration)

    return out


def build_snapshot_records(
    payload: GridSyncPayload,
    *,
    snapshot_id: str,
    collected_at: datetime,
    scope_dcs: set[str] | None = None,
) -> tuple[
    GridSnapshotRecord,
    list[GridMemberRecord],
    list[GridLicenseRecord],
    list[GridNsGroupRecord],
    list[GridZoneRecord],
    list[GridLicenseSummaryRecord],
    list[GridZoneSummaryRecord],
]:
    """Convert normalized raw payload into persistent record objects."""

    members: list[GridMemberRecord] = []
    licenses: list[GridLicenseRecord] = []
    nsgroups: list[GridNsGroupRecord] = []
    zones: list[GridZoneRecord] = []
    license_counter: Counter[str] = Counter()
    zone_counter: Counter[str] = Counter()

    scope = {dc.lower() for dc in scope_dcs or set() if dc}
    member_hostnames: set[str] = set()

    for raw in payload.members:
        ref = _member_ref(raw)
        if not ref:
            continue
        dc = str(raw.get("dc") or raw.get("site") or raw.get("region") or "").strip()
        if not dc:
            # Fall back to Infoblox Extensible Attributes for common site/DC EA names
            extattrs = raw.get("extattrs") or {}
            for ea_name in ("Site", "DC", "DataCenter", "Data Center", "Location", "Region"):
                ea_val = str((extattrs.get(ea_name) or {}).get("value") or "").strip()
                if ea_val:
                    dc = ea_val
                    break
        if scope and dc.lower() not in scope:
            continue

        node_info_list = [n for n in _as_list(raw.get("node_info")) if isinstance(n, dict)]

        # Hardware and identity from node_info
        hw_type = str(raw.get("hwtype") or "")
        serial_number = ""
        ha_status = ""
        host_platform = ""
        for node in node_info_list:
            if not hw_type:
                hw_type = str(node.get("hwtype") or node.get("hardware_type") or "")
            if not serial_number:
                serial_number = str(node.get("hwid") or node.get("hwserial") or node.get("serial") or "")
            ha_s = str(node.get("ha_status") or "").upper()
            if ha_s and not ha_status:
                ha_status = ha_s
            hp = str(node.get("host_platform") or "").strip()
            if hp and not host_platform:
                host_platform = hp

        svc_type_cfg = ""
        raw_svc_cfg = raw.get("service_type_configuration")
        if isinstance(raw_svc_cfg, str):
            svc_type_cfg = raw_svc_cfg.strip()
        elif isinstance(raw_svc_cfg, list) and raw_svc_cfg:
            svc_type_cfg = str(raw_svc_cfg[0]).strip()

        services = _extract_enabled_services(raw, node_info_list)
        member_status = _extract_member_status(node_info_list)
        anycast = _extract_anycast(raw, node_info_list)
        mgmt_ipv4 = _extract_mgmt_ipv4(node_info_list)

        hostname = _hostname(raw)
        if hostname:
            member_hostnames.add(hostname)

        member = GridMemberRecord(
            snapshot_id=snapshot_id,
            member_ref=ref,
            hostname=hostname,
            ipv4=str(raw.get("ipv4addr") or raw.get("ipv4_address") or raw.get("mgmt_ip") or ""),
            ipv6=str(raw.get("ipv6addr") or raw.get("ipv6_address") or ""),
            mgmt_ipv4=mgmt_ipv4,
            status=member_status,
            role=str(raw.get("role") or raw.get("node_type") or ""),
            platform=str(raw.get("platform") or ""),
            host_platform=host_platform,
            hw_type=hw_type,
            serial_number=serial_number,
            version=str(raw.get("version") or raw.get("nios_version") or ""),
            dc=dc,
            services=services,
            ha_status=ha_status,
            service_type_config=svc_type_cfg,
            anycast=anycast,
            payload=raw,
        )
        members.append(member)

    # ── Licenses from WAPI license objects ────────────────────────────
    if payload.raw_licenses:
        licenses = _build_licenses_from_raw_objects(
            payload.raw_licenses,
            snapshot_id,
            member_hostnames,
        )
    # If no dedicated license objects available, leave licenses empty.
    # The UI will show "—" which is correct rather than garbage data.

    for lic in licenses:
        license_counter[lic.license_type] += 1

    # ── NS Groups ────────────────────────────────────────────────────
    for raw in payload.nsgroups:
        group_name = str(raw.get("name") or raw.get("group_name") or "").strip()
        if not group_name:
            continue

        # __group_type is set by the allnsgroup-based collection phase
        # (e.g. "AUTH", "FORWARDING_MEMBER", "STUB_MEMBER", "DELEGATION").
        # Fall back to inferring from _ref for legacy/fallback payloads.
        if "__group_type" in raw:
            group_type = str(raw["__group_type"]).lower()
        else:
            raw_ref = str(raw.get("_ref") or "")
            obj_type_part = raw_ref.split("/")[0] if "/" in raw_ref else "nsgroup"
            group_type = obj_type_part.split(":", 1)[1] if ":" in obj_type_part else "authoritative"
        group_members = _extract_group_member_details(raw)
        if not group_members:
            # Store a sentinel row so the group still appears even without recognisable members.
            # member_ref="" is filtered out by member-list queries but keeps the group visible.
            log.warning(
                "NS group %r [type=%s] has no extractable members — storing with empty member_ref",
                group_name,
                group_type,
            )
            nsgroups.append(
                GridNsGroupRecord(
                    snapshot_id=snapshot_id,
                    group_name=group_name,
                    member_ref="",
                    group_type=group_type,
                )
            )
        else:
            for member_ref, member_type, stealth, lead, tsig_key_name in group_members:
                nsgroups.append(
                    GridNsGroupRecord(
                        snapshot_id=snapshot_id,
                        group_name=group_name,
                        member_ref=member_ref,
                        group_type=group_type,
                        member_type=member_type,
                        stealth=stealth,
                        lead=lead,
                        tsig_key_name=tsig_key_name,
                    )
                )

    # ── Zones ────────────────────────────────────────────────────────
    for raw in payload.zones:
        zone_name = str(raw.get("fqdn") or raw.get("name") or raw.get("zone") or "").strip()
        if not zone_name:
            continue
        kind = _zone_kind(raw)
        ns_mode, ns_group, ns_servers = _extract_zone_ns_info(raw)
        zones.append(
            GridZoneRecord(
                snapshot_id=snapshot_id,
                zone_fqdn=zone_name,
                zone_kind=kind,
                view_name=str(raw.get("view") or raw.get("view_name") or ""),
                ns_mode=ns_mode,
                ns_group=ns_group,
                ns_servers=ns_servers,
                payload=raw,
            )
        )
        zone_counter[kind] += 1

    snapshot = GridSnapshotRecord(
        snapshot_id=snapshot_id,
        collected_at=collected_at,
        source_version=payload.source_version,
        metadata={
            **payload.source_stats,
            "member_count": len(members),
            "license_rows": len(licenses),
            "nsgroup_rows": len(nsgroups),
            "zone_count": len(zones),
            "nsgroup_total": len({r.group_name for r in nsgroups}),
            "nsgroups_with_members": len({r.group_name for r in nsgroups if r.member_ref}),
        },
    )

    license_summary = [
        GridLicenseSummaryRecord(snapshot_id=snapshot_id, license_type=k, member_count=v)
        for k, v in sorted(license_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    zone_summary = [
        GridZoneSummaryRecord(snapshot_id=snapshot_id, zone_kind=k, zone_count=v)
        for k, v in sorted(zone_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    return snapshot, members, licenses, nsgroups, zones, license_summary, zone_summary
