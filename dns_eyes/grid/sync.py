"""Grid synchronization service: WAPI -> normalized snapshot -> store."""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

import yaml

from dns_eyes.config.loader import DnsEyesConfig, InfobloxGmSshConfig
from dns_eyes.grid.client import WapiClient, WapiConfig
from dns_eyes.grid.models import GridSyncPayload
from dns_eyes.grid.normalize import build_snapshot_records

log = logging.getLogger(__name__)

SyncScope = Literal["all", "members", "zones", "nsgroups", "licenses"]
_VALID_SCOPES: frozenset[str] = frozenset({"all", "members", "zones", "nsgroups", "licenses"})

SecretResolver = Callable[[str], str | None]
_secret_resolver: SecretResolver | None = None


def set_secret_resolver(resolver: SecretResolver | None) -> None:
    """Install a resolver for Portal DB-backed Grid WAPI secrets."""
    global _secret_resolver
    _secret_resolver = resolver


def _resolve_wapi_field(wapi, key: str) -> str:  # noqa: ANN001
    """Resolve WAPI username/password from DB secret, env var, then inline config."""
    explicit_ref = str(getattr(wapi, f"{key}_secret_ref", "") or "").strip()
    env_name = str(getattr(wapi, f"{key}_env", "") or "").strip()
    # In addition to explicit refs, try the env-var name as a DB secret name.
    # This lets deployed portals migrate off .env without editing baked YAML:
    # create secrets named INFOBLOX_WAPI_USERNAME / INFOBLOX_WAPI_PASSWORD.
    candidate_refs = [r for r in (explicit_ref, env_name) if r]

    if _secret_resolver is not None:
        seen: set[str] = set()
        for ref in candidate_refs:
            if ref in seen:
                continue
            seen.add(ref)
            try:
                value = (_secret_resolver(ref) or "").strip()
            except Exception:  # noqa: BLE001
                log.warning("Grid WAPI %s secret %r failed to resolve", key, ref)
                value = ""
            if value:
                return value
    elif explicit_ref:
        log.warning(
            "Grid WAPI %s_secret_ref=%r set but no secret resolver is installed",
            key,
            explicit_ref,
        )

    if env_name:
        value = os.environ.get(env_name, "").strip()
        if value:
            return value
    return str(getattr(wapi, key, "") or "").strip()


def _wapi_sources(wapi, key: str) -> str:  # noqa: ANN001
    refs = [
        str(getattr(wapi, f"{key}_secret_ref", "") or "").strip(),
        str(getattr(wapi, f"{key}_env", "") or "").strip(),
    ]
    refs = [r for i, r in enumerate(refs) if r and r not in refs[:i]]
    parts = []
    if refs:
        parts.append("db_secret=" + "/".join(refs))
    env_name = str(getattr(wapi, f"{key}_env", "") or "").strip()
    if env_name:
        parts.append(f"env={env_name}")
    parts.append(f"inline_{key}")
    return ", ".join(parts)


def grid_master_ssh(cfg: DnsEyesConfig) -> InfobloxGmSshConfig:
    """The ``grid_master`` section of ssh.yaml, read fresh on each call.

    Falls back to ``infoblox.gm_ssh`` in dns-eyes.yaml, where it used to live.
    """
    try:
        doc = yaml.safe_load(Path(cfg.verification.ssh_profiles).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        doc = {}
    section = doc.get("grid_master") if isinstance(doc, dict) else None
    if isinstance(section, dict) and section.get("host"):
        return InfobloxGmSshConfig.model_validate({k: v for k, v in section.items() if v is not None})
    return cfg.infoblox.gm_ssh


class GridSyncService:
    """Coordinates data collection and snapshot persistence."""

    def __init__(self, client: WapiClient, *, gm_ssh: InfobloxGmSshConfig | None = None) -> None:
        self._client = client
        self._gm_ssh = gm_ssh or InfobloxGmSshConfig()

    @classmethod
    def from_config(cls, cfg: DnsEyesConfig) -> GridSyncService:
        wapi = cfg.infoblox.wapi
        username = _resolve_wapi_field(wapi, "username")
        password = _resolve_wapi_field(wapi, "password")
        if not username or not password:
            missing = " and ".join(
                name for name, value in (("username", username), ("password", password)) if not value
            )
            raise ValueError(
                f"WAPI {missing} required. Tried "
                f"username({_wapi_sources(wapi, 'username')}) and "
                f"password({_wapi_sources(wapi, 'password')})."
            )
        client = WapiClient(
            WapiConfig(
                base_url=wapi.base_url,
                version=wapi.version,
                timeout_seconds=wapi.timeout_seconds,
                verify_tls=wapi.verify_tls,
                username=username,
                password=password,
            )
        )
        return cls(client, gm_ssh=grid_master_ssh(cfg))

    # ── Collection phases (each can run independently) ────────────────

    def _collect_grid_info(self, payload: GridSyncPayload, stats: dict[str, Any]) -> None:
        grid_info, _ = self._client.try_get_objects(
            "grid",
            params={"_max_results": 1, "_return_fields+": "nios_version"},
        )
        if grid_info:
            payload.source_version = str(
                grid_info[0].get("nios_version")
                or grid_info[0].get("version")
                or grid_info[0].get("grid_version")
                or ""
            )
            stats["raw_grid_keys"] = ",".join(sorted(grid_info[0].keys())[:15])

    def _collect_members(self, stats: dict[str, Any]) -> list[dict[str, Any]]:
        log.info("Collecting grid members from WAPI …")
        merged_members: dict[str, dict] = {}

        def _member_merge_key(row: dict) -> str:
            host = str(row.get("host_name") or row.get("hostname") or row.get("name") or "").strip().lower()
            if host:
                return f"host:{host}"
            ref = str(row.get("_ref") or row.get("member_ref") or row.get("member") or "").strip()
            if ref:
                return f"ref:{ref}"
            return ""

        def _ingest(rows: list[dict]) -> None:
            for row in rows:
                if not isinstance(row, dict):
                    continue
                key = _member_merge_key(row)
                if not key:
                    continue
                base = merged_members.get(key, {})
                merged = dict(base)
                for k, v in row.items():
                    if v not in (None, "", [], {}) or k not in merged:
                        merged[k] = v
                merged_members[key] = merged

        for obj_type, dns_extra in (
            ("member:dns", {"_return_fields+": "enable_dns"}),
            ("member:dns", None),
        ):
            rows, err = self._client.try_get_objects(obj_type, params=dns_extra or {})
            stats["raw_member_dns_count"] = len(rows)
            if err:
                stats["raw_member_dns_err"] = err
            if rows:
                _ingest(rows)
                break

        for obj_type in ("member:dhcp",):
            rows, _ = self._client.try_get_objects(obj_type)
            stats[f"raw_{obj_type.replace(':', '_')}_count"] = len(rows)
            _ingest(rows)

        _enrichment_tiers = [
            "node_info,additional_ip_list,service_status,extattrs",
            "node_info,additional_ip_list,service_status",
            "node_info,additional_ip_list,extattrs",
            "node_info,additional_ip_list",
            "node_info",
            None,
        ]
        member_rows: list[dict] = []
        member_err: str | None = None
        for extra in _enrichment_tiers:
            params = {"_return_fields+": extra} if extra else {}
            member_rows, member_err = self._client.try_get_objects("member", params=params)
            if member_rows:
                break
        stats["raw_member_count"] = len(member_rows)
        if member_err:
            stats["raw_member_err"] = member_err
        _ingest(member_rows)
        result = list(merged_members.values())
        log.info("Members collected: %d merged records", len(result))
        return result

    def _collect_licenses(self, stats: dict[str, Any]) -> list[dict[str, Any]]:
        """Collect license objects from all available WAPI endpoints.

        Unlike other collection phases, we do NOT stop at the first successful
        endpoint.  ``license:gridwide`` returns only a handful of grid-wide
        license types; ``license`` and ``memberserverlicense`` return per-member
        data that often includes many more types (Reporting, Security, Cloud, …).
        We collect from every endpoint and let the normalizer deduplicate.

        For ``license:gridwide`` we attempt the richer return-fields first and
        fall back to the base call only if the richer one fails.
        """
        log.info("Collecting grid licenses from WAPI …")
        all_licenses: list[dict] = []
        sources: list[str] = []

        # ── license:gridwide: try rich, then base ────────────────────────
        gridwide_rows: list[dict] = []
        gw_rich, gw_err = self._client.try_get_objects(
            "license:gridwide",
            params={"_return_fields+": "expiry_date,expiration_status,limit,limit_context"},
        )
        stats["raw_lic_gridwide_rich_count"] = len(gw_rich)
        if gw_err:
            stats["raw_lic_gridwide_rich_err"] = gw_err
        if gw_rich:
            gridwide_rows = gw_rich
        else:
            gw_base, gw_base_err = self._client.try_get_objects("license:gridwide")
            stats["raw_lic_gridwide_base_count"] = len(gw_base)
            if gw_base_err:
                stats["raw_lic_gridwide_base_err"] = gw_base_err
            gridwide_rows = gw_base

        if gridwide_rows:
            all_licenses.extend(gridwide_rows)
            sources.append(f"license:gridwide({len(gridwide_rows)})")
            log.info("WAPI license:gridwide: %d rows", len(gridwide_rows))

        # ── per-member license endpoints ─────────────────────────────────
        for ep in ("license", "memberserverlicense"):
            rows, lic_err = self._client.try_get_objects(ep)
            stat_key = ep.replace(":", "_")
            stats[f"raw_lic_{stat_key}_count"] = len(rows)
            if lic_err:
                err_str = str(lic_err)
                if not err_str.startswith("400 ") and not err_str.startswith("404 "):
                    log.warning("WAPI %s query failed (%s)", ep, lic_err)
                stats[f"raw_lic_{stat_key}_err"] = err_str
                continue
            if rows:
                all_licenses.extend(rows)
                sources.append(f"{ep}({len(rows)})")
                log.info("WAPI %s: %d rows", ep, len(rows))

        stats["raw_license_objects"] = len(all_licenses)
        stats["raw_license_source"] = "+".join(sources) if sources else "none"
        if all_licenses:
            stats["raw_license_sample_keys"] = ",".join(sorted(all_licenses[0].keys())[:20])

        log.info(
            "Licenses collected: %d total rows (sources: %s)",
            len(all_licenses),
            stats["raw_license_source"],
        )
        return all_licenses

    def _collect_nsgroups(self, stats: dict[str, Any]) -> list[dict[str, Any]]:
        """Collect all NS groups using the verified approach from the reference automation scripts.

        Phase 1 — ``allnsgroup``: single paged query that returns ALL groups across every
        WAPI sub-type in one call.  This is the authoritative list used in production
        automation.  Each row has ``name`` and ``type`` (``AUTH``, ``FORWARDING_MEMBER``,
        ``STUB_MEMBER``, ``DELEGATION``, or ``FORWARD_STUB_SERVER``).

        Phase 2 — per-type detail queries: only the types that actually exist on this grid
        are queried, so a missing/unsupported sub-type (e.g. ``nsgroup:forwardstubserver``
        returning 400) never causes groups of other types to be silently dropped.
        """
        log.info("Collecting NS groups from WAPI …")

        # ── Phase 1: complete group inventory via allnsgroup ─────────────────
        all_raw, allnsgroup_err = self._client.try_get_objects(
            "allnsgroup",
            params={"_return_fields": "name,type"},
        )
        stats["raw_allnsgroup_count"] = len(all_raw)

        if allnsgroup_err:
            log.warning(
                "allnsgroup query failed (%s) — falling back to per-type queries",
                allnsgroup_err,
            )
            return self._collect_nsgroups_fallback(stats)

        name_to_type: dict[str, str] = {}
        for row in all_raw:
            name = str(row.get("name") or "").strip()
            grp_type = str(row.get("type") or "").upper().strip()
            if name:
                name_to_type[name] = grp_type

        type_counts = {t: sum(1 for v in name_to_type.values() if v == t) for t in sorted(set(name_to_type.values()))}
        log.info(
            "allnsgroup: %d groups found — %s",
            len(name_to_type),
            ", ".join(f"{t}={c}" for t, c in type_counts.items()),
        )
        stats["raw_allnsgroup_type_counts"] = str(type_counts)

        # ── Phase 2: fetch member details per type ───────────────────────────
        # name → enriched detail row
        detail_by_name: dict[str, dict[str, Any]] = {}

        _type_sources: list[tuple[str, str, dict[str, Any]]] = [
            (
                "AUTH",
                "nsgroup",
                {"_return_fields+": "grid_primary,grid_secondaries,external_primaries,external_secondaries,extattrs"},
            ),
            (
                "FORWARDING_MEMBER",
                "nsgroup:forwardingmember",
                {"_return_fields+": "forwarding_servers,extattrs"},
            ),
            (
                "STUB_MEMBER",
                "nsgroup:stubmember",
                {"_return_fields+": "stub_members,extattrs"},
            ),
            (
                "DELEGATION",
                "nsgroup:delegation",
                {"_return_fields+": "delegate_to,extattrs"},
            ),
            (
                "FORWARD_STUB_SERVER",
                "nsgroup:forwardstubserver",
                {"_return_fields+": "external_servers,stub_members,extattrs"},
            ),
        ]

        for grp_type, obj_type, params in _type_sources:
            count_key = f"raw_{obj_type.replace(':', '_')}_count"
            # Only query the endpoint if there are actually groups of this type
            if not any(v == grp_type for v in name_to_type.values()):
                stats[count_key] = 0
                continue

            rows, err = self._client.try_get_objects(obj_type, params=params)
            if err and (str(err).startswith("400 ") or str(err).startswith("404 ")):
                # Some NIOS versions don't support extended return fields for this
                # object type. Retry with a bare query (no _return_fields+).
                rows_bare, err_bare = self._client.try_get_objects(obj_type)
                if not err_bare and rows_bare:
                    log.info(
                        "WAPI %s: rich query failed (%s); bare query returned %d rows",
                        obj_type,
                        err,
                        len(rows_bare),
                    )
                    rows, err = rows_bare, None
            stats[count_key] = len(rows)
            if err:
                err_str = str(err)
                if err_str.startswith("400 ") or err_str.startswith("404 "):
                    log.info(
                        "WAPI %s not supported in this NIOS version (%s) — skipping",
                        obj_type,
                        err_str,
                    )
                else:
                    log.warning(
                        "WAPI %s query failed (%s) — groups of this type may be missing",
                        obj_type,
                        err_str,
                    )
                stats[f"raw_{obj_type.replace(':', '_')}_err"] = err_str
                continue

            log.info("WAPI %s: %d rows", obj_type, len(rows))
            if rows and "raw_nsgroup_sample_keys" not in stats:
                stats["raw_nsgroup_sample_keys"] = ",".join(sorted(rows[0].keys())[:30])

            for row in rows:
                if not isinstance(row, dict):
                    continue
                name = str(row.get("name") or "").strip()
                if name:
                    enriched = dict(row)
                    enriched["__group_type"] = grp_type
                    detail_by_name[name] = enriched

        # ── Phase 3: assemble final list in allnsgroup order ─────────────────
        merged_nsgroups: list[dict[str, Any]] = []
        missing_detail: list[str] = []

        for name, grp_type in name_to_type.items():
            detail = detail_by_name.get(name)
            if detail:
                merged_nsgroups.append(detail)
            else:
                # Group exists in allnsgroup but detail query missed it
                # (e.g. unsupported type).  Add a minimal row so the group
                # still appears in the portal.
                missing_detail.append(f"{name}({grp_type})")
                merged_nsgroups.append({"name": name, "__group_type": grp_type})

        if missing_detail:
            log.warning(
                "NS groups in allnsgroup but not in detail results (missing member data): %s",
                ", ".join(missing_detail),
            )

        stats["raw_nsgroup_merged_count"] = len(merged_nsgroups)
        log.info(
            "NS groups collected: %d total (%d with detail data, %d minimal)",
            len(merged_nsgroups),
            len(merged_nsgroups) - len(missing_detail),
            len(missing_detail),
        )
        return merged_nsgroups

    def _collect_nsgroups_fallback(self, stats: dict[str, Any]) -> list[dict[str, Any]]:
        """Legacy per-type NS group collection — used only if allnsgroup fails."""
        log.info("Falling back to per-type NS group queries …")
        _type_sources: tuple[tuple[str, dict[str, Any] | None], ...] = (
            (
                "nsgroup",
                {"_return_fields+": "grid_primary,grid_secondaries,external_primaries,external_secondaries,extattrs"},
            ),
            ("nsgroup:stubmember", {"_return_fields+": "stub_members,extattrs"}),
            ("nsgroup:forwardingmember", {"_return_fields+": "forwarding_servers,extattrs"}),
            ("nsgroup:delegation", {"_return_fields+": "delegate_to,extattrs"}),
        )
        merged: list[dict[str, Any]] = []
        for obj_type, params in _type_sources:
            rows, err = self._client.try_get_objects(obj_type, params=params or {})
            stat_key = f"raw_{obj_type.replace(':', '_')}_count"
            stats[stat_key] = len(rows)
            if err:
                err_str = str(err)
                if not err_str.startswith("400 ") and not err_str.startswith("404 "):
                    log.warning("WAPI %s query failed (%s)", obj_type, err_str)
                stats[f"raw_{obj_type.replace(':', '_')}_err"] = err_str
            for row in rows:
                if isinstance(row, dict):
                    merged.append(row)
        stats["raw_nsgroup_merged_count"] = len(merged)
        return merged

    def _collect_zones(self, stats: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, str]]:
        """Collect view mapping and zone objects. Returns (zones, view_name_map)."""
        log.info("Collecting zones from WAPI …")
        view_name_map: dict[str, str] = {}
        view_rows, _ = self._client.try_get_objects(
            "view",
            params={
                "_return_fields": "name,comment,network_view",
            },
        )
        stats["raw_view_count"] = len(view_rows)
        for vr in view_rows:
            internal = str(vr.get("name") or "").strip()
            if not internal:
                continue
            comment = str(vr.get("comment") or "").strip()
            nv = str(vr.get("network_view") or "").strip()

            display = ""
            if comment:
                display = comment
            elif nv and internal.startswith(nv + "."):
                display = internal[len(nv) + 1 :]

            if display and display != internal:
                view_name_map[internal] = display

        stats["view_name_mappings"] = (
            ",".join(f"{k}->{v}" for k, v in sorted(view_name_map.items())) if view_name_map else "none"
        )
        stats["raw_view_names"] = ",".join(str(vr.get("name") or "") for vr in view_rows[:20])

        zones: list[dict] = []
        _zone_endpoints: list[tuple[str, str, dict | None]] = [
            # zone_auth: include all fields the reference automation uses.
            # Note: do NOT add _ref to _return_fields — some NIOS GM builds
            # return 400 "Unknown argument/field" when _ref is explicitly listed.
            # zone_format is needed by normalize._zone_kind() to detect Delegation zones.
            (
                "zone_auth",
                "zone_auth",
                {
                    "_return_fields+": (
                        "zone_format,grid_primary,grid_secondaries,ns_group,primary_type,is_dnssec_signed"
                    ),
                },
            ),
            # zone_forward: request ns_group (references a forwarding-type NS group)
            # and forward_to (the explicit list of forwarding targets when no group).
            (
                "zone_forward",
                "zone_forward",
                {
                    "_return_fields+": "ns_group,forward_to",
                },
            ),
            # zone_stub: request ns_group and stub_members (explicit stub server list).
            (
                "zone_stub",
                "zone_stub",
                {
                    "_return_fields+": "ns_group,stub_members",
                },
            ),
        ]
        for obj_type, zone_kind, ep_params in _zone_endpoints:
            rows, _ = self._client.try_get_objects(obj_type, params=ep_params or {})
            stats[f"raw_{obj_type}_count"] = len(rows)
            for row in rows:
                tagged = dict(row)
                tagged["__zone_kind"] = zone_kind
                raw_view = str(tagged.get("view") or "")
                if raw_view in view_name_map:
                    tagged["view"] = view_name_map[raw_view]
                zones.append(tagged)
        log.info(
            "Zones collected: %d total (auth=%d forward=%d stub=%d)",
            len(zones),
            stats.get("raw_zone_auth_count", 0),
            stats.get("raw_zone_forward_count", 0),
            stats.get("raw_zone_stub_count", 0),
        )
        return zones, view_name_map

    # ── Main collection entry point ───────────────────────────────────

    def collect(self, scope: SyncScope = "all") -> GridSyncPayload:
        """Collect raw WAPI objects, optionally restricted by scope."""

        log.info("Grid collect starting [scope=%s]", scope)
        payload = GridSyncPayload()
        stats: dict[str, Any] = {}
        timings: dict[str, float] = {}

        want_members = scope in ("all", "members", "licenses")
        want_zones = scope in ("all", "zones")
        want_nsgroups = scope in ("all", "nsgroups")
        want_licenses = scope in ("all", "members", "licenses")

        t_total = time.monotonic()

        # grid info is always fetched (cheap, single call)
        t0 = time.monotonic()
        self._collect_grid_info(payload, stats)
        timings["phase_grid_seconds"] = round(time.monotonic() - t0, 2)

        # Run independent phases in parallel
        futures: dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix="grid-sync") as pool:
            if want_members:
                futures["members"] = pool.submit(self._collect_members, stats)
            if want_licenses:
                futures["licenses"] = pool.submit(self._collect_licenses, stats)
            if want_nsgroups:
                futures["nsgroups"] = pool.submit(self._collect_nsgroups, stats)
            if want_zones:
                futures["zones"] = pool.submit(self._collect_zones, stats)

            phase_start = {k: time.monotonic() for k in futures}
            for future in as_completed(futures.values()):
                future.result()  # raise if exception

        for key, fut in futures.items():
            timings[f"phase_{key}_seconds"] = round(time.monotonic() - phase_start[key], 2)

        if want_members and "members" in futures:
            payload.members = futures["members"].result()
        if want_licenses and "licenses" in futures:
            payload.raw_licenses = futures["licenses"].result()
        if want_nsgroups and "nsgroups" in futures:
            payload.nsgroups = futures["nsgroups"].result()
        if want_zones and "zones" in futures:
            payload.zones, _ = futures["zones"].result()

        stats["raw_member_merged_count"] = len(payload.members)
        stats["raw_nsgroup_merged_count"] = len(payload.nsgroups)
        stats["raw_zone_merged_count"] = len(payload.zones)

        timings["total_seconds"] = round(time.monotonic() - t_total, 2)
        for k, v in timings.items():
            stats[k] = v
        stats["sync_scope"] = scope

        log.info(
            "Grid collect complete [scope=%s] members=%d nsgroups=%d zones=%d licenses=%d elapsed=%.1fs",
            scope,
            len(payload.members),
            len(payload.nsgroups),
            len(payload.zones),
            len(payload.raw_licenses),
            timings["total_seconds"],
        )
        payload.source_stats = stats
        return payload

    # ── Full snapshot: collect all + persist ───────────────────────────

    def run_once(self, store, cfg: DnsEyesConfig, *, scope: SyncScope = "all") -> str:  # noqa: ANN001
        """Collect and persist a snapshot.

        When *scope* is ``"all"`` a new snapshot is created.
        When *scope* is a subset, the latest snapshot is updated in-place.
        """

        log.info("Grid sync starting [scope=%s]", scope)
        raw = self.collect(scope=scope)
        scope_dcs = set(cfg.infoblox.scope.dcs)

        if scope != "all":
            return self._run_scoped(store, cfg, raw, scope, scope_dcs)

        snapshot_id = uuid4().hex[:12]
        collected_at = datetime.now(UTC)
        (
            snapshot,
            members,
            licenses,
            nsgroups,
            zones,
            license_summary,
            zone_summary,
        ) = build_snapshot_records(
            raw,
            snapshot_id=snapshot_id,
            collected_at=collected_at,
            scope_dcs=scope_dcs,
        )

        t_ssh = time.monotonic()

        if not snapshot.source_version and self._gm_ssh and self._gm_ssh.host:
            ver = self._collect_version_ssh()
            if ver:
                snapshot.source_version = ver
                snapshot.metadata["version_source"] = "gm_ssh"

        if licenses:
            snapshot.metadata["license_source"] = "wapi"
            snapshot.metadata["license_rows_wapi"] = len(licenses)

        if self._gm_ssh and self._gm_ssh.host:
            log.info("Augmenting licenses via SSH [scope=all host=%s] …", self._gm_ssh.host)
            ssh_licenses, _ssh_summary = self._collect_licenses_ssh(snapshot_id, members)
            if ssh_licenses:
                snapshot.metadata["license_rows_ssh"] = len(ssh_licenses)
                if licenses:
                    licenses, license_summary = self._merge_licenses(snapshot_id, licenses, ssh_licenses)
                    snapshot.metadata["license_source"] = "wapi+gm_ssh"
                else:
                    licenses = ssh_licenses
                    license_summary = self._summarize_licenses(snapshot_id, licenses)
                    snapshot.metadata["license_source"] = "gm_ssh"
                snapshot.metadata["license_rows"] = len(licenses)

        ssh_elapsed = round(time.monotonic() - t_ssh, 2)
        if ssh_elapsed > 0.1:
            snapshot.metadata["phase_ssh_seconds"] = ssh_elapsed

        store.grid.save_snapshot(
            snapshot,
            members=members,
            licenses=licenses,
            nsgroups=nsgroups,
            zones=zones,
            license_summary=license_summary,
            zone_summary=zone_summary,
        )
        log.info(
            "Grid sync saved [scope=all snapshot=%s members=%d licenses=%d nsgroups=%d zones=%d]",
            snapshot_id,
            len(members),
            len(licenses),
            len(nsgroups),
            len(zones),
        )

        retention = cfg.infoblox.sync.snapshot_retention
        if retention > 0:
            pruned = store.grid.prune_snapshots(keep=retention)
            if pruned:
                log.info("Pruned %d old grid snapshot(s) (retention=%d)", pruned, retention)

        return snapshot_id

    def _run_scoped(
        self,
        store,  # noqa: ANN001
        cfg: DnsEyesConfig,
        raw: GridSyncPayload,
        scope: SyncScope,
        scope_dcs: set[str],
    ) -> str:
        """Update only the scoped tables within the latest snapshot."""

        latest = store.grid.latest_snapshot()
        if latest is None:
            log.warning("No existing snapshot to update — running full sync instead")
            return self.run_once(store, cfg, scope="all")

        snapshot_id = latest.snapshot_id
        log.info("Grid scoped sync starting [scope=%s snapshot=%s]", scope, snapshot_id)
        collected_at = datetime.now(UTC)

        (
            _snap_record,
            members,
            licenses,
            nsgroups,
            zones,
            license_summary,
            zone_summary,
        ) = build_snapshot_records(
            raw,
            snapshot_id=snapshot_id,
            collected_at=collected_at,
            scope_dcs=scope_dcs,
        )

        if scope in ("members", "licenses"):
            wapi_license_rows = len(licenses)
            ssh_license_rows = 0
            if self._gm_ssh and self._gm_ssh.host:
                log.info("Augmenting licenses via SSH [scope=%s host=%s] …", scope, self._gm_ssh.host)
                ssh_licenses, _ssh_summary = self._collect_licenses_ssh(snapshot_id, members)
                ssh_license_rows = len(ssh_licenses)
                if ssh_licenses:
                    if licenses:
                        licenses, license_summary = self._merge_licenses(snapshot_id, licenses, ssh_licenses)
                    else:
                        licenses = ssh_licenses
                        license_summary = self._summarize_licenses(snapshot_id, licenses)
            if ssh_license_rows and wapi_license_rows:
                latest.metadata["license_source"] = "wapi+gm_ssh"
            elif ssh_license_rows:
                latest.metadata["license_source"] = "gm_ssh"
            elif wapi_license_rows:
                latest.metadata["license_source"] = "wapi"
            else:
                latest.metadata["license_source"] = "none"
            latest.metadata["license_rows_wapi"] = wapi_license_rows
            latest.metadata["license_rows_ssh"] = ssh_license_rows
            latest.metadata["license_rows"] = len(licenses)
            log.info(
                "Grid scoped sync saving members [snapshot=%s members=%d licenses=%d source=%s]",
                snapshot_id,
                len(members),
                len(licenses),
                latest.metadata["license_source"],
            )
            store.grid.update_members(
                snapshot_id,
                members=members,
                licenses=licenses,
                license_summary=license_summary,
            )
        elif scope == "zones":
            log.info(
                "Grid scoped sync saving zones [snapshot=%s zones=%d]",
                snapshot_id,
                len(zones),
            )
            store.grid.update_zones(
                snapshot_id,
                zones=zones,
                zone_summary=zone_summary,
            )
        elif scope == "nsgroups":
            log.info(
                "Grid scoped sync saving NS groups [snapshot=%s nsgroups=%d]",
                snapshot_id,
                len(nsgroups),
            )
            store.grid.update_nsgroups(snapshot_id, nsgroups=nsgroups)

        latest.metadata["last_scoped_sync"] = scope
        latest.metadata["last_scoped_at"] = collected_at.isoformat()
        latest.metadata.update(
            {
                k: v
                for k, v in raw.source_stats.items()
                if k.startswith("phase_")
                or k.startswith("raw_lic_")
                or k
                in (
                    "total_seconds",
                    "sync_scope",
                    "raw_license_objects",
                    "raw_license_source",
                    "raw_license_sample_keys",
                )
            }
        )
        store.grid.update_snapshot_metadata(snapshot_id, latest)

        log.info("Grid scoped sync complete [scope=%s snapshot=%s]", scope, snapshot_id)
        return snapshot_id

    # ── SSH helpers ────────────────────────────────────────────────────

    def _collect_version_ssh(self) -> str:
        from dns_eyes.grid.license_ssh import run_gm_cli

        log.info("WAPI returned no version — trying GM SSH 'show version' …")
        output, err = run_gm_cli(self._gm_ssh, "show version")
        if err:
            log.warning("GM SSH version collection failed: %s", err)
            return ""
        for line in output.splitlines():
            stripped = line.strip()
            if stripped and stripped[0].isdigit() and "." in stripped:
                ver = stripped.split()[0]
                log.info("GM SSH version: %s", ver)
                return ver
            lo = stripped.lower()
            if lo.startswith("nios") or lo.startswith("version"):
                parts = stripped.split()
                for p in parts:
                    if p[0:1].isdigit() and "." in p:
                        log.info("GM SSH version: %s", p)
                        return p
        if output.strip():
            log.info("GM SSH version raw: %s", output.strip()[:80])
            return output.strip().splitlines()[0].strip()
        return ""

    def _summarize_licenses(self, snapshot_id: str, licenses: list) -> list:
        from collections import Counter

        from dns_eyes.config.models import GridLicenseSummaryRecord

        # Count unique (member_ref, license_type) pairs — the WAPI+SSH merge can
        # produce multiple rows for the same member+type with different expirations;
        # we only want to count the member once per license type.
        license_counter: Counter[str] = Counter()
        seen_pairs: set[tuple[str, str]] = set()
        for lic in licenses:
            member_ref = str(getattr(lic, "member_ref", "") or "")
            license_type = str(getattr(lic, "license_type", "") or "")
            if not license_type:
                continue
            pair = (member_ref, license_type)
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                license_counter[license_type] += 1

        return [
            GridLicenseSummaryRecord(
                snapshot_id=snapshot_id,
                license_type=k,
                member_count=v,
            )
            for k, v in sorted(license_counter.items(), key=lambda kv: (-kv[1], kv[0]))
        ]

    def _merge_licenses(
        self,
        snapshot_id: str,
        base_licenses: list,
        extra_licenses: list,
    ) -> tuple[list, list]:
        merged: list = []
        seen: set[tuple[str, str, str, str]] = set()
        for lic in [*base_licenses, *extra_licenses]:
            key = (
                str(getattr(lic, "member_ref", "") or ""),
                str(getattr(lic, "license_type", "") or ""),
                str(getattr(lic, "type_detail", "") or ""),
                str(getattr(lic, "expiration", "") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(lic)
        return merged, self._summarize_licenses(snapshot_id, merged)

    def _collect_licenses_ssh(
        self,
        snapshot_id: str,
        members: list,
    ) -> tuple[list, list]:
        from dns_eyes.config.models import GridLicenseRecord
        from dns_eyes.grid.license_ssh import collect_licenses_ssh

        log.info("GM SSH license collection starting (%s) …", self._gm_ssh.host)
        rows, err = collect_licenses_ssh(self._gm_ssh)
        if err:
            log.warning("GM SSH license collection failed: %s", err)
            return [], []

        log.info("GM SSH license collection complete: %d rows", len(rows))

        ip_to_hostname: dict[str, str] = {}
        for m in members:
            ipv4 = getattr(m, "ipv4", "") or ""
            hostname = getattr(m, "hostname", "") or getattr(m, "member_ref", "")
            if ipv4 and hostname:
                ip_to_hostname[ipv4] = hostname

        licenses: list[GridLicenseRecord] = []
        for row in rows:
            hostname = ip_to_hostname.get(row.public_ip, row.public_ip)
            lic = GridLicenseRecord(
                snapshot_id=snapshot_id,
                member_ref=hostname,
                license_type=row.license_type,
                type_detail=row.type_detail,
                expiration=row.expiration,
            )
            licenses.append(lic)
        return licenses, self._summarize_licenses(snapshot_id, licenses)
