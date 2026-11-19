"""`/api/grid` — Infoblox Grid snapshot query endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.api.schemas import (
    GridLicenseSummary,
    GridMemberAnycast,
    GridMemberLicense,
    GridMemberSummary,
    GridNsGroupMemberDetail,
    GridNsGroupSummary,
    GridOverview,
    GridSnapshotSummary,
    GridSyncResponse,
    GridZoneItem,
    GridZoneListResponse,
    GridZoneSummary,
    GridZoneViewKindSummary,
    GridZoneViewSummary,
)
from dns_eyes.config.models import GridMemberRecord, UserRole
from dns_eyes.grid.sync import GridSyncService


def _member_to_summary(r, store, snapshot_id: str) -> GridMemberSummary:  # noqa: ANN001
    """Build a GridMemberSummary from a GridMemberRecord, loading relations from store."""
    raw_licenses = store.grid.licenses_for_member(
        snapshot_id=snapshot_id,
        member_ref=r.member_ref,
        hostname=r.hostname,
    )
    return GridMemberSummary(
        member_ref=r.member_ref,
        hostname=r.hostname,
        ipv4=r.ipv4,
        ipv6=r.ipv6,
        mgmt_ipv4=r.mgmt_ipv4,
        status=r.status,
        ha_status=r.ha_status,
        role=r.role,
        platform=r.platform,
        host_platform=r.host_platform,
        hw_type=r.hw_type,
        serial_number=r.serial_number,
        version=r.version,
        dc=r.dc,
        services=r.services,
        service_type_config=r.service_type_config,
        licenses=[
            GridMemberLicense(
                type=lic["type"], type_detail=lic.get("type_detail", ""), expiration=lic.get("expiration", "")
            )
            for lic in raw_licenses
        ],
        anycast=[
            GridMemberAnycast(address=a.get("address", ""), bgp=a.get("bgp", "Disable")) for a in (r.anycast or [])
        ],
        nsgroups=store.grid.groups_for_member(snapshot_id=snapshot_id, member_ref=r.member_ref, hostname=r.hostname),
    )


def _make_router(get_store, get_token, *, app_cfg=None):
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/grid", tags=["grid"])

    def _snapshot_or_404(store, snapshot_id: str | None = None):  # noqa: ANN001
        snap = store.grid.get_snapshot(snapshot_id) if snapshot_id else store.grid.latest_snapshot()
        if snap is None:
            if snapshot_id:
                raise HTTPException(status_code=404, detail=f"Grid snapshot not found: {snapshot_id}")
            raise HTTPException(status_code=404, detail="No Grid snapshot found. Click Sync on the Grid page.")
        return snap

    @router.get("/snapshots", response_model=list[GridSnapshotSummary])
    async def list_snapshots(
        limit: int = Query(50, ge=1, le=200),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        rows = store.grid.list_snapshots(limit=limit)
        return [
            GridSnapshotSummary(
                snapshot_id=s.snapshot_id,
                collected_at=s.collected_at,
                source_version=s.source_version,
                metadata=s.metadata,
            )
            for s in rows
        ]

    @router.get("/overview", response_model=GridOverview)
    async def overview(
        snapshot_id: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        licenses = store.grid.license_summary(snapshot_id=snap.snapshot_id)
        zones = store.grid.zone_summary(snapshot_id=snap.snapshot_id)
        groups = store.grid.nsgroup_summary(snapshot_id=snap.snapshot_id)
        members = store.grid.list_members(snapshot_id=snap.snapshot_id, limit=1_000_000, offset=0)
        return GridOverview(
            snapshot=GridSnapshotSummary(
                snapshot_id=snap.snapshot_id,
                collected_at=snap.collected_at,
                source_version=snap.source_version,
                metadata=snap.metadata,
            ),
            license_types=len(licenses),
            total_members=len(members),
            zone_kinds=len(zones),
            total_zones=sum(z.zone_count for z in zones),
            nsgroup_count=len(groups),
        )

    @router.post(
        "/sync",
        response_model=GridSyncResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR))],
    )
    async def sync_grid(
        scope: str = Query("all", description="Sync scope: all, members, zones, nsgroups."),
        _token: TokenPayload = Depends(get_token),
    ):
        """Trigger one Grid WAPI synchronization run (same behavior as CLI sync)."""
        from dns_eyes.grid.sync import _VALID_SCOPES

        if app_cfg is None:
            raise HTTPException(status_code=503, detail="App config not available")
        scope_lower = scope.lower().strip()
        if scope_lower not in _VALID_SCOPES:
            raise HTTPException(status_code=400, detail=f"Invalid scope: {scope!r}")
        store = get_store()
        try:
            service = GridSyncService.from_config(app_cfg)
        except ValueError as exc:
            raise HTTPException(status_code=503, detail=f"Grid sync not configured: {exc}") from exc
        snapshot_id = service.run_once(store, app_cfg, scope=scope_lower)  # type: ignore[arg-type]
        return GridSyncResponse(detail=f"Grid snapshot saved: {snapshot_id}", snapshot_id=snapshot_id)

    @router.get("/licenses/summary", response_model=list[GridLicenseSummary])
    async def license_summary(
        snapshot_id: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        rows = store.grid.license_summary(snapshot_id=snap.snapshot_id)
        return [GridLicenseSummary(license_type=r.license_type, member_count=r.member_count) for r in rows]

    @router.get("/zones/summary", response_model=list[GridZoneSummary])
    async def zone_summary(
        snapshot_id: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        rows = store.grid.zone_summary(snapshot_id=snap.snapshot_id)
        return [GridZoneSummary(zone_kind=r.zone_kind, zone_count=r.zone_count) for r in rows]

    @router.get("/zones", response_model=GridZoneListResponse)
    async def zones_list(
        snapshot_id: str | None = Query(None),
        zone_kind: str | None = Query(None),
        view_name: str | None = Query(None),
        search: str | None = Query(None),
        ns_mode: str | None = Query(None),
        ns_group: str | None = Query(None),
        limit: int = Query(200, ge=1, le=2000),
        offset: int = Query(0, ge=0),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        sid = snap.snapshot_id
        total = store.grid.count_zones(
            snapshot_id=sid,
            zone_kind=zone_kind,
            view_name=view_name,
            search=search,
            ns_mode=ns_mode,
            ns_group=ns_group,
        )
        items = store.grid.list_zones(
            snapshot_id=sid,
            zone_kind=zone_kind,
            view_name=view_name,
            search=search,
            ns_mode=ns_mode,
            ns_group=ns_group,
            limit=limit,
            offset=offset,
        )
        return GridZoneListResponse(
            total=total,
            limit=limit,
            offset=offset,
            items=[
                GridZoneItem(
                    zone_fqdn=z.zone_fqdn,
                    zone_kind=z.zone_kind,
                    view_name=z.view_name,
                    ns_mode=z.ns_mode,
                    ns_group=z.ns_group,
                    ns_servers=z.ns_servers,
                )
                for z in items
            ],
        )

    @router.get("/zones/view-summary", response_model=list[GridZoneViewSummary])
    async def zone_view_summary(
        snapshot_id: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        rows = store.grid.zone_view_summary(snapshot_id=snap.snapshot_id)
        return [GridZoneViewSummary(view_name=r.view_name, zone_count=r.zone_count) for r in rows]

    @router.get("/zones/view-kind-summary", response_model=list[GridZoneViewKindSummary])
    async def zone_view_kind_summary(
        snapshot_id: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        rows = store.grid.zone_view_kind_summary(snapshot_id=snap.snapshot_id)
        return [
            GridZoneViewKindSummary(view_name=r.view_name, zone_kind=r.zone_kind, zone_count=r.zone_count) for r in rows
        ]

    @router.get("/nsgroups/summary", response_model=list[GridNsGroupSummary])
    async def nsgroup_summary(
        snapshot_id: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        rows = store.grid.nsgroup_summary(snapshot_id=snap.snapshot_id)
        return [
            GridNsGroupSummary(group_name=r.group_name, member_count=r.member_count, group_type=r.group_type)
            for r in rows
        ]

    @router.get("/members", response_model=list[GridMemberSummary])
    async def members(
        snapshot_id: str | None = Query(None),
        dc: str | None = Query(None),
        limit: int = Query(200, ge=1, le=5000),
        offset: int = Query(0, ge=0),
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        rows = store.grid.list_members(snapshot_id=snap.snapshot_id, dc=dc, limit=limit, offset=offset)
        out: list[GridMemberSummary] = []
        for r in rows:
            out.append(_member_to_summary(r, store, snap.snapshot_id))
        return out

    @router.get("/nsgroups/{group_name}/members", response_model=list[GridNsGroupMemberDetail])
    async def nsgroup_members(
        group_name: str,
        snapshot_id: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        """Return rich member records for a specific NS group, cross-referenced with grid_members."""
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        sid = snap.snapshot_id
        ns_records = store.grid.members_for_group(group_name, snapshot_id=sid)
        # Build a hostname→member lookup for cross-referencing
        all_grid_members = store.grid.list_members(snapshot_id=sid, limit=5_000)
        member_map: dict[str, GridMemberRecord] = {}
        for gm in all_grid_members:
            if gm.hostname:
                member_map[gm.hostname.lower()] = gm
            if gm.member_ref:
                member_map[gm.member_ref.lower()] = gm

        out: list[GridNsGroupMemberDetail] = []
        for r in ns_records:
            gm = member_map.get(r.member_ref.lower())
            out.append(
                GridNsGroupMemberDetail(
                    name=r.member_ref,
                    group_type=r.group_type,
                    member_type=r.member_type,
                    stealth=r.stealth,
                    lead=r.lead,
                    tsig_key_name=r.tsig_key_name,
                    ipv4=gm.ipv4 if gm else "",
                    ipv6=gm.ipv6 if gm else "",
                    ha_status=gm.ha_status if gm else "",
                    platform=gm.platform if gm else "",
                    dc=gm.dc if gm else "",
                    member_ref=gm.member_ref if gm else "",
                )
            )
        return out

    @router.get("/members/{member_ref:path}", response_model=GridMemberSummary)
    async def member_detail(
        member_ref: str,
        snapshot_id: str | None = Query(None),
        _token: TokenPayload = Depends(get_token),
    ):
        """Return full detail for a single member (by hostname or member_ref)."""
        store = get_store()
        snap = _snapshot_or_404(store, snapshot_id)
        all_members = store.grid.list_members(snapshot_id=snap.snapshot_id, limit=5_000)
        ref_lower = member_ref.lower()
        found = next(
            (
                m
                for m in all_members
                if (m.hostname or "").lower() == ref_lower or (m.member_ref or "").lower() == ref_lower
            ),
            None,
        )
        if found is None:
            raise HTTPException(status_code=404, detail=f"Member not found: {member_ref}")
        return _member_to_summary(found, store, snap.snapshot_id)

    return router
