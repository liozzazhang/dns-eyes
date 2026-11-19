"""Implementation helpers for `dns-eyes grid` commands."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from dns_eyes.config.loader import load_config, open_store_from_config
from dns_eyes.grid.sync import GridSyncService


def _load_cfg(config: Path | None, db: Path | None):
    cfg = load_config(config) if config else load_config()
    if db is not None:
        cfg.store.sqlite.path = db
    return cfg


def sync_once(
    *,
    config: Path | None = None,
    db: Path | None = None,
    scope: str = "all",
) -> tuple[str, dict[str, Any]]:
    cfg = _load_cfg(config, db)
    service = GridSyncService.from_config(cfg)
    with open_store_from_config(cfg) as store:
        snapshot_id = service.run_once(store, cfg, scope=scope)  # type: ignore[arg-type]
        snapshot = store.grid.latest_snapshot()
        metadata = snapshot.metadata if snapshot is not None else {}
        return snapshot_id, metadata


def prune_snapshots(
    *,
    config: Path | None = None,
    db: Path | None = None,
    keep: int = 5,
) -> int:
    cfg = _load_cfg(config, db)
    with open_store_from_config(cfg) as store:
        return store.grid.prune_snapshots(keep=keep)


def get_license_summary(*, config: Path | None = None, db: Path | None = None):
    cfg = _load_cfg(config, db)
    with open_store_from_config(cfg) as store:
        snapshot = store.grid.latest_snapshot()
        if snapshot is None:
            return None, []
        rows = store.grid.license_summary(snapshot_id=snapshot.snapshot_id)
        return snapshot, rows


def get_license_members(
    license_type: str,
    *,
    config: Path | None = None,
    db: Path | None = None,
):
    """Return members that hold a given license type."""
    cfg = _load_cfg(config, db)
    with open_store_from_config(cfg) as store:
        snapshot = store.grid.latest_snapshot()
        if snapshot is None:
            return None, []
        sid = snapshot.snapshot_id
        # Fetch all members and all members with the given license in one pass.
        all_members = store.grid.list_members(snapshot_id=sid, limit=5000)
        member_refs_with_license = {
            ref
            for m in all_members
            for ref in (
                [m.member_ref]
                if license_type.lower()
                in [
                    lic["type"].lower()
                    for lic in store.grid.licenses_for_member(member_ref=m.member_ref, snapshot_id=sid)
                ]
                else []
            )
        }
        matched = [m for m in all_members if m.member_ref in member_refs_with_license]
        return snapshot, matched


def get_zone_summary(*, config: Path | None = None, db: Path | None = None):
    cfg = _load_cfg(config, db)
    with open_store_from_config(cfg) as store:
        snapshot = store.grid.latest_snapshot()
        if snapshot is None:
            return None, []
        rows = store.grid.zone_summary(snapshot_id=snapshot.snapshot_id)
        return snapshot, rows


def get_nsgroup_summary(*, config: Path | None = None, db: Path | None = None):
    cfg = _load_cfg(config, db)
    with open_store_from_config(cfg) as store:
        snapshot = store.grid.latest_snapshot()
        if snapshot is None:
            return None, []
        rows = store.grid.nsgroup_summary(snapshot_id=snapshot.snapshot_id)
        return snapshot, rows


def get_nsgroup_members(
    group_name: str,
    *,
    config: Path | None = None,
    db: Path | None = None,
):
    """Return all member refs/hostnames in a named nameserver group."""
    cfg = _load_cfg(config, db)
    with open_store_from_config(cfg) as store:
        snapshot = store.grid.latest_snapshot()
        if snapshot is None:
            return None, []
        member_refs = store.grid.members_for_group(group_name, snapshot_id=snapshot.snapshot_id)
        return snapshot, member_refs


def get_members(
    *,
    config: Path | None = None,
    db: Path | None = None,
    dc: str | None = None,
    limit: int = 200,
    offset: int = 0,
):
    cfg = _load_cfg(config, db)
    with open_store_from_config(cfg) as store:
        snapshot = store.grid.latest_snapshot()
        if snapshot is None:
            return None, []
        rows = store.grid.list_members(
            snapshot_id=snapshot.snapshot_id,
            dc=dc,
            limit=limit,
            offset=offset,
        )
        return snapshot, rows


def get_member_show(
    hostname: str,
    *,
    config: Path | None = None,
    db: Path | None = None,
):
    """Return a member record plus its groups and licenses."""
    cfg = _load_cfg(config, db)
    with open_store_from_config(cfg) as store:
        snapshot = store.grid.latest_snapshot()
        if snapshot is None:
            return None, None, [], []
        members = store.grid.list_members(snapshot_id=snapshot.snapshot_id, limit=5000)
        hn_lower = hostname.lower()
        member = next(
            (m for m in members if (m.hostname or "").lower() == hn_lower or (m.member_ref or "").lower() == hn_lower),
            None,
        )
        if member is None:
            return snapshot, None, [], []
        groups = store.grid.groups_for_member(
            member_ref=member.member_ref,
            hostname=member.hostname,
            snapshot_id=snapshot.snapshot_id,
        )
        licenses = store.grid.licenses_for_member(
            member_ref=member.member_ref,
            hostname=member.hostname,
            snapshot_id=snapshot.snapshot_id,
        )
        return snapshot, member, groups, licenses
