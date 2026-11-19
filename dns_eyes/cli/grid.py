"""`dns-eyes grid` — Infoblox Grid inventory commands."""

from __future__ import annotations

from pathlib import Path

import typer

from dns_eyes.cli.grid_impl import (
    get_license_members,
    get_license_summary,
    get_member_show,
    get_members,
    get_nsgroup_members,
    get_nsgroup_summary,
    get_zone_summary,
    prune_snapshots,
    sync_once,
)

app = typer.Typer(help="Infoblox Grid inventory (WAPI-backed).")
license_app = typer.Typer(help="License inventory commands.")
zone_app = typer.Typer(help="Zone inventory commands.")
nsgroup_app = typer.Typer(help="Nameserver group commands.")
member_app = typer.Typer(help="Grid member inventory commands.")

_CONFIG_OPT = typer.Option(None, "--config", "-c", help="Path to dns-eyes.yaml.")
_DB_OPT = typer.Option(None, "--db", help="Override SQLite database path.")


# ── sync ──────────────────────────────────────────────────────────────────────


@app.command("sync")
def sync(
    config: Path | None = _CONFIG_OPT,
    db: Path | None = _DB_OPT,
    scope: str = typer.Option("all", "--scope", "-s", help="Sync scope: all, members, zones, nsgroups."),
) -> None:
    """Collect Grid data from WAPI and persist a new snapshot."""
    from dns_eyes.grid.sync import _VALID_SCOPES

    scope_lower = scope.lower().strip()
    if scope_lower not in _VALID_SCOPES:
        typer.echo(f"Invalid scope: {scope!r}. Choose from: {', '.join(sorted(_VALID_SCOPES))}", err=True)
        raise typer.Exit(1)

    snapshot_id, metadata = sync_once(config=config, db=db, scope=scope_lower)
    typer.echo(f"Grid snapshot saved: {snapshot_id}")
    if metadata:
        typer.echo("\nSync Diagnostics")
        typer.echo(f"{'Metric':<40} {'Value'}")
        typer.echo("-" * 56)
        for key in sorted(metadata.keys()):
            typer.echo(f"{key:<40} {metadata[key]}")


# ── prune ─────────────────────────────────────────────────────────────────────


@app.command("prune")
def prune(
    config: Path | None = _CONFIG_OPT,
    db: Path | None = _DB_OPT,
    keep: int = typer.Option(5, "--keep", "-k", min=1, help="Number of recent snapshots to keep."),
) -> None:
    """Delete old Grid snapshots beyond the retention count."""
    removed = prune_snapshots(config=config, db=db, keep=keep)
    if removed:
        typer.echo(f"Pruned {removed} old snapshot(s) (kept latest {keep}).")
    else:
        typer.echo(f"Nothing to prune (have <= {keep} snapshots).")


# ── license ───────────────────────────────────────────────────────────────────


@license_app.command("summary")
def license_summary(
    config: Path | None = _CONFIG_OPT,
    db: Path | None = _DB_OPT,
) -> None:
    """Show license type summary for the latest snapshot."""
    snapshot, rows = get_license_summary(config=config, db=db)
    if snapshot is None:
        typer.echo("No Grid snapshot found. Run: dns-eyes grid sync")
        raise typer.Exit()

    typer.echo(f"Snapshot : {snapshot.snapshot_id}  ({snapshot.collected_at.isoformat()})")
    if not rows:
        typer.echo("No license data.")
        raise typer.Exit()

    typer.echo(f"\n{'License Type':<40} {'Members':>8}")
    typer.echo("-" * 50)
    for row in rows:
        typer.echo(f"{row.license_type:<40} {row.member_count:>8}")


@license_app.command("members")
def license_members(
    license_type: str = typer.Argument(..., help="License type to query (e.g. DNS, DHCP)."),
    config: Path | None = _CONFIG_OPT,
    db: Path | None = _DB_OPT,
) -> None:
    """List Grid members that hold a specific license type."""
    snapshot, members = get_license_members(license_type, config=config, db=db)
    if snapshot is None:
        typer.echo("No Grid snapshot found. Run: dns-eyes grid sync")
        raise typer.Exit()

    typer.echo(f"Snapshot : {snapshot.snapshot_id}  ({snapshot.collected_at.isoformat()})")
    typer.echo(f"License  : {license_type}")
    if not members:
        typer.echo("No members found with this license type.")
        raise typer.Exit()

    typer.echo(f"\n{'Hostname':<36} {'IPv4':<16} {'DC':<12}")
    typer.echo("-" * 66)
    for m in members:
        host = m.hostname or m.member_ref
        typer.echo(f"{host:<36} {m.ipv4:<16} {m.dc:<12}")


# ── zone ──────────────────────────────────────────────────────────────────────


@zone_app.command("summary")
def zone_summary(
    config: Path | None = _CONFIG_OPT,
    db: Path | None = _DB_OPT,
) -> None:
    """Show zone count by type for the latest snapshot."""
    snapshot, rows = get_zone_summary(config=config, db=db)
    if snapshot is None:
        typer.echo("No Grid snapshot found. Run: dns-eyes grid sync")
        raise typer.Exit()

    typer.echo(f"Snapshot : {snapshot.snapshot_id}  ({snapshot.collected_at.isoformat()})")
    if not rows:
        typer.echo("No zone data.")
        raise typer.Exit()

    total = sum(r.zone_count for r in rows)
    typer.echo(f"\n{'Zone Type':<30} {'Count':>8}")
    typer.echo("-" * 40)
    for row in rows:
        typer.echo(f"{row.zone_kind:<30} {row.zone_count:>8}")
    typer.echo("-" * 40)
    typer.echo(f"{'Total':<30} {total:>8}")


# ── nsgroup ───────────────────────────────────────────────────────────────────


@nsgroup_app.command("list")
def nsgroup_list(
    config: Path | None = _CONFIG_OPT,
    db: Path | None = _DB_OPT,
) -> None:
    """List all nameserver groups with member counts."""
    snapshot, rows = get_nsgroup_summary(config=config, db=db)
    if snapshot is None:
        typer.echo("No Grid snapshot found. Run: dns-eyes grid sync")
        raise typer.Exit()

    typer.echo(f"Snapshot : {snapshot.snapshot_id}  ({snapshot.collected_at.isoformat()})")
    if not rows:
        typer.echo("No nameserver group data.")
        raise typer.Exit()

    typer.echo(f"\n{'NS Group':<48} {'Members':>8}")
    typer.echo("-" * 58)
    for row in rows:
        typer.echo(f"{row.group_name:<48} {row.member_count:>8}")


@nsgroup_app.command("members")
def nsgroup_members(
    group: str = typer.Argument(..., help="Nameserver group name."),
    config: Path | None = _CONFIG_OPT,
    db: Path | None = _DB_OPT,
) -> None:
    """List members of a specific nameserver group."""
    snapshot, member_refs = get_nsgroup_members(group, config=config, db=db)
    if snapshot is None:
        typer.echo("No Grid snapshot found. Run: dns-eyes grid sync")
        raise typer.Exit()

    typer.echo(f"Snapshot : {snapshot.snapshot_id}  ({snapshot.collected_at.isoformat()})")
    typer.echo(f"NS Group : {group}")
    if not member_refs:
        typer.echo("No members found (check group name).")
        raise typer.Exit()

    typer.echo(f"\n{'Member':<48}")
    typer.echo("-" * 48)
    for ref in member_refs:
        typer.echo(ref)


# ── member ────────────────────────────────────────────────────────────────────


@member_app.command("list")
def member_list(
    config: Path | None = _CONFIG_OPT,
    db: Path | None = _DB_OPT,
    dc: str | None = typer.Option(None, "--dc", help="Filter by DC."),
    limit: int = typer.Option(200, "--limit", min=1, max=5000, help="Max rows."),
    offset: int = typer.Option(0, "--offset", min=0, help="Row offset."),
) -> None:
    """List Grid members for the latest snapshot."""
    snapshot, rows = get_members(config=config, db=db, dc=dc, limit=limit, offset=offset)
    if snapshot is None:
        typer.echo("No Grid snapshot found. Run: dns-eyes grid sync")
        raise typer.Exit()

    typer.echo(f"Snapshot : {snapshot.snapshot_id}  ({snapshot.collected_at.isoformat()})")
    if not rows:
        typer.echo("No members found.")
        raise typer.Exit()

    typer.echo(f"\n{'Hostname':<36} {'IPv4':<16} {'Status':<12} {'Role':<12} {'DC':<12}")
    typer.echo("-" * 90)
    for row in rows:
        host = row.hostname or row.member_ref
        typer.echo(f"{host:<36} {row.ipv4:<16} {row.status:<12} {row.role:<12} {row.dc:<12}")


@member_app.command("show")
def member_show(
    hostname: str = typer.Argument(..., help="Member hostname or member_ref."),
    config: Path | None = _CONFIG_OPT,
    db: Path | None = _DB_OPT,
) -> None:
    """Show detailed info for a single Grid member (licenses + NS groups)."""
    snapshot, member, groups, licenses = get_member_show(hostname, config=config, db=db)
    if snapshot is None:
        typer.echo("No Grid snapshot found. Run: dns-eyes grid sync")
        raise typer.Exit()
    if member is None:
        typer.echo(f"Member not found: {hostname}")
        raise typer.Exit(1)

    typer.echo(f"Snapshot       : {snapshot.snapshot_id}  ({snapshot.collected_at.isoformat()})")
    typer.echo("")
    typer.echo(f"Name           : {member.hostname or '—'}")
    ha_label = {"NOT_CONFIGURED": "No", "ACTIVE": "Active", "PASSIVE": "Passive"}.get(
        (member.ha_status or "").upper(), member.ha_status or "—"
    )
    typer.echo(f"HA             : {ha_label}")
    typer.echo(f"Status         : {member.status or '—'}")
    typer.echo(f"IPv4           : {member.ipv4 or '—'}")
    typer.echo(f"IPv6           : {member.ipv6 or '—'}")
    typer.echo(f"Service        : {', '.join(member.services) if member.services else '—'}")
    typer.echo(f"Hardware Type  : {member.hw_type or '—'}")
    typer.echo(f"Serial Number  : {member.serial_number or '—'}")
    typer.echo(f"Host Platform  : {member.host_platform or member.platform or '—'}")
    typer.echo(f"Site           : {member.dc or '—'}")

    typer.echo("")
    if licenses:
        typer.echo("License :")
        for lic in licenses:
            detail = lic.get("type_detail") or "Null"
            exp = lic.get("expiration") or "—"
            typer.echo(f"  - Type: {lic['type']}, Type Detail: {detail}, Expiration: {exp}")
    else:
        typer.echo("License        : —")

    typer.echo("")
    if member.anycast:
        typer.echo("Anycast :")
        for a in member.anycast:
            typer.echo(f"  - Address: {a.get('address', '')}, BGP: {a.get('bgp', 'Disable')}")
    else:
        typer.echo("Anycast        : —")

    typer.echo("")
    if groups:
        typer.echo("NS Groups :")
        for g in groups:
            typer.echo(f"  • {g}")
    else:
        typer.echo("NS Groups      : (none)")
