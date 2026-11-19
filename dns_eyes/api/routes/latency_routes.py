"""``/api/latency`` — probe-to-DC latency query API."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Query

from dns_eyes.api.auth import TokenPayload

logger = logging.getLogger(__name__)


def _make_router(get_store, get_token):
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/latency", tags=["latency"])

    _INSTANCE_FEATURE = "probe_dig_instance_dns_service"

    @router.get("/probe-dc")
    async def probe_dc_latency(
        query: str | None = Query(None, description="Filter by exact dig query string"),
        feature: str | None = Query(None, description="Filter by feature id"),
        since: str | None = Query(None, description="ISO8601 lower bound on measured_at"),
        _token: TokenPayload = Depends(get_token),
    ):
        """Return aggregated latency per (probe_host, dc_name) pair.

        Only ``probe_dig_instance_dns_service`` data is used (queries against
        individual instance FQDNs, not anycast VIPs) so each latency arc
        maps unambiguously to a specific DC.
        """
        effective_feature = feature or _INSTANCE_FEATURE
        store = get_store()
        latencies = store.latency.latest_per_probe_dc(
            query=query,
            feature=effective_feature,
            since=since,
            exclude_vc=query is None,
        )
        queries = store.latency.available_queries(feature=effective_feature)
        return {
            "latencies": latencies,
            "available_queries": queries,
        }

    @router.delete("/clear")
    async def clear_latency(
        _token: TokenPayload = Depends(get_token),
    ):
        """Delete all rows from probe_latency."""
        store = get_store()
        deleted = store.latency.clear_all()
        logger.info("Cleared %d latency measurements", deleted)
        return {"deleted": deleted}

    @router.post("/backfill")
    async def backfill_latency(
        _token: TokenPayload = Depends(get_token),
    ):
        """One-time backfill: extract latency from all existing RunRecords."""
        store = get_store()
        total_runs = store.runs.count_runs()
        processed = 0
        inserted = 0

        all_runs = store.runs.list_runs(limit=total_runs)

        for record in all_runs:
            existing = store.latency.available_queries_for_run(record.run_id)
            if existing:
                continue

            rows = _extract_latency_rows(record)
            if rows:
                inserted += store.latency.insert_batch(rows)
            processed += 1

        logger.info(
            "Backfill complete: %d runs scanned, %d processed, %d measurements inserted",
            total_runs,
            processed,
            inserted,
        )
        return {
            "total_runs": total_runs,
            "processed": processed,
            "inserted": inserted,
        }

    return router


def _extract_latency_rows(record) -> list[dict]:
    """Extract latency rows from a RunRecord (same logic as scheduler)."""
    rows: list[dict] = []
    ts = record.finished_at.isoformat() if record.finished_at else record.started_at.isoformat()
    for dc_name, dc_rec in record.dcs.items():
        for role_name, role_rec in dc_rec.roles.items():
            for feat_id, feat_rec in role_rec.features.items():
                if not feat_id.startswith("probe_"):
                    continue
                for sc in feat_rec.subchecks:
                    if sc.latency_ms is None:
                        continue
                    probe_host, anycast, query = _parse_subcheck_name(sc.name)
                    if not probe_host:
                        continue
                    rows.append(
                        {
                            "probe_host": probe_host,
                            "dc_name": dc_name,
                            "role": role_name,
                            "feature": feat_id,
                            "anycast_vip": anycast,
                            "query": query,
                            "latency_ms": round(sc.latency_ms, 1),
                            "status": sc.status,
                            "run_id": record.run_id,
                            "measured_at": ts,
                        }
                    )
    return rows


def _parse_subcheck_name(name: str) -> tuple[str, str, str]:
    """Extract (probe_host, anycast_vip, query) from subcheck name."""
    parts = name.strip().split()
    if not parts:
        return ("", "", "")

    probe_host = parts[0]
    anycast = ""
    query_parts: list[str] = []

    for token in parts[1:]:
        if token.startswith("@"):
            anycast = token[1:]
        else:
            query_parts.append(token)

    return (probe_host, anycast, " ".join(query_parts))
