"""Automated DC verification scheduler.

Runs as an ``asyncio`` background task alongside the HealthMonitor.
Periodically checks which DCs are due for verification, executes
``run_verify_matrix_for_dc`` in a thread-pool, and persists the
resulting ``RunRecord`` so that the HealthMonitor picks it up.

The scheduler does NOT replace the CLI ``dns-eyes verify`` — both
paths produce identical ``RunRecord`` output.
"""

from __future__ import annotations

import asyncio
import collections
import logging
import re
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dns_eyes.config.models import (
    DCScheduleRecord,
    RunRecord,
    ScheduleStatus,
)

if TYPE_CHECKING:
    from dns_eyes.config.loader import SchedulerConfig
    from dns_eyes.store.base import StoreBase

logger = logging.getLogger(__name__)

_MAX_LOG_LINES_PER_DC = 2000
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[mGKHF]")


class _DCLogBuffer(logging.Handler):
    """Ring-buffer handler that captures log lines per DC run."""

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self._buffers: dict[str, collections.deque[str]] = {}
        self._lock = threading.Lock()

    def set_dc(self, dc_name: str) -> None:
        with self._lock:
            self._buffers[dc_name] = collections.deque(maxlen=_MAX_LOG_LINES_PER_DC)

    def emit(self, record: logging.LogRecord) -> None:
        dc_name = getattr(record, "_sched_dc", None)
        if dc_name is None:
            return
        line = self.format(record)
        with self._lock:
            buf = self._buffers.get(dc_name)
            if buf is not None:
                buf.append(line)

    def get_lines(self, dc_name: str) -> list[str]:
        with self._lock:
            buf = self._buffers.get(dc_name)
            return list(buf) if buf else []

    def clear(self, dc_name: str) -> None:
        with self._lock:
            self._buffers.pop(dc_name, None)


class _SchedulerLogStream:
    """Write-only text stream that routes progress lines into the DC log buffer.

    Passed as ``progress_stream`` to ``run_verify_matrix_for_dc`` so that
    the same step-by-step output produced by the CLI appears in the scheduler
    log buffer and the server console.
    """

    def __init__(self, scheduler: VerifyScheduler, dc_name: str) -> None:
        self._sched = scheduler
        self._dc = dc_name
        self._buf = ""

    def write(self, text: str) -> int:
        self._buf += text
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            clean = _ANSI_RE.sub("", line).rstrip()
            if clean:
                self._sched._log_dc(self._dc, logging.INFO, "%s", clean)
        return len(text)

    def flush(self) -> None:
        if self._buf:
            clean = _ANSI_RE.sub("", self._buf).rstrip()
            if clean:
                self._sched._log_dc(self._dc, logging.INFO, "%s", clean)
            self._buf = ""

    def isatty(self) -> bool:
        return False


class VerifyScheduler:
    """Async background scheduler that triggers DC verification runs.

    Parameters
    ----------
    store:
        Unified store handle.
    verify_config_path:
        Path to ``verify.yaml``.
    ssh_profiles_path:
        Path to ``ssh_profiles.yaml``.
    scheduler_cfg:
        ``SchedulerConfig`` from ``dns-eyes.yaml``.
    repo_root:
        Optional repo root for DC data files.
    dc_root_override:
        Optional override for the ``dc/`` data directory.
    dc_root_provider:
        Called at the start of every run for the ``dc/`` directory, in place
        of *dc_root_override*, so a run reads the latest synced snapshot.
    """

    def __init__(
        self,
        store: StoreBase,
        *,
        verify_config_path: Path,
        ssh_profiles_path: Path,
        scheduler_cfg: SchedulerConfig,
        repo_root: Path | None = None,
        dc_root_override: Path | None = None,
        dc_root_provider: Callable[[], Path | None] | None = None,
        report_dir: Path | None = None,
        portal_dir: Path | None = None,
        secret_resolver: Callable[[str], str | None] | None = None,
    ) -> None:
        self._store = store
        self._verify_config_path = verify_config_path
        self._ssh_profiles_path = ssh_profiles_path
        self._cfg = scheduler_cfg
        self._repo_root = repo_root
        self._dc_root_override = dc_root_override
        self._dc_root_provider = dc_root_provider
        self._report_dir = report_dir
        self._portal_dir = portal_dir
        # Resolves an ``ssh_key`` secret name → decrypted private key so probes
        # with ``key_secret_ref`` can authenticate during scheduled verify runs.
        self._secret_resolver = secret_resolver

        self._task: asyncio.Task[None] | None = None
        self._stopping = False
        self._running_dcs: set[str] = set()
        self._running_tasks: dict[str, asyncio.Task[None]] = {}
        self._pending_params: dict[str, dict[str, Any]] = {}
        self._pending_source_tags: dict[str, str] = {}
        self._lock = threading.Lock()
        self._semaphore: asyncio.Semaphore | None = None

        self._log_buffer = _DCLogBuffer()
        fmt = logging.Formatter("%(asctime)s  %(levelname)-8s  %(name)s  %(message)s", datefmt="%H:%M:%S")
        self._log_buffer.setFormatter(fmt)
        logging.getLogger().addHandler(self._log_buffer)

    async def start(self) -> None:
        if self._task is not None:
            return
        self._stopping = False
        self._semaphore = asyncio.Semaphore(max(1, self._cfg.max_concurrent_runs))
        self._task = asyncio.create_task(self._loop(), name="verify-scheduler")
        logger.info(
            "VerifyScheduler started (poll=%ds, max_concurrent=%d, default_interval=%ds)",
            self._cfg.poll_interval,
            self._cfg.max_concurrent_runs,
            self._cfg.default_interval,
        )

    async def stop(self) -> None:
        if self._task is None:
            return
        self._stopping = True
        self._task.cancel()
        try:
            await asyncio.wait_for(asyncio.shield(self._task), timeout=5.0)
        except (TimeoutError, asyncio.CancelledError):
            pass
        self._task = None
        logger.info("VerifyScheduler stopped")

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    @property
    def running_dcs(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._running_dcs)

    async def trigger(
        self,
        dc_name: str,
        *,
        run_params: dict[str, Any] | None = None,
        source_tag: str = "manual",
    ) -> bool:
        """Queue an immediate run for a DC. Returns False if already running.

        *run_params* may contain optional overrides:
        ``target_filter`` (list of "probe"/"infoblox"), ``roles`` (list of
        role names like "ns"/"ens"), ``instance`` (specific instance name),
        ``probe_region`` (comma-separated region/DC-key spec).

        *source_tag* is stored in the run metadata ``source`` field.
        Use ``"manual"`` for UI-triggered runs, ``"retry"`` for retries.
        """
        with self._lock:
            if dc_name in self._running_dcs:
                return False

        sched = self._store.schedules.get_schedule(dc_name)
        if sched is None:
            now = datetime.now(UTC)
            sched = DCScheduleRecord(
                dc_name=dc_name,
                schedule_enabled=False,
                interval_seconds=self._cfg.default_interval,
                next_run_at=now,
                status=ScheduleStatus.QUEUED,
                created_at=now,
                updated_at=now,
            )
        else:
            sched.next_run_at = datetime.now(UTC)
            sched.status = ScheduleStatus.QUEUED
            sched.updated_at = datetime.now(UTC)
        self._store.schedules.save_schedule(sched)

        if run_params:
            self._pending_params[dc_name] = run_params
        self._pending_source_tags[dc_name] = source_tag

        logger.info("Trigger queued for DC %s (source=%s, params=%s)", dc_name, source_tag, run_params or "defaults")
        return True

    async def cancel(self, dc_name: str) -> bool:
        """Cancel a queued, running, or error schedule. Returns True if cancelled."""
        sched = self._store.schedules.get_schedule(dc_name)
        if sched is None:
            return False
        if sched.status == ScheduleStatus.IDLE:
            return False

        task = self._running_tasks.get(dc_name)
        if task is not None and not task.done():
            task.cancel()
            logger.info("Cancelled running verification task for DC %s", dc_name)

        with self._lock:
            self._running_dcs.discard(dc_name)

        sched.status = ScheduleStatus.IDLE
        if not sched.schedule_enabled:
            sched.next_run_at = None
        sched.updated_at = datetime.now(UTC)
        self._store.schedules.save_schedule(sched)
        return True

    def get_logs(self, dc_name: str) -> list[str]:
        """Return captured log lines for the latest/current run of a DC."""
        return self._log_buffer.get_lines(dc_name)

    async def _loop(self) -> None:
        while True:
            if self._stopping:
                return
            try:
                await self._poll_and_dispatch()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("VerifyScheduler poll cycle failed")
            await asyncio.sleep(self._cfg.poll_interval)

    async def _poll_and_dispatch(self) -> None:
        now = datetime.now(UTC)
        due = self._store.schedules.list_due(now)

        for sched in due:
            if self._stopping:
                return
            with self._lock:
                if sched.dc_name in self._running_dcs:
                    continue
                self._running_dcs.add(sched.dc_name)

            sched.status = ScheduleStatus.QUEUED
            sched.updated_at = datetime.now(UTC)
            self._store.schedules.save_schedule(sched)

            task = asyncio.create_task(
                self._run_dc_guarded(sched.dc_name),
                name=f"verify-{sched.dc_name}",
            )
            self._running_tasks[sched.dc_name] = task

    async def _run_dc_guarded(self, dc_name: str) -> None:
        """Acquire semaphore, run verification, update schedule."""
        assert self._semaphore is not None
        self._log_buffer.set_dc(dc_name)
        try:
            async with self._semaphore:
                sched = self._store.schedules.get_schedule(dc_name)
                if sched is not None:
                    sched.status = ScheduleStatus.RUNNING
                    sched.updated_at = datetime.now(UTC)
                    self._store.schedules.save_schedule(sched)
                await self._run_dc(dc_name)
        except asyncio.CancelledError:
            self._log_dc(dc_name, logging.WARNING, "Verification cancelled by user")
            self._mark_error(dc_name, "cancelled")
        except Exception:
            logger.exception("Scheduled verification failed for DC %s", dc_name)
            self._log_dc(dc_name, logging.ERROR, "Unexpected error — see server logs")
            self._mark_error(dc_name, "unexpected error")
        finally:
            with self._lock:
                self._running_dcs.discard(dc_name)
            self._running_tasks.pop(dc_name, None)

    def _log_dc(self, dc_name: str, level: int, msg: str, *args: object) -> None:
        """Emit a log record tagged with the DC name for capture."""
        record = logger.makeRecord(
            logger.name,
            level,
            "(scheduler)",
            0,
            msg,
            args,
            None,
        )
        record._sched_dc = dc_name  # type: ignore[attr-defined]
        logger.handle(record)

    async def _run_dc(self, dc_name: str) -> None:
        run_params = self._pending_params.pop(dc_name, None)
        source_tag = self._pending_source_tags.pop(dc_name, "manual")
        self._log_dc(dc_name, logging.INFO, "Scheduled verification starting for DC %s", dc_name)
        if run_params:
            self._log_dc(dc_name, logging.INFO, "Run params: %s", run_params)
        started_at = datetime.now(UTC)

        try:
            exit_code, report, _preflight_rows = await asyncio.wait_for(
                asyncio.to_thread(self._run_verify_sync, dc_name, run_params),
                timeout=self._cfg.run_timeout,
            )
        except TimeoutError:
            self._log_dc(dc_name, logging.WARNING, "Verification timed out after %ds", self._cfg.run_timeout)
            self._mark_error(dc_name, f"timeout after {self._cfg.run_timeout}s")
            return

        finished_at = datetime.now(UTC)
        elapsed = (finished_at - started_at).total_seconds()

        if exit_code == 0 or "dcs" in report:
            preflight_dict: dict[str, list[dict[str, Any]]] = {}
            if _preflight_rows:
                for row in _preflight_rows:
                    kind = getattr(row, "kind", "unknown")
                    ok = getattr(row, "ok", False)
                    target = getattr(row, "target", "")
                    detail = getattr(row, "detail", "")
                    preflight_dict.setdefault(kind, []).append(
                        {
                            "target": target,
                            "kind": kind,
                            "ok": ok,
                            "detail": detail,
                        }
                    )
                    status_str = "OK" if ok else "FAIL"
                    self._log_dc(dc_name, logging.INFO, "  preflight %s %s: %s", status_str, target, detail[:120])
            meta: dict[str, Any] = {"source": source_tag}
            if run_params:
                meta["run_params"] = run_params
            record = RunRecord.from_report(
                report,
                dc_filter=dc_name,
                started_at=started_at,
                finished_at=finished_at,
                preflight=preflight_dict,
                metadata=meta,
            )
            self._store.runs.save(record)
            self._extract_latency(record, finished_at)
            self._prune_tables_if_needed()
            self._mark_completed(dc_name, record.run_id, record.status)
            report_stem = self._generate_html_report(report, dc_name)
            if report_stem:
                record.metadata["report_stem"] = report_stem
                self._store.runs.save(record)
            self._log_dc(
                dc_name,
                logging.INFO,
                "Verification completed: %s (run_id=%s, %.1fs)",
                record.status,
                record.run_id,
                elapsed,
            )
        else:
            error_msg = report.get("error", "unknown error")
            self._mark_error(dc_name, str(error_msg))
            self._log_dc(
                dc_name,
                logging.WARNING,
                "Verification failed: exit=%d %s (%.1fs)",
                exit_code,
                error_msg,
                elapsed,
            )

    def _resolve_dc_from_store(self, dc_name: str) -> tuple[Any, Any] | None:
        """Look up the DC and its resolved template from the store.

        Returns ``(resolved_dc, template)`` or ``None`` when the DC is absent.
        """
        try:
            from dns_eyes.config.models import resolve_dc_with_template, resolve_template_inheritance

            dc_cfg = self._store.dcs.get_dc(dc_name)
            if dc_cfg is None:
                logger.info("DB DC lookup: %s not found in store", dc_name)
                return None

            tpl = None
            tid = (dc_cfg.metadata or {}).get("check_template_id")
            if tid:
                raw_tpl = self._store.check_templates.get_template(tid)
                if raw_tpl is not None:
                    tpl_map = {t.template_id: t for t in self._store.check_templates.list_templates()}
                    try:
                        tpl = resolve_template_inheritance(raw_tpl, tpl_map)
                    except ValueError:
                        tpl = raw_tpl
            if tpl is None:
                tname = (dc_cfg.metadata or {}).get("template")
                if tname:
                    for t in self._store.check_templates.list_templates():
                        if t.name == tname:
                            tpl_map = {t2.template_id: t2 for t2 in self._store.check_templates.list_templates()}
                            try:
                                tpl = resolve_template_inheritance(t, tpl_map)
                            except ValueError:
                                tpl = t
                            break

            resolved = resolve_dc_with_template(dc_cfg, tpl)
            return resolved, tpl
        except Exception:
            logger.warning("Failed to resolve DC %s from store", dc_name, exc_info=True)
            return None

    def _resolve_probe_region_override(self, dc_name: str) -> str | None:
        """Read the DC's probe_region from the portal DB (used by health monitor)."""
        result = self._resolve_dc_from_store(dc_name)
        if result is None:
            return None
        resolved, tpl = result
        if resolved.probes:
            probe_str = ",".join(resolved.probes)
            logger.info(
                "probe_region override for %s: %s (template=%s)",
                dc_name,
                probe_str,
                tpl.name if tpl else None,
            )
            return probe_str
        logger.info("probe_region override: DC %s has empty probes after resolve", dc_name)
        return None

    def _run_verify_sync(
        self,
        dc_name: str,
        run_params: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any], list[Any] | None]:
        """Synchronous wrapper that calls the existing verification engine."""
        from dns_eyes.config.dc_source import DCSourceError
        from dns_eyes.engine.runner import run_verify_matrix_for_dc

        params = run_params or {}

        dc_root = self._dc_root_override
        if self._dc_root_provider is not None:
            try:
                dc_root = self._dc_root_provider()
            except DCSourceError as exc:
                logger.error("DC %s: no compute.yaml to verify against: %s", dc_name, exc)
                return 2, {"status": "failure", "error": f"DC source unavailable: {exc}"}, None

        tf_raw = params.get("target_filter")
        if tf_raw and isinstance(tf_raw, list):
            target_filter: frozenset[str] = frozenset(tf_raw)
        else:
            target_filter = frozenset({"probe", "infoblox"})

        instance_name = params.get("instance") or None

        roles_raw = params.get("roles")
        role_filter: frozenset[str] | None = None
        if roles_raw and isinstance(roles_raw, list):
            role_filter = frozenset(r.lower() for r in roles_raw)

        features_raw = params.get("features")
        feature_filter: frozenset[str] | None = None
        if features_raw and isinstance(features_raw, list):
            feature_filter = frozenset(features_raw)

        if run_params:
            logger.info(
                "DC %s: run_params=%s → target_filter=%s feature_filter=%s role_filter=%s",
                dc_name,
                {
                    k: v
                    for k, v in run_params.items()
                    if k in ("target_filter", "features", "roles", "probe_region", "instance")
                },
                sorted(target_filter),
                sorted(feature_filter) if feature_filter else None,
                sorted(role_filter) if role_filter else None,
            )

        # Single DB lookup — derive both probe_region and dc_plan in one shot.
        from dns_eyes.config.verify_config import DCPlan, RolePlan, _normalize_role_options

        db_result = self._resolve_dc_from_store(dc_name)
        probe_region: str | None = params.get("probe_region") or None
        dc_plan_override: DCPlan | None = None
        if db_result is not None:
            resolved_dc, tpl = db_result
            if probe_region is None and resolved_dc.probes:
                probe_region = ",".join(resolved_dc.probes)
                logger.info(
                    "DC %s: probe_region from DB: %s (template=%s)",
                    dc_name,
                    probe_region,
                    tpl.name if tpl else None,
                )
            if resolved_dc.roles:
                role_plans: dict[str, RolePlan] = {}
                for role_name, rc in resolved_dc.roles.items():
                    instance_overrides = [
                        {"instance_name": inst.hostname, "management_ip": inst.management_ip}
                        for inst in rc.instances
                        if inst.hostname
                    ] or None
                    role_plans[role_name] = RolePlan(
                        role=role_name,
                        features=list(rc.checks),
                        probe_region=None,
                        anycast=list(rc.anycast_vips) if rc.anycast_vips else None,
                        instance_overrides=instance_overrides,
                        options=_normalize_role_options(rc.options),
                    )
                dc_plan_override = DCPlan(dc=dc_name.lower(), roles=role_plans)
                logger.info(
                    "DC %s: using DB config (%d role(s): %s)",
                    dc_name,
                    len(role_plans),
                    ", ".join(sorted(role_plans)),
                )
        # Apply feature filter to the DC plan:
        # - Normal case (retry-failed, mixed mode): intersect role features with filter.
        # - Infoblox-only trigger: the DB role has probe_* features, not infoblox_* features.
        #   Replace the role's feature list with the explicitly requested infoblox features so
        #   the role isn't left with 0 features after intersection.
        if feature_filter and dc_plan_override is not None:
            infoblox_only = target_filter == frozenset({"infoblox"})
            for rp in dc_plan_override.roles.values():
                if infoblox_only:
                    rp.features = list(feature_filter)
                else:
                    rp.features = [f for f in rp.features if f in feature_filter]
            logger.info(
                "DC %s: feature filter applied to DB plan (infoblox_only=%s): %s",
                dc_name,
                infoblox_only,
                sorted(feature_filter),
            )
        elif feature_filter:
            logger.info(
                "DC %s: feature filter set (%s) but no DB plan override — will apply in runner",
                dc_name,
                sorted(feature_filter),
            )
        logger.info("DC %s: effective probe_region_override=%s", dc_name, probe_region)

        old_factory = logging.getLogRecordFactory()

        def _factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
            record = old_factory(*args, **kwargs)
            record._sched_dc = dc_name  # type: ignore[attr-defined]
            return record

        def _noop_debug(msg: str) -> None:
            pass  # enables verbose_progress without flooding logs

        progress_stream = _SchedulerLogStream(self, dc_name)

        logging.setLogRecordFactory(_factory)
        try:
            return run_verify_matrix_for_dc(
                self._verify_config_path,
                dc_name,
                self._ssh_profiles_path,
                repo_root=self._repo_root,
                target_filter=target_filter,
                run_preflight=True,
                dc_root_override=dc_root,
                probe_region_override=probe_region,
                instance_name_filter=instance_name,
                role_filter=role_filter,
                feature_filter=feature_filter,
                dc_plan_override=dc_plan_override,
                progress_stream=progress_stream,
                debug=_noop_debug,
                probe_store=self._store,
                secret_resolver=self._secret_resolver,
            )
        finally:
            progress_stream.flush()
            logging.setLogRecordFactory(old_factory)

    def _extract_latency(self, record: RunRecord, measured_at: datetime) -> None:
        """Walk probe_* subchecks and persist latency measurements."""
        ts = measured_at.isoformat()
        rows: list[dict] = []
        for dc_name, dc_rec in record.dcs.items():
            for role_name, role_rec in dc_rec.roles.items():
                for feat_id, feat_rec in role_rec.features.items():
                    if not feat_id.startswith("probe_"):
                        continue
                    for sc in feat_rec.subchecks:
                        if sc.latency_ms is None:
                            continue
                        probe_host, anycast, query = self._parse_subcheck_name(sc.name, feat_id)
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
        if rows:
            try:
                count = self._store.latency.insert_batch(rows)
                logger.info("Extracted %d latency measurement(s) from run %s", count, record.run_id)
            except Exception:
                logger.exception("Failed to extract latency from run %s", record.run_id)

    @staticmethod
    def _parse_subcheck_name(name: str, feature_id: str) -> tuple[str, str, str]:
        """Extract (probe_host, anycast_vip, query) from a subcheck name.

        Common patterns:
          "nrt-jump @192.0.2.10 service.example.com +vc"
          "nrt-jump hostname.bind"
          "nrt-jump @192.0.2.10 service.example.com"
        """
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

        query = " ".join(query_parts)
        return (probe_host, anycast, query)

    def _generate_html_report(self, report: dict[str, Any], dc_name: str, *, stem: str | None = None) -> str | None:
        """Generate an HTML report; returns the stem used (for metadata storage)."""
        if self._report_dir is None:
            return None
        try:
            from dns_eyes.report.report_export import default_report_stem, export_report

            probe_name_map: dict[str, str] = {}
            if self._store is not None and hasattr(self._store, "probes"):
                for p in self._store.probes.list_probes():
                    if p.name and p.hostname:
                        probe_name_map[p.hostname] = p.name

            if stem is None:
                stem = default_report_stem(dc_name)
            written = export_report(
                report,
                base_dir=self._report_dir,
                stem=stem,
                formats=["html", "yaml"],
                portal_dir=self._portal_dir,
                probe_name_map=probe_name_map or None,
            )
            if written:
                logger.info("HTML report written: %s", written[0])
            return stem
        except Exception:
            logger.exception("Failed to generate HTML report for DC %s", dc_name)
            return None

    # ── Item-level retry ─────────────────────────────────────────────────

    async def retry_item(
        self,
        run_id: str,
        dc_name: str,
        role_name: str,
        feature_id: str,
    ) -> dict[str, Any]:
        """Run a single feature and merge the result into an existing run record.

        Returns a dict with keys ``feature``, ``run_status``, and ``event``.
        """
        from uuid import uuid4

        from dns_eyes.config.models import FeatureRecord, SubcheckRecord

        if self._store is None:
            raise RuntimeError("No store available for item retry")

        run = self._store.runs.get(run_id)
        if run is None:
            raise KeyError(f"Run {run_id!r} not found")

        dc_rec = run.dcs.get(dc_name)
        if dc_rec is None:
            raise ValueError(f"DC {dc_name!r} not in run {run_id!r}")
        role_rec = dc_rec.roles.get(role_name)
        if role_rec is None:
            raise ValueError(f"Role {role_name!r} not found in DC {dc_name!r} for run {run_id!r}")

        prev_feat = role_rec.features.get(feature_id)
        prev_status: str = prev_feat.status if prev_feat else "failure"

        # Build run_params: keep the original probe_region/instance settings but
        # override target, role, and feature to run just this one check.
        orig_params: dict[str, Any] = dict((run.metadata or {}).get("run_params") or {})
        if feature_id.startswith("infoblox_"):
            target_filter_val = ["infoblox"]
        else:
            target_filter_val = ["probe"]

        run_params: dict[str, Any] = {
            **orig_params,
            "target_filter": target_filter_val,
            "roles": [role_name],
            "features": [feature_id],
        }

        # ── Mark this item as in-progress in the run metadata ────────────
        ip_key = f"{dc_name}::{role_name}::{feature_id}"
        _now = datetime.now(UTC)
        # Purge stale entries (> 30 min old) before adding ours.
        meta0 = dict(run.metadata or {})
        ip0: dict[str, Any] = dict(meta0.get("retrying_in_progress") or {})
        ip0 = {k: v for k, v in ip0.items() if (_now - datetime.fromisoformat(v["started_at"])).total_seconds() < 1800}
        ip0[ip_key] = {
            "dc": dc_name,
            "role": role_name,
            "feature_id": feature_id,
            "started_at": _now.isoformat(),
        }
        meta0["retrying_in_progress"] = ip0
        run.metadata = meta0
        self._store.runs.save(run)

        try:
            exit_code, report, _ = await asyncio.to_thread(self._run_verify_sync, dc_name, run_params)
        finally:
            # ── Always clear the in-progress marker ──────────────────────
            meta_f = dict(run.metadata or {})
            ip_f: dict[str, Any] = dict(meta_f.get("retrying_in_progress") or {})
            ip_f.pop(ip_key, None)
            if ip_f:
                meta_f["retrying_in_progress"] = ip_f
            else:
                meta_f.pop("retrying_in_progress", None)
            run.metadata = meta_f
            # (Full save happens below after merging the result; this partial
            # save ensures the marker is cleared even if the merge raises.)
            self._store.runs.save(run)

        # The runner lower-cases the DC key.
        dc_key = dc_name.lower()
        feat_data: dict[str, Any] | None = (
            report.get("dcs", {})
            .get(dc_key, {})
            .get("roles", {})
            .get(role_name, {})
            .get("features", {})
            .get(feature_id)
        )
        if feat_data is None:
            available = list(
                report.get("dcs", {}).get(dc_key, {}).get("roles", {}).get(role_name, {}).get("features", {}).keys()
            )
            raise ValueError(
                f"Feature {feature_id!r} result not found in retry report "
                f"(DC={dc_key!r}, role={role_name!r}, exit_code={exit_code}). "
                f"Available features: {available}"
            )

        new_feat = FeatureRecord(
            feature_id=feature_id,
            status=feat_data.get("status", "failure"),
            message=feat_data.get("message", ""),
            subchecks=[
                SubcheckRecord(
                    name=s.get("name", ""),
                    status=s.get("status", "failure"),
                    detail=s.get("detail", ""),
                    latency_ms=s.get("latency_ms"),
                )
                for s in feat_data.get("subchecks", [])
            ],
        )

        # Merge into the existing run
        role_rec.features[feature_id] = new_feat
        role_rec.status = "success" if all(f.status == "success" for f in role_rec.features.values()) else "failure"
        dc_rec.status = "success" if all(r.status == "success" for r in dc_rec.roles.values()) else "failure"
        run.status = "success" if all(d.status == "success" for d in run.dcs.values()) else "failure"

        now = datetime.now(UTC)
        event: dict[str, Any] = {
            "event_id": uuid4().hex[:8],
            "timestamp": now.isoformat(),
            "dc": dc_name,
            "role": role_name,
            "feature_id": feature_id,
            "previous_status": prev_status,
            "new_status": new_feat.status,
            "message": new_feat.message,
            "previous_feature": prev_feat.model_dump() if prev_feat else None,
            "new_feature": new_feat.model_dump(),
        }
        meta = dict(run.metadata or {})
        events: list[dict[str, Any]] = list(meta.get("retry_events", []))
        events.append(event)
        meta["retry_events"] = events
        run.metadata = meta

        self._store.runs.save(run)

        # Regenerate the HTML report from the fully updated run.
        self._regenerate_report_from_run(run, dc_name)

        return {
            "feature": new_feat.model_dump(),
            "run_status": run.status,
            "event": event,
        }

    def _regenerate_report_from_run(self, run: RunRecord, dc_name: str) -> None:  # noqa: F821
        """Convert an updated RunRecord back to a report dict and rewrite the HTML.

        Always overwrites the *existing* report file for this run — never creates
        a new one with a fresh timestamp.  This keeps the invariant that one run
        has exactly one report file.
        """
        if self._report_dir is None:
            return
        try:
            # ── Resolve which file to overwrite ─────────────────────────────
            orig_stem: str | None = (run.metadata or {}).get("report_stem")
            if orig_stem is None:
                # Best-effort: scan the report directory for the closest match.
                orig_stem = self._find_report_stem_for_run(run, dc_name)
            if orig_stem is None and run.finished_at is not None:
                # Last resort: reconstruct from the run's own finished_at so we
                # overwrite the file we *would* have created originally rather
                # than adding a brand-new timestamped file.
                ts_str = run.finished_at.strftime("%Y%m%dT%H%M%SZ")
                orig_stem = f"verify-{dc_name.lower()}-{ts_str}"
            if orig_stem is None:
                logger.warning(
                    "Cannot regenerate report for run %s: no report stem available; skipping",
                    run.run_id,
                )
                return

            # ── Build report dict from updated RunRecord ─────────────────────
            dcs: dict[str, Any] = {}
            for dn, dc_rec in run.dcs.items():
                roles: dict[str, Any] = {}
                for rn, role_rec in dc_rec.roles.items():
                    features: dict[str, Any] = {
                        fid: {
                            "feature_id": fid,
                            "status": fr.status,
                            "message": fr.message,
                            "subchecks": [
                                {
                                    "name": s.name,
                                    "status": s.status,
                                    "detail": s.detail,
                                    "latency_ms": s.latency_ms,
                                }
                                for s in fr.subchecks
                            ],
                        }
                        for fid, fr in role_rec.features.items()
                    }
                    roles[rn] = {
                        "role": rn,
                        "status": role_rec.status,
                        "features": features,
                        "anycast_vips": role_rec.anycast_vips,
                    }
                dcs[dn] = {"dc": dn, "status": dc_rec.status, "roles": roles}
            report = {"status": run.status, "dcs": dcs}

            # Overwrite the existing file (never creates a new timestamped one).
            written_stem = self._generate_html_report(report, dc_name, stem=orig_stem)
            # Persist the stem for future retries so the file is always found.
            if written_stem and not (run.metadata or {}).get("report_stem") and self._store is not None:
                run.metadata = dict(run.metadata or {})
                run.metadata["report_stem"] = written_stem
                self._store.runs.save(run)
        except Exception:
            logger.exception("Failed to regenerate HTML report for run %s", run.run_id)

    def _find_report_stem_for_run(self, run: RunRecord, dc_name: str) -> str | None:  # noqa: F821
        """Scan the report directory for the existing report file closest in time to *run*.

        Returns the file stem (e.g. ``verify-ams12-20260422T043206Z``) or ``None``
        when no plausible match is found within a 10-minute window.
        """
        if self._report_dir is None:
            return None
        ref_time = run.finished_at or run.started_at
        if ref_time is None:
            return None

        dc_lower = dc_name.lower()
        best_stem: str | None = None
        best_diff: float = float("inf")

        for path in self._report_dir.glob(f"verify-{dc_lower}-*.html"):
            stem = path.stem  # e.g. "verify-ams12-20260422T043206Z"
            # The timestamp is the last hyphen-separated segment.
            ts_raw = stem.rsplit("-", 1)[-1]  # "20260422T043206Z"
            try:
                file_ts = datetime.strptime(ts_raw, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
            except ValueError:
                continue
            diff = abs((file_ts - ref_time).total_seconds())
            if diff < best_diff:
                best_diff = diff
                best_stem = stem

        # Only accept matches within 10 minutes to avoid picking up a different run.
        return best_stem if best_diff <= 600 else None

    _prune_run_count: int = 0
    _PRUNE_EVERY_N_RUNS: int = 5

    def _prune_tables_if_needed(self) -> None:
        """Periodically prune old runs and latency rows to prevent DB bloat.

        Runs every ``_PRUNE_EVERY_N_RUNS`` saves so the overhead is negligible.
        Pruning is done synchronously inside the scheduler worker thread (not
        the event loop) so it never blocks API reads.
        """
        self._prune_run_count += 1
        if self._prune_run_count % self._PRUNE_EVERY_N_RUNS != 0:
            return
        try:
            pruned_runs = self._store.runs.prune(keep=200)
            pruned_lat = self._store.latency.prune(retention_days=30)
            if pruned_runs or pruned_lat:
                logger.info(
                    "DB prune: removed %d old run(s), %d old latency row(s)",
                    pruned_runs,
                    pruned_lat,
                )
        except Exception:
            logger.exception("DB prune failed (non-fatal)")

    def _mark_completed(self, dc_name: str, run_id: str, status: str) -> None:
        sched = self._store.schedules.get_schedule(dc_name)
        if sched is None:
            return
        now = datetime.now(UTC)
        sched.last_run_at = now
        sched.last_run_id = run_id
        sched.last_run_status = status
        sched.status = ScheduleStatus.IDLE
        if sched.schedule_enabled:
            sched.next_run_at = now + timedelta(seconds=sched.interval_seconds)
        else:
            sched.next_run_at = None
        sched.updated_at = now
        self._store.schedules.save_schedule(sched)

    def _mark_error(self, dc_name: str, error: str) -> None:
        sched = self._store.schedules.get_schedule(dc_name)
        if sched is None:
            return
        now = datetime.now(UTC)
        sched.last_run_at = now
        sched.last_run_status = f"error: {error}"
        sched.status = ScheduleStatus.ERROR
        if sched.schedule_enabled:
            sched.next_run_at = now + timedelta(seconds=sched.interval_seconds)
        else:
            sched.next_run_at = None
        sched.updated_at = now
        self._store.schedules.save_schedule(sched)
