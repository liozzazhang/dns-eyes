"""``/api/secrets`` — named password secret management (admin only).

Secrets are persisted as AES-GCM ciphertext via
:class:`dns_eyes.security.SecretBox`.  Plaintext values:

* are accepted **only over HTTPS** as request bodies,
* are encrypted immediately and never written to logs,
* are never returned over the API (not even to admins) — to rotate, you must
  ``PATCH`` a new value.

When the master key is not configured the entire router responds 503 to
write operations (``POST``/``PATCH``/``DELETE``) so we fail closed; ``GET``
endpoints continue to work and surface ``source: "yaml"`` entries from
``ssh_profiles.yaml`` as a read-only fallback.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.api.schemas import (
    MessageResponse,
    SecretCreateRequest,
    SecretResponse,
    SecretUpdateRequest,
    SecretUsageResponse,
)
from dns_eyes.config.models import SecretRecord, UserRole
from dns_eyes.security import InvalidPrivateKeyError, SecretBox, SecretBoxError, validate_private_key

if TYPE_CHECKING:
    from dns_eyes.engine.health_monitor import HealthMonitor

log = logging.getLogger(__name__)


def _make_router(
    get_store,
    get_token,
    get_secret_box: Callable[[], SecretBox | None],
    get_health_monitor: Callable[[], HealthMonitor | None] | None = None,
):
    """Wire dependencies and return the secrets router.

    Parameters
    ----------
    get_secret_box:
        Returns the loaded :class:`SecretBox` or ``None`` when the master key
        has not been provisioned.  Write endpoints raise 503 in that case.
    get_health_monitor:
        Optional; used to enumerate yaml-defined secret refs so listings can
        merge both sources behind a single endpoint.
    """
    router = APIRouter(prefix="/api/secrets", tags=["secrets"])

    def _require_box() -> SecretBox:
        # Both the dependency itself and the loaded box can be missing — the
        # latter happens when the master key wasn't provisioned at startup.
        # Surface a single, actionable 503 in either case.
        unavailable = (
            "Secret encryption unavailable: server has no master key configured. "
            "Set $DNS_EYES_SECRETS_KEY or drop a 32-byte base64 key into "
            "<config_dir>/.secret/secrets.key (mode 0600), then restart."
        )
        if get_secret_box is None:
            raise HTTPException(status_code=503, detail=unavailable)
        box = get_secret_box()
        if box is None:
            raise HTTPException(status_code=503, detail=unavailable)
        return box

    def _yaml_secret_names() -> set[str]:
        if get_health_monitor is None:
            return set()
        monitor = get_health_monitor()
        if monitor is None:
            return set()
        try:
            return set(monitor.list_yaml_secret_names())
        except AttributeError:
            # Older health_monitor without the helper → fall back to nothing.
            return set()

    # ── List ──────────────────────────────────────────────────────────
    @router.get(
        "",
        response_model=list[SecretResponse],
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def list_secrets():
        """List all secrets (DB + yaml).  Plaintext values are never returned."""
        store = get_store()
        log.info("list_secrets: enumerating DB and yaml secret entries")
        out: list[SecretResponse] = []
        seen: set[str] = set()
        for rec in store.secrets.list_secrets():
            seen.add(rec.name)
            out.append(
                SecretResponse(
                    name=rec.name,
                    secret_type=rec.secret_type,
                    source=rec.source,
                    created_at=rec.created_at,
                    updated_at=rec.updated_at,
                    created_by=rec.created_by,
                )
            )
        for yaml_name in sorted(_yaml_secret_names()):
            if yaml_name in seen:
                continue
            out.append(SecretResponse(name=yaml_name, source="yaml"))
        return out

    # ── Create ────────────────────────────────────────────────────────
    @router.post(
        "",
        response_model=SecretResponse,
        status_code=201,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def create_secret(
        body: SecretCreateRequest,
        token: TokenPayload = Depends(get_token),
    ):
        box = _require_box()
        store = get_store()
        if store.secrets.get_secret(body.name) is not None:
            raise HTTPException(status_code=409, detail=f"Secret {body.name!r} already exists")
        # SSH keys are structurally validated (and passphrase-encrypted keys
        # rejected) before encryption so operators get a clear error now rather
        # than a silent auth failure at health-check time.
        value = body.value
        if body.secret_type == "ssh_key":
            try:
                value = validate_private_key(value)
            except InvalidPrivateKeyError as e:
                raise HTTPException(status_code=422, detail=str(e)) from e
        # Bind ciphertext to its name via AAD so swapping ciphertexts between
        # rows is rejected at decrypt time.
        try:
            blob = box.encrypt(value, aad=body.name.encode("utf-8"))
        except SecretBoxError as e:
            log.error("create_secret: encryption failed for %r: %s", body.name, e)
            raise HTTPException(status_code=500, detail="Encryption failed") from e
        now = datetime.now(UTC)
        record = SecretRecord(
            name=body.name,
            encrypted_blob=blob,
            secret_type=body.secret_type,
            source="db",
            created_at=now,
            updated_at=now,
            created_by=token.email or token.user_id,
        )
        store.secrets.save_secret(record)
        log.info(
            "create_secret: stored name=%r type=%s by=%s",
            body.name,
            record.secret_type,
            record.created_by,
        )
        return SecretResponse(
            name=record.name,
            secret_type=record.secret_type,
            source=record.source,
            created_at=record.created_at,
            updated_at=record.updated_at,
            created_by=record.created_by,
        )

    # ── Update (rotate value) ─────────────────────────────────────────
    @router.patch(
        "/{name}",
        response_model=SecretResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def update_secret(
        name: str,
        body: SecretUpdateRequest,
        token: TokenPayload = Depends(get_token),
    ):
        box = _require_box()
        store = get_store()
        existing = store.secrets.get_secret(name)
        if existing is None:
            raise HTTPException(status_code=404, detail=f"Secret {name!r} not found")
        # Rotation must honour the secret's existing type — an ssh_key secret
        # stays an ssh_key (and is re-validated) so a probe reference never
        # silently changes meaning.
        value = body.value
        if existing.secret_type == "ssh_key":
            try:
                value = validate_private_key(value)
            except InvalidPrivateKeyError as e:
                raise HTTPException(status_code=422, detail=str(e)) from e
        try:
            blob = box.encrypt(value, aad=name.encode("utf-8"))
        except SecretBoxError as e:
            log.error("update_secret: encryption failed for %r: %s", name, e)
            raise HTTPException(status_code=500, detail="Encryption failed") from e
        existing.encrypted_blob = blob
        existing.updated_at = datetime.now(UTC)
        existing.created_by = token.email or token.user_id or existing.created_by
        store.secrets.save_secret(existing)
        log.info("update_secret: rotated name=%r by=%s", name, token.email or token.user_id)
        return SecretResponse(
            name=existing.name,
            secret_type=existing.secret_type,
            source=existing.source,
            created_at=existing.created_at,
            updated_at=existing.updated_at,
            created_by=existing.created_by,
        )

    # ── Usage (which probes reference this secret?) ──────────────────
    @router.get(
        "/{name}/usage",
        response_model=SecretUsageResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def secret_usage(name: str):
        store = get_store()
        users: list[dict[str, str]] = []
        for p in store.probes.list_probes():
            cfg = p.config or {}
            if cfg.get("password_secret_ref") == name or cfg.get("key_secret_ref") == name:
                users.append(
                    {
                        "probe_id": p.probe_id,
                        "hostname": p.hostname,
                        "name": p.name or "",
                        "dc_name": p.dc_name or "",
                    }
                )
        return SecretUsageResponse(name=name, probe_count=len(users), probes=users)

    # ── Delete ────────────────────────────────────────────────────────
    @router.delete(
        "/{name}",
        response_model=MessageResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def delete_secret(name: str, force: bool = False):
        store = get_store()
        existing = store.secrets.get_secret(name)
        if existing is None:
            raise HTTPException(status_code=404, detail=f"Secret {name!r} not found")
        # Refuse to delete a secret that is still referenced unless force=True.
        in_use = [
            p
            for p in store.probes.list_probes()
            if (p.config or {}).get("password_secret_ref") == name or (p.config or {}).get("key_secret_ref") == name
        ]
        if in_use and not force:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Secret {name!r} is referenced by {len(in_use)} probe(s); "
                    f"unset the secret reference on those probes or pass force=true"
                ),
            )
        store.secrets.delete_secret(name)
        log.warning(
            "delete_secret: removed name=%r in_use=%d force=%s",
            name,
            len(in_use),
            force,
        )
        return MessageResponse(detail=f"Secret {name!r} deleted")

    return router
