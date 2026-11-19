"""Resolve named secrets stored encrypted in the portal database."""

from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)


def resolve_db_secret(store: Any, box: Any, name: str) -> str | None:
    """Decrypt the DB-stored secret *name*, or return ``None``.

    Failures are deliberately quiet about the cause beyond a warning: callers
    fall back to env vars, and secret material must never reach the log.
    """
    if store is None or not name:
        return None
    try:
        record = store.secrets.get_secret(name)
    except Exception:
        log.debug("DB secret lookup failed for %r", name, exc_info=True)
        return None
    if record is None or not record.encrypted_blob:
        return None
    if box is None:
        log.warning(
            "DB secret %r exists but the master key is unavailable — cannot decrypt",
            name,
        )
        return None
    try:
        return box.decrypt(record.encrypted_blob, aad=name.encode("utf-8"))
    except Exception:
        log.warning("DB secret %r failed to decrypt", name)
        return None
