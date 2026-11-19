"""``/api/check-defs`` — check definition CRUD."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException

log = logging.getLogger(__name__)

from dns_eyes.api.auth import TokenPayload, require_role
from dns_eyes.api.schemas import CheckDefCreateRequest, CheckDefResponse, CheckDefUpdateRequest
from dns_eyes.config.models import CheckDefRecord, UserRole


def _make_router(get_store, get_token):
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/check-defs", tags=["check-defs"])

    @router.get("", response_model=list[CheckDefResponse])
    async def list_check_defs(
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        records = store.checkdefs.list_check_defs()
        return [CheckDefResponse(**r.model_dump()) for r in records]

    @router.get("/{check_id}", response_model=CheckDefResponse)
    async def get_check_def(
        check_id: str,
        _token: TokenPayload = Depends(get_token),
    ):
        store = get_store()
        record = store.checkdefs.get_check_def(check_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Check definition not found")
        return CheckDefResponse(**record.model_dump())

    @router.post(
        "",
        response_model=CheckDefResponse,
        status_code=201,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def create_check_def(body: CheckDefCreateRequest):
        store = get_store()
        now = datetime.now(UTC)
        log.info("create_check_def: name=%s category=%s", body.name, body.category)
        record = CheckDefRecord(
            name=body.name,
            category=body.category,
            description=body.description,
            default_options=body.default_options,
            created_at=now,
            updated_at=now,
        )
        store.checkdefs.save_check_def(record)
        log.info("create_check_def: saved check_id=%s name=%s", record.check_id, record.name)
        return CheckDefResponse(**record.model_dump())

    @router.patch(
        "/{check_id}",
        response_model=CheckDefResponse,
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def update_check_def(check_id: str, body: CheckDefUpdateRequest):
        store = get_store()
        existing = store.checkdefs.get_check_def(check_id)
        if existing is None:
            log.warning("update_check_def: not found check_id=%s", check_id)
            raise HTTPException(status_code=404, detail="Check definition not found")
        update_data = body.model_dump(exclude_unset=True)
        log.info("update_check_def: check_id=%s fields=%s", check_id, list(update_data))
        for key, val in update_data.items():
            setattr(existing, key, val)
        existing.updated_at = datetime.now(UTC)
        store.checkdefs.save_check_def(existing)
        log.info("update_check_def: updated check_id=%s", check_id)
        return CheckDefResponse(**existing.model_dump())

    @router.delete(
        "/{check_id}",
        dependencies=[Depends(require_role(UserRole.ADMIN))],
    )
    async def delete_check_def(check_id: str):
        store = get_store()
        log.info("delete_check_def: check_id=%s", check_id)
        if not store.checkdefs.delete_check_def(check_id):
            log.warning("delete_check_def: not found check_id=%s", check_id)
            raise HTTPException(status_code=404, detail="Check definition not found")
        log.info("delete_check_def: deleted check_id=%s", check_id)
        return {"detail": f"Check definition {check_id} deleted"}

    return router
