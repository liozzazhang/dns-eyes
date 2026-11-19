"""``/api/reports`` — serve pre-generated HTML verification reports."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse

from dns_eyes.api.auth import TokenPayload

_SAFE_FILENAME = re.compile(r"^verify-[\w]+-\d{8}T\d{6}Z\.html$")


def _make_router(get_store, get_token, report_src_dir: Path):  # noqa: ARG001
    """Wire dependencies and return router."""
    router = APIRouter(prefix="/api/reports", tags=["reports"])

    @router.get("")
    async def list_reports(
        dc: str | None = None,
        _token: TokenPayload = Depends(get_token),
    ):
        if not report_src_dir.is_dir():
            return []
        files = sorted(report_src_dir.glob("verify-*.html"), reverse=True)
        results = []
        for f in files:
            name = f.name
            parts = name.removeprefix("verify-").removesuffix(".html").rsplit("-", 1)
            if len(parts) != 2:
                continue
            dc_name, ts = parts
            if dc and dc_name != dc:
                continue
            results.append(
                {
                    "filename": name,
                    "dc_name": dc_name,
                    "timestamp": ts,
                }
            )
        return results

    @router.get("/{filename}", response_class=HTMLResponse)
    async def get_report(
        filename: str,
        _token: TokenPayload = Depends(get_token),
    ):
        if not _SAFE_FILENAME.match(filename):
            raise HTTPException(status_code=400, detail="Invalid filename")
        filepath = report_src_dir / filename
        if not filepath.is_file():
            raise HTTPException(status_code=404, detail="Report not found")
        return HTMLResponse(filepath.read_text(encoding="utf-8"))

    return router
