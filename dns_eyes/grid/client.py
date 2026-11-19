"""Infoblox WAPI client for Grid inventory collection."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

from requests import HTTPError

from dns_eyes.utils.http_client import HttpClient


@dataclass(slots=True)
class WapiConfig:
    """Runtime settings for WAPI HTTP requests."""

    base_url: str
    version: str
    timeout_seconds: int = 20
    verify_tls: bool = True
    username: str = ""
    password: str = ""


class WapiClient:
    """Thin WAPI client backed by :class:`HttpClient` for connection pooling."""

    def __init__(self, cfg: WapiConfig) -> None:
        parsed = urlparse(cfg.base_url)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("WAPI base_url must use http or https")
        if not parsed.netloc:
            raise ValueError("WAPI base_url must include a host")
        if not cfg.username or not cfg.password:
            raise ValueError("WAPI credentials are required")

        self._cfg = cfg
        self._base_url = self._normalize_base_url(cfg.base_url, cfg.version)
        self._http = HttpClient(
            base_url=self._base_url,
            auth=(cfg.username, cfg.password),
            verify=cfg.verify_tls,
            timeout=cfg.timeout_seconds,
            headers={"Accept": "application/json"},
        )

    @staticmethod
    def _normalize_base_url(base_url: str, version: str) -> str:
        """Normalize base URL to end at `/wapi/` (without version)."""

        parsed = urlparse(base_url)
        segments = [seg for seg in parsed.path.split("/") if seg]

        if segments and segments[-1] == version:
            segments = segments[:-1]

        if "wapi" in segments:
            wapi_idx = segments.index("wapi")
            segments = segments[: wapi_idx + 1]
        else:
            segments.append("wapi")

        path = "/" + "/".join(segments).strip("/") + "/"
        return parsed._replace(path=path, params="", query="", fragment="").geturl()

    def _endpoint(self, obj_type: str) -> str:
        clean_obj = obj_type.strip().lstrip("/")
        if not clean_obj:
            raise ValueError("WAPI object type cannot be empty")
        base = self._base_url.rstrip("/") + "/"
        return urljoin(base, f"{self._cfg.version}/{clean_obj}")

    def get_objects(
        self,
        obj_type: str,
        *,
        params: dict[str, Any] | None = None,
        max_results: int = 1000,
    ) -> list[dict[str, Any]]:
        """Fetch all pages for a WAPI object type."""

        query: dict[str, Any] = dict(params or {})
        query.setdefault("_return_as_object", 1)
        query.setdefault("_max_results", max_results)

        url = self._endpoint(obj_type)
        out: list[dict[str, Any]] = []
        next_page_id: str | None = None

        while True:
            page_params = dict(query)
            if next_page_id:
                page_params["_page_id"] = next_page_id

            response = self._http.get(url, params=page_params)
            response.raise_for_status()
            payload = response.json()

            if isinstance(payload, list):
                out.extend([row for row in payload if isinstance(row, dict)])
                break

            if not isinstance(payload, dict):
                break

            result = payload.get("result", [])
            if isinstance(result, list):
                out.extend([row for row in result if isinstance(row, dict)])

            next_page_id = payload.get("next_page_id")
            if not next_page_id:
                break

        return out

    def try_get_objects(
        self,
        obj_type: str,
        *,
        params: dict[str, Any] | None = None,
        max_results: int = 1000,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Best-effort object fetch. Returns rows and optional error text."""

        try:
            return (
                self.get_objects(obj_type, params=params, max_results=max_results),
                None,
            )
        except HTTPError as exc:
            resp = exc.response
            if resp is not None and resp.status_code in {400, 404}:
                return [], f"{resp.status_code} {obj_type}"
            return [], str(exc)
        except Exception as exc:  # noqa: BLE001
            return [], str(exc)
