"""Shared HTTP client with connection pooling, retry, and configurable defaults.

Wraps ``requests.Session`` so every module (Grid WAPI, Webex notifications,
future integrations) gets keep-alive connection reuse, automatic retries
on transient errors, and consistent TLS / timeout behaviour without
duplicating boilerplate.

Usage::

    with HttpClient(base_url="https://keystone:5000", verify=False) as c:
        resp = c.post("/v3/auth/tokens", json=payload)
        data = c.get("/v3/auth/projects", headers={"X-Auth-Token": tok})

All methods are **synchronous**.  Async callers should wrap with
``asyncio.to_thread()``, which is the existing project pattern.
"""

from __future__ import annotations

import logging
import time
from typing import Any
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import ReadTimeoutError
from urllib3.util.retry import Retry

log = logging.getLogger(__name__)

_RETRYABLE_STATUS = frozenset({502, 503, 504})
_RETRYABLE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
_BODY_RETRY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _is_body_read_error(exc: Exception) -> bool:
    """The response body stopped arriving after the headers were read.

    urllib3's ``Retry`` only covers sending the request and reading the
    headers, so this reaches the caller even for a GET.
    """
    if isinstance(exc, requests.exceptions.ChunkedEncodingError):
        return True
    return (
        isinstance(exc, requests.exceptions.ConnectionError)
        and bool(exc.args)
        and isinstance(exc.args[0], ReadTimeoutError)
    )


class HttpClient:
    """Lightweight ``requests.Session`` wrapper with sensible defaults.

    Parameters
    ----------
    base_url:
        Optional prefix prepended to every relative URL.  Trailing ``/``
        is normalised automatically.
    verify:
        TLS certificate verification (default ``True``).  Overridable
        per-call.
    timeout:
        Default request timeout in seconds.  Overridable per-call.
    max_retries:
        Maximum number of retries on transient errors: 5xx responses and
        connection failures, plus a response body that stops arriving on a
        GET/HEAD/OPTIONS.  Set ``0`` to disable.
    backoff_factor:
        Exponential backoff multiplier between retries.
    pool_size:
        ``pool_connections`` **and** ``pool_maxsize`` passed to the
        ``HTTPAdapter``.  Controls how many keep-alive TCP connections
        are cached per host.
    auth:
        Optional ``(username, password)`` tuple for HTTP Basic auth.
    headers:
        Extra default headers merged into every request.
    """

    def __init__(
        self,
        base_url: str = "",
        *,
        verify: bool = True,
        timeout: int = 30,
        max_retries: int = 3,
        backoff_factor: float = 0.3,
        pool_size: int = 10,
        auth: tuple[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/") + "/" if base_url else ""
        self._verify = verify
        self._timeout = timeout
        self._max_retries = max_retries

        retry = Retry(
            total=max_retries,
            backoff_factor=backoff_factor,
            status_forcelist=list(_RETRYABLE_STATUS),
            allowed_methods=list(_RETRYABLE_METHODS),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(
            max_retries=retry,
            pool_connections=pool_size,
            pool_maxsize=pool_size,
        )

        self._session = requests.Session()
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)

        if auth:
            self._session.auth = auth
        if headers:
            self._session.headers.update(headers)

    # ── URL resolution ───────────────────────────────────────────────────

    def _resolve(self, url: str) -> str:
        if url.startswith(("http://", "https://")):
            return url
        if self._base_url:
            return urljoin(self._base_url, url.lstrip("/"))
        return url

    # ── Core request methods ─────────────────────────────────────────────

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any | None = None,
        data: Any | None = None,
        headers: dict[str, str] | None = None,
        timeout: int | None = None,
        verify: bool | None = None,
    ) -> requests.Response:
        """Send an HTTP request through the pooled session."""
        resolved = self._resolve(url)
        effective_timeout = timeout if timeout is not None else self._timeout
        retry_body = method.upper() in _BODY_RETRY_METHODS
        attempt = 0
        while True:
            attempt += 1
            started = time.monotonic()
            log.debug("HTTP %s %s timeout=%s", method, resolved, effective_timeout)
            try:
                resp = self._session.request(
                    method,
                    resolved,
                    params=params,
                    json=json,
                    data=data,
                    headers=headers,
                    timeout=effective_timeout,
                    verify=verify if verify is not None else self._verify,
                )
            except Exception as exc:
                log.debug(
                    "HTTP %s %s failed elapsed=%.2fs",
                    method,
                    resolved,
                    time.monotonic() - started,
                    exc_info=True,
                )
                if retry_body and attempt <= self._max_retries and _is_body_read_error(exc):
                    log.warning(
                        "HTTP %s %s: response body stopped arriving (%s), retry %d/%d",
                        method,
                        resolved,
                        exc,
                        attempt,
                        self._max_retries,
                    )
                    continue
                raise
            log.debug(
                "HTTP %s %s -> %s elapsed=%.2fs",
                method,
                resolved,
                resp.status_code,
                time.monotonic() - started,
            )
            return resp

    def get(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: int | None = None,
        verify: bool | None = None,
    ) -> requests.Response:
        return self.request("GET", url, params=params, headers=headers, timeout=timeout, verify=verify)

    def post(
        self,
        url: str,
        *,
        json: Any | None = None,
        data: Any | None = None,
        headers: dict[str, str] | None = None,
        timeout: int | None = None,
        verify: bool | None = None,
    ) -> requests.Response:
        return self.request("POST", url, json=json, data=data, headers=headers, timeout=timeout, verify=verify)

    def put(
        self,
        url: str,
        *,
        json: Any | None = None,
        data: Any | None = None,
        headers: dict[str, str] | None = None,
        timeout: int | None = None,
        verify: bool | None = None,
    ) -> requests.Response:
        return self.request("PUT", url, json=json, data=data, headers=headers, timeout=timeout, verify=verify)

    def delete(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: int | None = None,
        verify: bool | None = None,
    ) -> requests.Response:
        return self.request("DELETE", url, headers=headers, timeout=timeout, verify=verify)

    # ── Paginated GET ────────────────────────────────────────────────────

    def get_paginated(
        self,
        url: str,
        resource_key: str,
        *,
        links_key: str | None = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: int | None = None,
        verify: bool | None = None,
    ) -> list[dict[str, Any]]:
        """GET with automatic pagination.

        Follows ``next`` links found in ``<resource_key>_links`` (or
        *links_key* if provided).  Returns the accumulated list of
        resource dicts.

        A 404 on the **first** page propagates as :class:`HTTPError` so
        callers can detect the resource being unavailable.  A 404 on a
        subsequent page is treated as a stale pagination marker (the
        object used as the cursor was deleted between requests) — in
        that case pagination stops and the items collected so far are
        returned, avoiding losing an entire project's worth of data.
        """
        items: list[dict[str, Any]] = []
        next_url: str | None = self._resolve(url)
        cur_params = dict(params) if params else None
        _links_key = links_key or f"{resource_key}_links"
        page = 0

        while next_url:
            resp = self.get(
                next_url,
                params=cur_params,
                headers=headers,
                timeout=timeout,
                verify=verify,
            )
            if resp.status_code == 404 and page > 0:
                # Stale pagination marker: the object used as the cursor was
                # deleted between requests.  Stop pagination and return what
                # we already collected instead of discarding the whole result.
                log.debug(
                    "Pagination marker not found (404) after %d page(s) for %s; returning %d items collected so far.",
                    page,
                    url,
                    len(items),
                )
                break
            resp.raise_for_status()
            body = resp.json()
            items.extend(body.get(resource_key, []))
            page += 1

            cur_params = None
            links = body.get(_links_key, [])
            next_url = next(
                (lk["href"] for lk in links if lk.get("rel") == "next"),
                None,
            )
        return items

    # ── Lifecycle ────────────────────────────────────────────────────────

    def close(self) -> None:
        """Close the underlying session and release connections."""
        self._session.close()

    def __enter__(self) -> HttpClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
