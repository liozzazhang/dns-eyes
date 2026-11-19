"""HttpClient — retrying a response body that stops arriving mid-read."""

from __future__ import annotations

from typing import Any

import pytest
import requests
from urllib3.exceptions import MaxRetryError, ReadTimeoutError

from dns_eyes.utils.http_client import HttpClient


def _body_timeout() -> requests.exceptions.ConnectionError:
    """What requests raises when the body read times out after the headers arrived."""
    return requests.exceptions.ConnectionError(ReadTimeoutError(None, None, "Read timed out."))


class _Response:
    status_code = 200


class _FlakySession:
    def __init__(self, *outcomes: Exception | _Response) -> None:
        self.outcomes = list(outcomes)
        self.calls = 0

    def request(self, method: str, url: str, **kw: Any) -> _Response:  # noqa: ARG002
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _client(session: _FlakySession, max_retries: int = 3) -> HttpClient:
    client = HttpClient("https://neutron.example.test:9696", max_retries=max_retries)
    client._session = session  # type: ignore[assignment]
    return client


def test_get_retries_a_body_that_stopped_arriving():
    session = _FlakySession(
        _body_timeout(),
        requests.exceptions.ChunkedEncodingError("Connection broken: IncompleteRead"),
        _Response(),
    )
    assert _client(session).get("/v2.0/ports").status_code == 200
    assert session.calls == 3


@pytest.mark.parametrize("max_retries", [0, 2])
def test_get_gives_up_after_max_retries(max_retries):
    session = _FlakySession(*[_body_timeout() for _ in range(max_retries + 1)])
    with pytest.raises(requests.exceptions.ConnectionError):
        _client(session, max_retries=max_retries).get("/v2.0/ports")
    assert session.calls == max_retries + 1


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_body_read_is_not_retried_for_methods_with_side_effects(method):
    session = _FlakySession(_body_timeout(), _Response())
    with pytest.raises(requests.exceptions.ConnectionError):
        _client(session).request(method, "/v3/auth/tokens")
    assert session.calls == 1


def test_failures_urllib3_already_retried_are_not_retried_again():
    exhausted = requests.exceptions.ConnectionError(
        MaxRetryError(None, "/v2.0/ports", ReadTimeoutError(None, None, "Read timed out.")),
    )
    session = _FlakySession(exhausted, _Response())
    with pytest.raises(requests.exceptions.ConnectionError):
        _client(session).get("/v2.0/ports")
    assert session.calls == 1
