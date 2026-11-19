"""Shared parsing for ``probe_dig_resolver_tcp`` (forward names and ``-x`` reverse)."""

from __future__ import annotations

import re
import shlex
from typing import Any, Literal

from dns_eyes.utils.probe_session_noise import strip_ssh_session_stderr_noise

_DEFAULT_SINGLE = "service.example.com"

_RE_QUERY_TIME = re.compile(r";;\s*Query time:\s*(\d+)\s*msec", re.IGNORECASE)


def parse_dig_query_time(out: str) -> float | None:
    """Extract ``Query time: N msec`` from dig output (works with full or ``+short +stats`` output)."""
    m = _RE_QUERY_TIME.search(out)
    return float(m.group(1)) if m else None


def strip_dig_stats(raw: str) -> str:
    """Remove dig stats/comment lines (``;;`` prefix) so only answer data remains."""
    return "\n".join(line for line in raw.splitlines() if not line.startswith(";;")).strip()


def _parse_raw_query_list(raw: Any) -> list[tuple[str, frozenset[str] | None]]:
    """Parse ``resolver_queries`` value: strings and/or ``{query, anycast?}`` dicts.

    * **str** — one query, applies to **all** anycasts (``anycast`` filter is ``None``).
    * **dict** — ``query`` (or ``q``) required; optional ``anycast`` — string or list of VIPs to
      restrict; **absent** or **null** means all anycasts; **empty list** matches no VIP.
    """
    if raw is None:
        return []
    if isinstance(raw, str):
        s = raw.strip()
        return [(s, None)] if s else []
    if not isinstance(raw, list):
        return []
    out: list[tuple[str, frozenset[str] | None]] = []
    for item in raw:
        if isinstance(item, str):
            s = item.strip()
            if s:
                out.append((s, None))
            continue
        if not isinstance(item, dict):
            continue
        q = item.get("query")
        if q is None:
            q = item.get("q")
        if q is None:
            continue
        qs = str(q).strip()
        if not qs:
            continue
        ac_raw = item.get("anycast")
        if ac_raw is None:
            out.append((qs, None))
        elif isinstance(ac_raw, str):
            s = ac_raw.strip()
            out.append((qs, frozenset([s]) if s else frozenset()))
        elif isinstance(ac_raw, list):
            fs = frozenset(str(x).strip() for x in ac_raw if str(x).strip())
            out.append((qs, fs if fs else frozenset()))
        else:
            out.append((qs, None))
    return out


def _entries_from_resolver_queries_key(options: dict[str, Any]) -> list[tuple[str, frozenset[str] | None]]:
    raw = options.get("resolver_queries")
    entries = _parse_raw_query_list(raw)
    return entries if entries else [(_DEFAULT_SINGLE, None)]


def resolver_query_items(options: dict[str, Any]) -> list[str]:
    """Return dig query tokens from ``resolver_queries`` only (no anycast filtering).

    List elements may be plain strings or ``{query, anycast?}`` dicts; this returns only the
    ``query`` strings in order (for counting / legacy callers).
    """
    return [q for q, _ in _entries_from_resolver_queries_key(options)]


def _resolver_entries_for_family(
    options: dict[str, Any],
    family: Literal["ipv4", "ipv6"],
) -> list[tuple[str, frozenset[str] | None]]:
    """Bound query entries for *family* (IPv4 vs IPv6 list), with fallback to ``resolver_queries``."""
    key = "resolver_queries_ipv4" if family == "ipv4" else "resolver_queries_ipv6"
    rq = options.get(key)
    if rq is not None:
        entries = _parse_raw_query_list(rq)
        if entries:
            return entries
    return _parse_raw_query_list(options.get("resolver_queries")) or [(_DEFAULT_SINGLE, None)]


def resolver_query_items_for_family(
    options: dict[str, Any],
    family: Literal["ipv4", "ipv6"],
) -> list[str]:
    """Queries for TCP resolver dig when anycast is *family* (no per-VIP filtering).

    If ``resolver_queries_ipv4`` / ``resolver_queries_ipv6`` is set, use it; otherwise fall back to
    ``resolver_queries`` (shared list for both families).
    """
    return [q for q, _ in _resolver_entries_for_family(options, family)]


def _parse_resolver_queries_on_anycast(raw: Any) -> dict[str, list[str]]:
    """Normalize ``resolver_queries_on_anycast`` YAML to anycast string -> query tokens."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, list[str]] = {}
    for k, v in raw.items():
        key = str(k).strip()
        if not key:
            continue
        if isinstance(v, str):
            parts = [v.strip()] if v.strip() else []
        else:
            parts = [str(x).strip() for x in v if str(x).strip()]
        if parts:
            out[key] = parts
    return out


def _extra_queries_for_anycast(map_by_ac: dict[str, list[str]], anycast: str) -> list[str]:
    """Return extra query list for *anycast* if present in map (IPv6 bracket form accepted)."""
    if not map_by_ac:
        return []
    ac = anycast.strip()
    if ac in map_by_ac:
        return list(map_by_ac[ac])
    if ac.startswith("[") and ac.endswith("]"):
        inner = ac[1:-1].strip()
        if inner in map_by_ac:
            return list(map_by_ac[inner])
    return []


def _entry_matches_anycast(filt: frozenset[str] | None, anycast: str) -> bool:
    """*filt* ``None`` = all anycasts; else *anycast* must be in the set (IPv6 brackets normalized)."""
    if filt is None:
        return True
    if not filt:
        return False
    ac = anycast.strip()
    if ac in filt:
        return True
    if ac.startswith("[") and ac.endswith("]"):
        inner = ac[1:-1].strip()
        if inner in filt:
            return True
    return False


def resolver_query_items_for_probe_tcp(options: dict[str, Any], *, anycast: str) -> list[str]:
    """Pick query list for this anycast address (IPv4 vs IPv6).

    Each ``resolver_queries`` / family-specific list entry may be a string (**all** VIPs) or a dict
    with optional ``anycast`` restriction. Optional legacy ``resolver_queries_on_anycast`` map is
    still merged **after** (same VIP-only semantics).
    """
    fam: Literal["ipv4", "ipv6"] = "ipv6" if ":" in anycast else "ipv4"
    entries = _resolver_entries_for_family(options, fam)
    base = [q for q, filt in entries if _entry_matches_anycast(filt, anycast)]
    extra_map = _parse_resolver_queries_on_anycast(options.get("resolver_queries_on_anycast"))
    return base + _extra_queries_for_anycast(extra_map, anycast)


def count_resolver_tcp_steps_for_anycast_list(options: dict[str, Any], anycast_list: list[str]) -> int:
    """Total (anycast × queries) dig steps for progress estimation."""
    if not anycast_list:
        return 0
    return sum(len(resolver_query_items_for_probe_tcp(options, anycast=a)) for a in anycast_list)


def _dig_transport_flags(anycast: str) -> list[str]:
    """Prefer IPv4 or IPv6 transport to match the anycast address family."""
    return ["-6"] if ":" in anycast else ["-4"]


_SHORT_SUFFIX = re.compile(r"\s+\+short\s*$", re.IGNORECASE)
_RE_VC_FLAG = re.compile(r"\+vc\b", re.IGNORECASE)

# For TCP (+vc) queries, dig may use 3 internal connection attempts × system TCP-SYN
# timeout each, producing 30+ second hangs when a server silently drops SYN packets.
# Setting +time=8 +tries=1 caps each query at 8 s with no internal retries;
# Python-level retry logic handles SERVFAIL retries independently.
_DIG_TCP_TIMEOUT_S = 8


def _split_short_suffix(query_token: str) -> tuple[str, bool]:
    """Return ``(name_or_x_spec, want_short)`` after stripping a trailing `` +short``."""
    t = query_token.strip()
    if not t:
        return "", False
    if _SHORT_SUFFIX.search(t):
        return _SHORT_SUFFIX.sub("", t).strip(), True
    return t, False


def _dig_tcp_vc_tail(want_short: bool) -> list[str]:
    if want_short:
        return ["+short", "+stats"]
    return []


def dig_argv_tcp_vc(anycast: str, query_token: str) -> list[str]:
    """Build ``dig -4|-6 @<anycast> …`` argv.  *query_token* is a forward name or ``-x …`` reverse spec.

    TCP (``+vc``) is **not** auto-appended; include it in the query token when needed.
    A trailing `` +short`` on the token is split into a separate dig flag (not part of the name).

    When the query token contains ``+vc``, ``+time=N +tries=1`` flags are injected to enforce
    a hard timeout and disable dig's internal retries (Python handles retries).
    """
    fam = _dig_transport_flags(anycast)
    t, want_short = _split_short_suffix(query_token)
    tail = _dig_tcp_vc_tail(want_short)
    tcp_flags = [f"+time={_DIG_TCP_TIMEOUT_S}", "+tries=1"] if _RE_VC_FLAG.search(query_token) else []
    if not t:
        return ["dig", *fam, f"@{anycast}", ".", *tcp_flags, *tail]
    low = t.lower()
    if low.startswith("-x"):
        parts = shlex.split(t)
        if len(parts) >= 2 and parts[0].lower() == "-x":
            ip = parts[1]
            return ["dig", *fam, f"@{anycast}", "-x", ip, *tcp_flags, *tail]
        p0 = parts[0]
        if p0.lower().startswith("-x") and len(p0) > 2:
            ip = p0[2:]
            return ["dig", *fam, f"@{anycast}", "-x", ip, *tcp_flags, *tail]
    return ["dig", *fam, f"@{anycast}", *shlex.split(t), *tcp_flags, *tail]


def count_resolver_queries(options: dict[str, Any]) -> int:
    return len(resolver_query_items(options))


def is_dig_servfail(stdout: str) -> bool:
    """Return True when dig output contains a SERVFAIL header status.

    SERVFAIL on the first query against a cold recursive resolver is transient:
    the server is in the middle of its first recursive lookup and returns SERVFAIL
    instead of waiting.  A retry after 2–3 s almost always succeeds once the
    recursion has completed and the answer is cached.
    """
    return "status: servfail" in (stdout or "").lower()


def is_dig_timeout(stdout: str, stderr: str = "") -> bool:
    """Return True when dig output indicates a connection/query timeout.

    TCP-mode dig with ``+vc`` produces ``connection timed out; no servers could be
    reached`` when the target is temporarily unreachable or the TCP handshake times
    out.  These are transient network conditions worth retrying once.
    """
    combined = (stdout or "") + (stderr or "")
    low = combined.lower()
    return "connection timed out" in low or "no servers could be reached" in low or "timed out" in low


def dig_tcp_vc_success(stdout: str, stderr: str, returncode: int, query_token: str) -> bool:
    """Whether a ``dig`` run should count as success for probe reporting.

    Full dig output usually includes ``status: NOERROR`` in the HEADER. With ``+short``,
    dig prints only RDATA lines and omits HEADER, so a successful answer must not require
    the literal substring ``NOERROR`` in *stdout*.

    Remote stderr may contain benign NSS noise (e.g. ``id: cannot find name for group ID``);
    that is stripped before checks. If the remote exit code is non-zero but the merged
    output still shows a successful query (``NOERROR`` or non-empty ``+short`` answer), we
    treat it as success (some jump hosts mis-report exit status when only session noise is present).
    """
    out = stdout or ""
    err_clean = strip_ssh_session_stderr_noise(stderr)
    combined = out + err_clean
    cu = combined.upper()
    qt = query_token.lower()

    if returncode != 0:
        if "NOERROR" in cu:
            return True
        if "+short" in qt and out.strip():
            return True
        return False
    if "NOERROR" in cu:
        return True
    if "+short" in qt:
        # +short omits HEADER: exit 0 with empty stdout is normal for NXDOMAIN / NODATA.
        return True
    return False
