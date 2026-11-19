"""Heuristics for NIOS CLI success vs error text (used by infoblox_* features)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


def nios_show_status_ok(stdout: str) -> bool:
    """Expect ``show status`` to include grid/HA/hostname/master lines (case-insensitive)."""
    if not (stdout or "").strip():
        return False
    ol = stdout.lower()
    return (
        "grid status" in ol and "ha status" in ol and ("hostname:" in ol or "hostname " in ol) and "grid master" in ol
    )


_BGP_FAILURE_MARKERS = (
    "bgpd process is not running",
    "bgp process is not running",
    "can not show related bgp",
    "cannot show related bgp",
    "cannot show related bgp information",
)


def nios_bgp_output_failed(stdout: str) -> bool:
    """True when BGP output indicates the daemon is down or BGP data cannot be shown."""
    if not (stdout or "").strip():
        return False
    tl = stdout.lower()
    return any(m in tl for m in _BGP_FAILURE_MARKERS)


def nios_bgp_show_table_ok(stdout: str) -> bool:
    """``show bgp`` / full table: expect RIB-style lines (after failure check)."""
    if nios_bgp_output_failed(stdout):
        return False
    ol = stdout.lower()
    return (
        "bgp table version" in ol
        or ("network" in ol and "next hop" in ol)
        or "total number of prefixes" in ol
        or ("status codes" in ol and "network" in ol)
    )


def nios_bgp_summary_ok(stdout: str) -> bool:
    """``show bgp summary``: neighbor/summary style (after failure check)."""
    if nios_bgp_output_failed(stdout):
        return False
    ol = stdout.lower()
    return (
        "neighbor" in ol
        or "summary" in ol
        or "bgp router identifier" in ol
        or "router id" in ol
        or "local as" in ol
        or "prefix" in ol
        or "idle" in ol
        or "established" in ol
    )


def nios_ipv6_bgp_ok(stdout: str) -> bool:
    """``show ipv6_bgp``: IPv6 RIB or table markers (after failure check)."""
    if nios_bgp_output_failed(stdout):
        return False
    ol = stdout.lower()
    return (
        "::" in stdout
        or "ipv6" in ol
        or ("network" in ol and ("next hop" in ol or "::" in stdout))
        or "bgp table version" in ol
    )


import re as _re


def nios_ping_parse(stdout: str) -> tuple[int | None, int | None, float | None]:
    """Parse NIOS ``ping`` output.

    Returns ``(transmitted, received, avg_ms)`` where any field is ``None``
    when the statistics line is absent from the output.

    Example output lines::

        3 packets transmitted, 3 packets received, 0% packet loss
        round-trip min/avg/max/stddev = 1.234/5.678/9.012/0.345 ms
    """
    tx: int | None = None
    rx: int | None = None
    avg: float | None = None

    stats = _re.search(
        r"(\d+)\s+packets?\s+transmitted,\s*(\d+)\s+packets?\s+received",
        stdout,
        _re.IGNORECASE,
    )
    if stats:
        tx = int(stats.group(1))
        rx = int(stats.group(2))

    rtt = _re.search(
        r"min/avg/max[^=]+=\s*[\d.]+/([\d.]+)/[\d.]+",
        stdout,
        _re.IGNORECASE,
    )
    if rtt:
        try:
            avg = float(rtt.group(1))
        except ValueError:
            pass

    return tx, rx, avg


def nios_ping_ok(stdout: str) -> bool:
    """Return True when at least one ping reply was received (internet reachable).

    Note: the simple string check for "0% packet loss" would be a substring of
    "100% packet loss", so we use a word-boundary regex for that fallback.
    """
    tx, rx, _ = nios_ping_parse(stdout)
    if rx is not None and rx > 0:
        return True
    # Fallback: explicit zero-loss marker — requires a word boundary before "0%"
    # to avoid matching "100% packet loss" which also contains "0% packet loss".
    return bool(_re.search(r"(?<![0-9])0%\s+packet\s+loss", stdout or "", _re.IGNORECASE))


_BFD_FAILURE_MARKERS = (
    "bfd process is not running",
    "can not show related bfd",
    "cannot show related bfd",
)


def nios_bfd_output_failed(stdout: str) -> bool:
    """True when BFD cannot be shown or daemon down."""
    if not (stdout or "").strip():
        return False
    tl = stdout.lower()
    return any(m in tl for m in _BFD_FAILURE_MARKERS)


def nios_show_bfd_ok(stdout: str) -> bool:
    """``show bfd``: table must be present AND **every** session State must be ``Up``.

    Previous behaviour (≥1 session Up) was too lenient — any ``Down`` session
    must be treated as a failure.
    """
    states = nios_bfd_session_states(stdout)
    if states is None:
        return False
    # Must have at least one session and ALL must be Up.
    return bool(states) and all(s == "Up" for s in states)


def nios_bfd_session_states(stdout: str) -> list[str] | None:
    """Parse ``show bfd`` output and return the list of per-session State values.

    Returns ``None`` when the BFD table cannot be parsed (daemon down, empty
    output, unrecognised format).  Returns an empty list when the table header
    is present but has no data rows.
    """
    if not (stdout or "").strip():
        return None
    if nios_bfd_output_failed(stdout):
        return None

    lines = [ln.rstrip() for ln in stdout.splitlines()]

    # Locate the header line – it contains OutAddr/NeighAddr or State+HoldDown.
    header_idx = -1
    state_col_idx = -1
    for i, line in enumerate(lines):
        ll = line.lower()
        compact_l = ll.replace(" ", "")
        is_header = (
            "outaddr" in compact_l
            or "neighaddr" in compact_l
            or ("state" in ll and ("holdown" in ll or "holddown" in ll or "int" in ll))
        )
        if is_header:
            header_idx = i
            parts = line.split()
            for j, p in enumerate(parts):
                if p.lower() == "state":
                    state_col_idx = j
                    break
            break

    if header_idx == -1 or state_col_idx == -1:
        # Fallback: no recognisable table – can't determine states.
        return None

    # Collect data rows (non-empty, non-separator lines after the header).
    states: list[str] = []
    for line in lines[header_idx + 1 :]:
        s = line.strip()
        if not s or all(c in "-= " for c in s):
            continue
        parts = s.split()
        if len(parts) > state_col_idx:
            states.append(parts[state_col_idx])

    return states


_TERMINAL_CONTROL = _re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]")
_KEY_SECRET = _re.compile(r'(\bsecret\s+)(?:"[^"\n]*"?|[^\s;]+)', _re.IGNORECASE)


def mask_named_conf_secrets(text: str) -> str:
    """*text* with the value of every TSIG ``secret`` masked, cut-off ones included."""
    return _KEY_SECRET.sub(r'\1"***"', text or "")


@dataclass(frozen=True)
class NamedConf:
    """The statements of a named.conf, each with the headers of the blocks it sits in."""

    statements: tuple[tuple[tuple[str, ...], str], ...]
    #: Every block closed and the ``options`` block among them: nothing was cut off.
    complete: bool

    def values(self, keyword: str) -> list[tuple[str, str]]:
        """``(block, value)`` of each *keyword* statement directly inside a top-level block.

        ``recursion yes;`` in ``view "recursive" { ... };`` reads
        ``('view "recursive"', 'yes')``; a statement of a zone in that view is
        the zone's, not the view's.
        """
        found: list[tuple[str, str]] = []
        for blocks, statement in self.statements:
            word, _, rest = statement.partition(" ")
            if len(blocks) == 1 and word == keyword:
                found.append((blocks[0], rest))
        return found


def parse_named_conf(text: str, *, drop: Iterable[str] = ()) -> NamedConf:
    """The named.conf ``show config dns`` printed in *text*.

    Terminal control sequences go first, then lines equal to one of *drop* (an
    echoed command).  Comments go, quoted strings stay whole and whitespace
    collapses, so ``recursion   yes ;`` reads ``recursion yes``.
    """
    skip = {line.strip() for line in drop}
    body = "\n".join(line for line in _TERMINAL_CONTROL.sub("", text or "").splitlines() if line.strip() not in skip)
    statements: list[tuple[tuple[str, ...], str]] = []
    stack: list[str] = []
    closed: set[str] = set()
    buf: list[str] = []
    broken = False

    def take() -> str:
        joined = " ".join("".join(buf).split())
        buf.clear()
        return joined

    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        if ch == '"':
            end = i + 1
            while end < n and body[end] != '"':
                end += 2 if body[end] == "\\" else 1
            if end >= n:
                broken = True
                break
            buf.append(body[i : end + 1])
            i = end + 1
            continue
        if ch == "#" or body.startswith("//", i):
            end = body.find("\n", i)
            i = n if end < 0 else end
            continue
        if body.startswith("/*", i):
            end = body.find("*/", i + 2)
            if end < 0:
                broken = True
                break
            i = end + 2
            continue
        if ch == "{":
            stack.append(take())
        elif ch == "}":
            statement = take()
            if not stack:
                broken = True
                break
            if statement:
                statements.append((tuple(stack), statement))
            header = stack.pop()
            if not stack:
                closed.add(header)
        elif ch == ";":
            statement = take()
            if statement:
                statements.append((tuple(stack), statement))
        else:
            buf.append(ch)
        i += 1
    return NamedConf(tuple(statements), complete=not broken and not stack and "options" in closed)
