"""Human-readable verification report on stdout (structured, colored, truncated)."""

from __future__ import annotations

import re
import sys
from typing import Any, TextIO

from dns_eyes.utils.term_out import color_enabled, dim, fail_badge, ok_badge, status_word


def _short_hostname(host: str, max_len: int = 28) -> str:
    h = (host or "").strip()
    if len(h) <= max_len:
        return h
    left = max_len // 2 - 1
    right = max_len - left - 3
    return f"{h[:left]}...{h[-right:]}" if right > 0 else h[:max_len]


def _subcheck_display_name(name: str) -> str:
    """Shorten subcheck labels for terminal (full text remains in JSON/HTML)."""
    s = (name or "").strip()
    if len(s) <= 90:
        return s
    return s[:87] + "..."


def print_verify_summary(
    report: dict[str, Any],
    *,
    stream: TextIO | None = None,
    max_sub_detail: int = 160,
) -> None:
    """Print post-run summary: sections by DC -> role -> feature; subchecks one line each (truncated detail)."""
    out = stream or sys.stdout
    tty = color_enabled(out)
    overall = str(report.get("status", "?"))
    ow = status_word(overall, stream=out)

    sep = "=" * 56
    if tty:
        print(f"\n\033[1m{sep}\033[0m", file=out)
        print(f"\033[1mVERIFICATION\033[0m  ·  OVERALL: {ow}", file=out)
        print(f"\033[1m{sep}\033[0m\n", file=out)
    else:
        print(f"\n{sep}", file=out)
        print(f"VERIFICATION  ·  OVERALL: {overall.upper()}", file=out)
        print(f"{sep}\n", file=out)

    for dc_id, dc_body in (report.get("dcs") or {}).items():
        dst = str(dc_body.get("status", "?"))
        dw = status_word(dst, stream=out)
        if tty:
            print(f"\033[36m> DC {dc_id}\033[0m  {dw}", file=out)
        else:
            print(f"> DC {dc_id}  {dst.upper()}", file=out)

        if "error" in dc_body:
            print(f"  {fail_badge(out)} {dc_body['error']}", file=out)
            continue

        for role, rbody in (dc_body.get("roles") or {}).items():
            rst = str(rbody.get("status", "?"))
            rw = status_word(rst, stream=out)
            if tty:
                print(f"  \033[1m[{role}]\033[0m  {rw}", file=out)
            else:
                print(f"  [{role}]  {rst.upper()}", file=out)

            if "error" in rbody:
                print(f"    {fail_badge(out)} {rbody['error']}", file=out)
                continue

            for fid, feat in (rbody.get("features") or {}).items():
                fs = str(feat.get("status", "?"))
                fw = status_word(fs, stream=out)
                msg = str(feat.get("message", "")).strip()
                line = str(fid)
                if msg:
                    line += f"  ·  {msg[:100]}{'...' if len(msg) > 100 else ''}"
                print(f"    {fw}  {line}", file=out)

                subs = feat.get("subchecks") or []
                if not subs:
                    continue

                by_probe: dict[str, list[dict[str, Any]]] = {}
                order: list[str] = []
                for sub in subs:
                    name = str(sub.get("name", ""))
                    m = re.match(r"^(\S+)", name)
                    probe_key = m.group(1) if m else "_other"
                    if probe_key not in by_probe:
                        order.append(probe_key)
                        by_probe[probe_key] = []
                    by_probe[probe_key].append(sub)

                if len(order) > 1:
                    for pk in order:
                        group = by_probe[pk]
                        label = _short_hostname(pk) if pk != "_other" else "checks"
                        if tty:
                            print(f"      {dim(f'-- {label} --', out)}", file=out)
                        else:
                            print(f"      -- {label} --", file=out)
                        _print_subcheck_lines(group, out, max_sub_detail)
                else:
                    _print_subcheck_lines(subs, out, max_sub_detail)

        print(file=out)


def _print_subcheck_lines(
    subs: list[dict[str, Any]],
    out: TextIO,
    max_sub_detail: int,
) -> None:
    for sub in subs:
        st = str(sub.get("status", "?"))
        badge = ok_badge(out) if st == "success" else fail_badge(out) if st == "failure" else st[:4]
        name = _subcheck_display_name(str(sub.get("name", "")))
        detail = str(sub.get("detail", "")).strip()
        detail = " ".join(detail.split()) if detail else ""
        if len(detail) > max_sub_detail:
            detail = detail[: max_sub_detail - 1] + "..."
        extra = f"  {dim(detail, out)}" if detail else ""
        print(f"      {badge}  {name}{extra}", file=out)


def print_progress_hint(stream: TextIO | None = None) -> None:
    """One-line hint: where to find full output (multi-probe runs)."""
    out = stream or sys.stdout
    print(
        dim(
            "Full dig/SSH output: report JSON or HTML · Live SSH: -v · Long progress: VERIFICATION_PROGRESS_VERBOSE=1",
            out,
        ),
        file=out,
        flush=True,
    )
