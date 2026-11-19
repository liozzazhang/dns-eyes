"""Truncate stored subcheck / message text for reports (configurable ``detail_max_chars``)."""


def clip_detail(text: str | None, max_chars: int) -> str:
    """Return *text* truncated to *max_chars* codepoints. *max_chars* ``<= 0`` means no limit."""
    s = text or ""
    if max_chars <= 0:
        return s
    return s if len(s) <= max_chars else s[:max_chars]
