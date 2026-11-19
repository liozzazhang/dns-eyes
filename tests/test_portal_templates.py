"""Guards for the Alpine components in the portal templates."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

_TEMPLATES = Path(__file__).resolve().parents[1] / "dns_eyes" / "portal" / "templates"


class _AlpineTemplates(HTMLParser):
    """Collects the <template x-if/x-for> elements with no element inside."""

    def __init__(self) -> None:
        super().__init__()
        self._open: list[list] = []  # [line, directive or None, has an element]
        self.empty: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._open:
            self._open[-1][2] = True
        if tag == "template":
            directive = next((f'{name}="{value}"' for name, value in attrs if name in ("x-if", "x-for")), None)
            self._open.append([self.getpos()[0], directive, False])

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._open:
            self._open[-1][2] = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "template" and self._open:
            line, directive, has_element = self._open.pop()
            if directive and not has_element:
                self.empty.append(f"line {line}: <template {directive}>")


def test_no_component_is_initialised_twice() -> None:
    # Alpine 3 calls a component's init() itself; calling it from x-init as
    # well runs it twice: every load twice, a second poller, a second map.
    offenders = [
        f"{path.name}: x-init={quoted}"
        for path in sorted(_TEMPLATES.rglob("*.html"))
        for quoted in re.findall(r"""x-init\s*=\s*("[^"]*"|'[^']*')""", path.read_text(encoding="utf-8"))
        if re.search(r"(?<![\w$.])init\s*\(", quoted)
    ]
    assert not offenders, "x-init must not call init(): " + ", ".join(offenders)


def test_every_alpine_template_has_an_element_to_render() -> None:
    # x-if and x-for render the template's first element; a template holding
    # only text makes Alpine throw, and nothing is shown.
    offenders = []
    for path in sorted(_TEMPLATES.rglob("*.html")):
        parser = _AlpineTemplates()
        parser.feed(path.read_text(encoding="utf-8"))
        parser.close()
        offenders += [f"{path.name} {where}" for where in parser.empty]
    assert not offenders, "wrap the text in an element: " + ", ".join(offenders)
