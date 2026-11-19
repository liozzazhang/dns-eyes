"""Guards for the vendored frontend assets.

The Portal must not depend on public CDNs: deployment targets cannot always
reach them, and the production reverse proxy sends a Content-Security-Policy
that blocks third-party script/style/font origins.  A missing asset does not
fail loudly — the page renders unstyled with empty tables — so these checks
exist to catch a reintroduced CDN reference or a broken vendor path in CI.
"""

from __future__ import annotations

import functools
import json
import math
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dns_eyes.api.app import create_app
from dns_eyes.config.loader import DnsEyesConfig
from dns_eyes.store.sqlite import SQLiteStore

_PORTAL = Path(__file__).resolve().parents[1] / "dns_eyes" / "portal"
_STATIC = _PORTAL / "static"
_TEMPLATES = _PORTAL / "templates"
_WORLD_MAP = _STATIC / "js" / "world_map.js"
_BASEMAP = _STATIC / "vendor" / "natural-earth"

#: How far off the 1:50m coastline a DC may sit: Hong Kong's airport island is
#: reclaimed land that this coastline does not have.
_COAST_TOLERANCE_KM = 3.0


def _template_files() -> list[Path]:
    return sorted(_TEMPLATES.rglob("*.html"))


def _static_refs(text: str) -> list[str]:
    return re.findall(r'(?:src|href)="(/portal/static/[^"]+)"', text)


@pytest.fixture()
def client(tmp_path) -> TestClient:
    cfg = DnsEyesConfig.model_validate(
        {
            "store": {"backend": "sqlite", "sqlite": {"path": str(tmp_path / "assets.db")}},
            "portal": {"enabled": True, "secret_key": "test-secret-key-for-unit-tests-only"},
        }
    )
    store = SQLiteStore(cfg.store.sqlite.path)
    app = create_app(config=cfg, store_override=store)
    with TestClient(app) as c:
        yield c
    store.close()


def test_templates_reference_no_external_asset_origins() -> None:
    offenders = [
        f"{path.name}: {ref}"
        for path in _template_files()
        for ref in re.findall(r'(?:src|href)="(https?://[^"]+)"', path.read_text(encoding="utf-8"))
    ]
    assert not offenders, "templates must load assets from /portal/static/vendor/, not a CDN: " + ", ".join(offenders)


def test_the_portal_scripts_load_nothing_from_outside() -> None:
    # A link the user can follow is fine; a URL the page fetches by itself is
    # what an external tile service or CDN looks like.
    offenders = []
    for path in sorted((_STATIC / "js").glob("*.js")):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"https?://[^\s\"'`]+", text):
            if text[max(0, match.start() - 6) : match.start()] not in ('href="', "href='"):
                offenders.append(f"{path.name}: {match.group()}")
    assert not offenders, "portal scripts must not fetch from other origins: " + ", ".join(offenders)


def test_every_static_reference_exists_on_disk() -> None:
    missing = [
        f"{path.name}: {ref}"
        for path in _template_files()
        for ref in _static_refs(path.read_text(encoding="utf-8"))
        if not (_STATIC / ref.split("?", 1)[0].removeprefix("/portal/static/")).is_file()
    ]
    assert not missing, "referenced static files are absent: " + ", ".join(missing)


def test_vendored_assets_are_served(client: TestClient) -> None:
    refs = {ref for path in _template_files() for ref in _static_refs(path.read_text(encoding="utf-8"))}
    vendored = sorted(r for r in refs if r.startswith("/portal/static/vendor/"))
    assert vendored, "no vendored assets referenced — did the templates revert to CDN URLs?"
    for ref in vendored:
        resp = client.get(ref)
        assert resp.status_code == 200, f"{ref} -> {resp.status_code}"
        assert resp.content, f"{ref} served empty"


def test_font_css_points_at_local_woff2_files() -> None:
    css_path = _STATIC / "vendor" / "fonts" / "fonts.css"
    css = css_path.read_text(encoding="utf-8")
    assert "fonts.gstatic.com" not in css, "fonts.css still references Google's CDN"
    refs = re.findall(r"url\(([^)]+)\)", css)
    assert refs, "fonts.css declares no font files"
    assert not [r for r in refs if not (css_path.parent / r).is_file()]


def test_leaflet_css_images_are_vendored() -> None:
    # Leaflet resolves its icons as relative images/... paths, so the directory
    # layout next to leaflet.css has to be preserved when re-vendoring.
    leaflet = _STATIC / "vendor" / "leaflet"
    refs = re.findall(r"url\((images/[^)]+)\)", (leaflet / "leaflet.css").read_text(encoding="utf-8"))
    assert refs, "leaflet.css declares no image references"
    assert not [r for r in refs if not (leaflet / r).is_file()]


# ── World map basemap (static/vendor/natural-earth/, see scripts/vendor_basemap.py) ──


def _basemap_files() -> list[str]:
    return re.findall(r'file:\s*"([^"]+)"', _WORLD_MAP.read_text(encoding="utf-8"))


def _basemap(name: str) -> dict:
    return json.loads((_BASEMAP / name).read_text(encoding="utf-8"))


def _polygons(doc: dict, layer: str) -> list[list[list[tuple[float, float]]]]:
    """A layer's polygons, every ring decoded the way world_map.js decodes it."""
    polygons = []
    for polygon in doc[layer]:
        rings = []
        for ring in polygon:
            lon = lat = 0
            points = []
            for i in range(0, len(ring), 2):
                lon += ring[i]
                lat += ring[i + 1]
                points.append((lon / doc["scale"], lat / doc["scale"]))
            rings.append(points)
        polygons.append(rings)
    return polygons


def _inside(ring: list[tuple[float, float]], lat: float, lon: float) -> bool:
    inside = False
    for (x1, y1), (x2, y2) in zip(ring, ring[1:] + ring[:1]):
        if (y1 > lat) != (y2 > lat) and lon < x1 + (lat - y1) * (x2 - x1) / (y2 - y1):
            inside = not inside
    return inside


def _covers(polygons: list, lat: float, lon: float) -> bool:
    # Even-odd per polygon, as the canvas fills it: a hole takes back its outline.
    return any(sum(_inside(ring, lat, lon) for ring in rings) % 2 for rings in polygons)


@functools.cache
def _layers(name: str) -> tuple[list, list]:
    doc = _basemap(name)
    return _polygons(doc, "land"), _polygons(doc, "lakes")


def _drawn_as_land(name: str, lat: float, lon: float) -> bool:
    land, lakes = _layers(name)
    return _covers(land, lat, lon) and not _covers(lakes, lat, lon)


def _shore_km(name: str, lat: float, lon: float) -> float:
    k = math.cos(math.radians(lat))
    best = math.inf
    land, lakes = _layers(name)
    for rings in land + lakes:
        for ring in rings:
            for (x1, y1), (x2, y2) in zip(ring, ring[1:] + ring[:1]):
                ax, ay, dx, dy = (x1 - lon) * k, y1 - lat, (x2 - x1) * k, y2 - y1
                t = max(0.0, min(1.0, -(ax * dx + ay * dy) / (dx * dx + dy * dy))) if dx or dy else 0.0
                best = min(best, math.hypot(ax + t * dx, ay + t * dy) * 111.32)
    return best


def test_the_world_map_draws_basemap_files_that_are_served(client: TestClient) -> None:
    files = _basemap_files()
    assert files, "world_map.js names no basemap files"
    for name in files:
        resp = client.get(f"/portal/static/vendor/natural-earth/{name}")
        assert resp.status_code == 200, f"{name} -> {resp.status_code}"
        doc = resp.json()
        assert doc["scale"] == 100, name
        for layer in ("land", "lakes"):
            assert doc[layer], f"{name}: no {layer}"
            for polygon in doc[layer]:
                assert polygon, f"{name}: a {layer} polygon without rings"
                for ring in polygon:
                    assert len(ring) >= 6 and len(ring) % 2 == 0, f"{name}: a {layer} ring of {len(ring)} numbers"
                    assert all(type(n) is int for n in ring), f"{name}: a {layer} ring with non-integers"
            for rings in _polygons(doc, layer):
                for ring in rings:
                    assert all(-180 <= lon <= 180 and -90 <= lat <= 90 for lon, lat in ring), name


@pytest.mark.parametrize("name", _basemap_files())
def test_the_basemap_draws_land_and_water_where_they_are(name: str) -> None:
    land = {
        "Sahara": (23.0, 12.0),
        "Amazonia": (-8.0, -60.0),
        "Great Plains": (39.0, -100.0),
        "Siberia": (62.0, 100.0),
        "Outback": (-25.0, 134.0),
        "Bohemia": (49.8, 15.5),
    }
    water = {
        "North Atlantic": (35.0, -40.0),
        "Pacific": (0.0, -150.0),
        "Indian Ocean": (-20.0, 80.0),
        "Caspian Sea": (42.0, 50.5),
        "Lake Superior": (47.7, -87.5),
        "Lake Michigan": (44.0, -87.0),
        "Lake Victoria": (-1.0, 33.0),
        "Lake Baikal": (53.5, 108.2),
    }
    assert [place for place, (lat, lon) in land.items() if not _drawn_as_land(name, lat, lon)] == []
    assert [place for place, (lat, lon) in water.items() if _drawn_as_land(name, lat, lon)] == []


def test_every_dc_of_the_map_sits_on_the_detailed_basemap() -> None:
    coordinates = re.findall(
        r"(\w+):\s*\{\s*lat:\s*(-?[\d.]+),\s*lon:\s*(-?[\d.]+)",
        (_STATIC / "js" / "dc_coordinates.js").read_text(encoding="utf-8"),
    )
    assert len(coordinates) > 20, "dc_coordinates.js no longer parses"
    detailed = _basemap_files()[-1]
    offshore = {
        code: round(_shore_km(detailed, float(lat), float(lon)), 1)
        for code, lat, lon in coordinates
        if not _drawn_as_land(detailed, float(lat), float(lon))
    }
    assert all(km <= _COAST_TOLERANCE_KM for km in offshore.values()), offshore
