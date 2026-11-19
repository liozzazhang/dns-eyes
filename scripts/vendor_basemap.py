#!/usr/bin/env python3
"""Rebuild the Global Insights basemap from Natural Earth (public domain).

static/js/world_map.js draws land and lakes itself from the files written
here, so the map needs no tile service, no API key and no external origin.

Writes dns_eyes/portal/static/vendor/natural-earth/world-{110m,50m}.json:

    {"source": "...", "scale": 100, "land": [polygon, ...], "lakes": [polygon, ...]}

A polygon is a list of rings, the first one its outline and the rest its holes.
A ring is a flat list of integers in 1/scale degrees: the first vertex as
longitude, latitude, then every following vertex as its difference from the
one before.  Rings are closed implicitly.

Run it from scripts/vendor_assets.sh, or on its own; with --from DIR it reads
the GeoJSON layers from DIR instead of downloading them.  Either way every
layer must match the SHA-256 pinned below.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from pathlib import Path

VERSION = "v5.1.2"
URL = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/{version}/geojson/{name}.geojson"

#: SHA-256 of each layer at VERSION.  Bump VERSION and these together.
LAYERS = {
    "ne_110m_land": "9e0729ee253ca7d7a5c4ae9395fb1902264c5377c52e224d13dd85010e2835d9",
    "ne_110m_lakes": "eb02ecc86c82004fccbf979058bfabbbd6c2d07968c7844d38eb1c9152d2ffc9",
    "ne_50m_land": "e874b27a51d146452be360cafb3cc50c86001074a67d534113e6534682f9826b",
    "ne_50m_lakes": "d350b75978b26fe839b797c2c529b2fb8f47fb3983c03f4964e36d5df9378a52",
}

#: Output file -> (land layer, lakes layer).
OUTPUTS = {
    "world-110m.json": ("ne_110m_land", "ne_110m_lakes"),
    "world-50m.json": ("ne_50m_land", "ne_50m_lakes"),
}

SCALE = 100

OUT_DIR = Path(__file__).resolve().parents[1] / "dns_eyes" / "portal" / "static" / "vendor" / "natural-earth"


def _read(name: str, source_dir: Path | None) -> bytes:
    if source_dir is not None:
        data = (source_dir / f"{name}.geojson").read_bytes()
    else:
        with urllib.request.urlopen(URL.format(version=VERSION, name=name), timeout=60) as resp:
            data = resp.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != LAYERS[name]:
        raise SystemExit(f"{name}: SHA-256 {digest} is not the one pinned for {VERSION}")
    return data


def _polygons(geojson: bytes) -> list[list[list[list[float]]]]:
    polygons = []
    for feature in json.loads(geojson)["features"]:
        geometry = feature["geometry"]
        if geometry["type"] == "Polygon":
            polygons.append(geometry["coordinates"])
        elif geometry["type"] == "MultiPolygon":
            polygons.extend(geometry["coordinates"])
        else:
            raise SystemExit(f"unexpected geometry type {geometry['type']}")
    return polygons


def encode_ring(coordinates: list[list[float]]) -> list[int] | None:
    """One ring in the output form, or None when rounding leaves nothing to fill."""
    points: list[tuple[int, int]] = []
    for lon, lat, *_ in coordinates:
        if not (-180 <= lon <= 180 and -90 <= lat <= 90):
            raise SystemExit(f"coordinate out of range: {lon}, {lat}")
        point = (round(lon * SCALE), round(lat * SCALE))
        if not points or point != points[-1]:
            points.append(point)
    if len(points) > 1 and points[0] == points[-1]:
        points.pop()
    if len(set(points)) < 3:
        return None
    flat = list(points[0])
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        flat += (x1 - x0, y1 - y0)
    return flat


def encode_layer(geojson: bytes) -> list[list[list[int]]]:
    layer = []
    for outline, *holes in _polygons(geojson):
        ring = encode_ring(outline)
        if ring is None:
            continue
        layer.append([ring, *(hole for hole in map(encode_ring, holes) if hole is not None)])
    return layer


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--from", dest="source_dir", type=Path, help="read <layer>.geojson from this directory")
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for filename, (land, lakes) in OUTPUTS.items():
        doc = {
            "source": f"Natural Earth {VERSION}: {land}, {lakes} (public domain)",
            "scale": SCALE,
            "land": encode_layer(_read(land, args.source_dir)),
            "lakes": encode_layer(_read(lakes, args.source_dir)),
        }
        path = OUT_DIR / filename
        path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
        print(f"  natural-earth/{filename:<44} {path.stat().st_size:>8} bytes")


if __name__ == "__main__":
    main()
