# Vendored frontend assets

Third-party JS/CSS/fonts and map data used by the Portal, committed to the repo
instead of loaded from a CDN. `COPY dns_eyes/ dns_eyes/` in the Dockerfile picks them up,
so no build step or network access is involved at image build or runtime.

Why vendored:

- Deployment targets cannot always reach `unpkg.com` / `cdn.jsdelivr.net` /
  `fonts.googleapis.com`, and a page that half-loads renders unstyled with
  empty tables rather than failing visibly.
- The reverse proxy in front of production sends a strict
  Content-Security-Policy; third-party `script-src`/`style-src`/`font-src`
  origins are blocked outright.

| Path                      | Package                                   | Version | License       |
| ------------------------- | ----------------------------------------- | ------- | ------------- |
| `alpine/`                 | alpinejs                                  | 3.14.8  | MIT           |
| `htmx/`                   | htmx.org                                  | 2.0.4   | BSD-2-Clause  |
| `js-yaml/`                | js-yaml                                   | 4.1.0   | MIT           |
| `leaflet/`                | leaflet                                   | 1.9.4   | BSD-2-Clause  |
| `leaflet-markercluster/`  | leaflet.markercluster                     | 1.5.3   | MIT           |
| `fonts/`                  | Inter, JetBrains Mono                     | —       | OFL-1.1       |
| `natural-earth/`          | Natural Earth land + lakes, 1:110m, 1:50m | 5.1.2   | Public domain |

## Updating

Bump the version constants in `scripts/vendor_assets.sh`, then:

```bash
./scripts/vendor_assets.sh
git status dns_eyes/portal/static/vendor/
```

Do not edit these files by hand — `fonts/fonts.css` in particular is generated,
with every `fonts.gstatic.com` URL rewritten to a sibling `.woff2` file.

`leaflet/images/` must stay next to `leaflet/leaflet.css`: both the stylesheet
and `leaflet.js` build those icon URLs as relative `images/...` paths.

## World map basemap

`natural-earth/world-110m.json` and `world-50m.json` are built by
`scripts/vendor_basemap.py` (which `vendor_assets.sh` runs) from Natural
Earth's land and lake layers, pinned by version and SHA-256. Coordinates are
rounded to 0.01° and delta-encoded; the format is described at the top of that
script. `static/js/world_map.js` draws them onto canvas tiles itself — the
1:110m file up to zoom 3, the 1:50m one from zoom 4, fetched only then — so the
Global Insights map loads nothing from outside the portal.

No tile service, on purpose: it would be an external origin for the CSP to
allow, and CARTO's, which the map used until October 2026, now wants an API key
in every tile URL and serves an "API KEY REQUIRED" watermark without one.

The 1:50m coastline is the limit of detail: zoomed all the way in, reclaimed
land such as Hong Kong's airport island is not there.
`tests/test_static_assets.py` checks that every DC in `dc_coordinates.js` is on
this land or within 3 km of it.
