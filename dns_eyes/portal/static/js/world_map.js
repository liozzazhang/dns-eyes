/**
 * World map renderer using Leaflet.js over a built-in dark basemap.
 *
 * Layers:
 *   - Basemap (land and lakes from the vendored Natural Earth outlines, drawn
 *     in the browser — no tile service, nothing loaded from outside)
 *   - DC markers (filled circles, health-colored; clusters show healthy %)
 *   - Probe markers (small semi-transparent circles, blue)
 *   - Latency arcs (polyline from probe to DC, color-coded, sci-fi glow)
 *
 * Requires: Leaflet CSS/JS + MarkerCluster loaded before this script.
 */

// The outline files are fetched with this script's own ?v=, so a browser never
// pairs this code with a cached outline file of an older format.
const WORLD_MAP_ASSET_VERSION = (() => {
  try {
    return new URL(document.currentScript.src).searchParams.get("v") || "";
  } catch (_) {
    return "";
  }
})();

/**
 * Land and lakes from static/vendor/natural-earth/ (file format: see
 * scripts/vendor_basemap.py), drawn onto canvas tiles.  As a GridLayer it
 * repeats across the antimeridian and redraws per zoom level like tiles do.
 *
 * Member names stay clear of GridLayer's own (_levels, _tiles, _update, ...),
 * which would otherwise be silently overwritten.
 */
const OutlineBasemap = L.GridLayer.extend({
  initialize(levels, colors, options) {
    L.GridLayer.prototype.initialize.call(this, options);
    this._basemapLevels = levels;
    this._basemapColors = colors;
    this._basemapOutlines = {};
  },

  createTile(coords, done) {
    const tile = document.createElement("canvas");
    const size = this.getTileSize();
    const ratio = window.devicePixelRatio || 1;
    tile.width = size.x * ratio;
    tile.height = size.y * ratio;
    const levels = this._basemapLevels;
    const level = levels.find(l => coords.z <= l.maxZoom) || levels[levels.length - 1];
    this._loadOutlines(level.url).then(
      (outlines) => {
        this._drawOutlines(tile, coords, size, ratio, outlines);
        done(null, tile);
      },
      (err) => done(err, tile),
    );
    return tile;
  },

  _loadOutlines(url) {
    if (!this._basemapOutlines[url]) {
      this._basemapOutlines[url] = fetch(url)
        .then((resp) => {
          if (!resp.ok) throw new Error(`${url}: HTTP ${resp.status}`);
          return resp.json();
        })
        .then((doc) => ({
          land: this._projectOutlines(doc.land, doc.scale),
          lakes: this._projectOutlines(doc.lakes, doc.scale),
        }))
        .catch((err) => {
          delete this._basemapOutlines[url];
          console.warn("World map basemap unavailable:", err);
          throw err;
        });
    }
    return this._basemapOutlines[url];
  },

  // Rings become zoom-0 pixel coordinates (0..256) in the projection Leaflet
  // places the markers with, so land and markers line up at every zoom.
  _projectOutlines(polygons, scale) {
    const crs = L.CRS.EPSG3857;
    return polygons.map((rings) => {
      const box = { minX: Infinity, minY: Infinity, maxX: -Infinity, maxY: -Infinity };
      const projected = rings.map((ring) => {
        const points = new Float64Array(ring.length);
        let lon = 0;
        let lat = 0;
        for (let i = 0; i < ring.length; i += 2) {
          lon += ring[i];
          lat += ring[i + 1];
          const p = crs.latLngToPoint(L.latLng(lat / scale, lon / scale), 0);
          points[i] = p.x;
          points[i + 1] = p.y;
          box.minX = Math.min(box.minX, p.x);
          box.minY = Math.min(box.minY, p.y);
          box.maxX = Math.max(box.maxX, p.x);
          box.maxY = Math.max(box.maxY, p.y);
        }
        return points;
      });
      return { rings: projected, ...box };
    });
  },

  _drawOutlines(tile, coords, size, ratio, outlines) {
    const ctx = tile.getContext("2d");
    const zoom = Math.pow(2, coords.z);
    const left = (coords.x * size.x) / zoom;
    const top = (coords.y * size.y) / zoom;
    const right = left + size.x / zoom;
    const bottom = top + size.y / zoom;
    const k = zoom * ratio;
    const fill = (polygons, color) => {
      ctx.fillStyle = color;
      for (const poly of polygons) {
        if (poly.maxX < left || poly.minX > right || poly.maxY < top || poly.minY > bottom) continue;
        ctx.beginPath();
        for (const ring of poly.rings) {
          ctx.moveTo((ring[0] - left) * k, (ring[1] - top) * k);
          for (let i = 2; i < ring.length; i += 2) {
            ctx.lineTo((ring[i] - left) * k, (ring[i + 1] - top) * k);
          }
          ctx.closePath();
        }
        ctx.fill("evenodd");
      }
    };
    fill(outlines.land, this._basemapColors.land);
    fill(outlines.lakes, this._basemapColors.water);
  },
});

const WorldMap = {
  _map: null,
  _clusterGroup: null,
  _probeLayer: null,
  _arcLayer: null,
  _particleLayer: null,
  _layerControl: null,
  _markerMap: {},
  _probeMarkerMap: {},
  _dynamicCoords: null,
  _probeCoords: null,
  _dcCoordCache: {},
  _lastLatencyData: null,
  _latencyFilter: { excellent: true, normal: true, high: true, critical: true },

  // water / land are --bg-deep / --bg-hover from portal.css.  A zoom level
  // draws from the first file whose maxZoom covers it.
  basemap: {
    water: "#0d1117",
    land: "#21262d",
    levels: [
      { maxZoom: 3, file: "world-110m.json" },
      { maxZoom: Infinity, file: "world-50m.json" },
    ],
  },

  healthColors: {
    healthy:  "#3fb950",
    degraded: "#d29922",
    critical: "#f85149",
    unknown:  "#6e7681",
    disabled: "#30363d",
  },

  latencyBands: {
    excellent: { color: "#00ffc8", glow: "#00ffc8", label: "<50ms",    min: null, max: 50  },
    normal:    { color: "#f0c040", glow: "#f0c040", label: "50-200ms", min: 50,   max: 200 },
    high:      { color: "#ff7b3a", glow: "#ff7b3a", label: "200-500ms",min: 200,  max: 500 },
    critical:  { color: "#ff3860", glow: "#ff3860", label: ">500ms",   min: 500,  max: null },
  },

  _latencyBand(ms) {
    if (ms == null) return null;
    if (ms < 50)  return "excellent";
    if (ms < 200) return "normal";
    if (ms < 500) return "high";
    return "critical";
  },

  _latencyColor(ms) {
    const band = this._latencyBand(ms);
    return band ? this.latencyBands[band].color : "#484f58";
  },

  setLatencyFilter(filter) {
    this._latencyFilter = { ...filter };
    if (this._lastLatencyData) {
      this.updateLatencyArcs(this._lastLatencyData);
    }
  },

  init(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;

    container.style.height = "480px";
    container.style.borderRadius = "8px";
    container.style.overflow = "hidden";
    container.style.background = this.basemap.water;

    this._map = L.map(containerId, {
      center: [20, 10],
      zoom: 2,
      minZoom: 2,
      maxZoom: 8,
      zoomControl: true,
      attributionControl: false,
      worldCopyJump: true,
    });

    const version = encodeURIComponent(WORLD_MAP_ASSET_VERSION);
    new OutlineBasemap(
      this.basemap.levels.map(l => ({
        maxZoom: l.maxZoom,
        url: `/portal/static/vendor/natural-earth/${l.file}?v=${version}`,
      })),
      { water: this.basemap.water, land: this.basemap.land },
    ).addTo(this._map);

    L.control.attribution({ prefix: false, position: "bottomright" })
      .addAttribution('<a href="https://www.naturalearthdata.com/">Natural Earth</a>')
      .addTo(this._map);

    this._clusterGroup = L.markerClusterGroup({
      maxClusterRadius: 35,
      spiderfyOnMaxZoom: true,
      showCoverageOnHover: false,
      zoomToBoundsOnClick: true,
      spiderfyDistanceMultiplier: 1.8,
      iconCreateFunction: (cluster) => this._createClusterIcon(cluster),
    });
    this._map.addLayer(this._clusterGroup);

    this._clusterGroup.on("clustermouseover", (e) => {
      const cluster = e.layer;
      if (cluster._dcTooltip) return;
      const children = cluster.getAllChildMarkers();
      const lines = children
        .map(m => {
          const name = (m.options._dcName || "").toUpperCase();
          const h = m.options._dcHealth || "unknown";
          const c = this.healthColors[h] || this.healthColors.unknown;
          return `<span style="display:inline-block;width:7px;height:7px;border-radius:50%;background:${c};margin-right:5px;"></span>${name}`;
        })
        .sort()
        .join("<br>");
      const tip = L.tooltip({ direction: "right", offset: [12, 0], className: "dc-cluster-tooltip", permanent: true })
        .setLatLng(cluster.getLatLng())
        .setContent(`<div style="font-family:Inter,system-ui,sans-serif;font-size:0.8rem;line-height:1.6;">${lines}</div>`);
      tip.addTo(this._map);
      cluster._dcTooltip = tip;
    });
    this._clusterGroup.on("clustermouseout", (e) => {
      const cluster = e.layer;
      if (cluster._dcTooltip) {
        this._map.removeLayer(cluster._dcTooltip);
        cluster._dcTooltip = null;
      }
    });

    this._probeLayer = L.layerGroup().addTo(this._map);
    this._arcLayer = L.layerGroup().addTo(this._map);
    this._particleLayer = L.layerGroup().addTo(this._map);

    this._layerControl = L.control.layers(null, {
      "Data Centers": this._clusterGroup,
      "Probes": this._probeLayer,
      "Latency": this._arcLayer,
    }, { collapsed: false, position: "topright" }).addTo(this._map);

    this._loadDynamicCoords();
    this._loadProbeCoords();
  },

  async _loadDynamicCoords() {
    try {
      const resp = typeof Portal !== "undefined"
        ? await Portal.apiFetch("/api/dcs/coordinates")
        : await fetch("/api/dcs/coordinates");
      if (resp && resp.ok) {
        this._dynamicCoords = await resp.json();
      }
    } catch (_) {}
  },

  async _loadProbeCoords() {
    try {
      const resp = typeof Portal !== "undefined"
        ? await Portal.apiFetch("/api/probes/coordinates")
        : await fetch("/api/probes/coordinates");
      if (resp && resp.ok) {
        this._probeCoords = await resp.json();
      }
    } catch (_) {}
  },

  _resolveCoords(dcName) {
    const key = dcName.toLowerCase();
    const prefix = key.replace(/\d+$/, "");
    if (this._dynamicCoords) {
      const dc = this._dynamicCoords[key] || this._dynamicCoords[dcName];
      if (dc) return dc;
    }
    if (typeof DC_COORDINATES !== "undefined") {
      return DC_COORDINATES[key] || DC_COORDINATES[prefix] || null;
    }
    return null;
  },

  /* ── Cluster Icon ─────────────────────────────────────────────────── */

  _createClusterIcon(cluster) {
    const children = cluster.getAllChildMarkers();
    const count = children.length;
    const healthyCount = children.filter(m => m.options._dcHealth === "healthy").length;
    const healthyPct = count > 0 ? healthyCount / count : 0;

    const size = count <= 3 ? 28 : count <= 6 ? 32 : 36;
    const r = size / 2;
    const stroke = 3;
    const ir = r - stroke;
    const circ = 2 * Math.PI * ir;
    const greenLen = circ * healthyPct;
    const grayLen = circ - greenLen;

    const svg = `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">` +
      `<circle cx="${r}" cy="${r}" r="${ir}" fill="rgba(22,27,34,0.88)" ` +
      `stroke="#30363d" stroke-width="${stroke}"/>` +
      `<circle cx="${r}" cy="${r}" r="${ir}" fill="none" ` +
      `stroke="#3fb950" stroke-width="${stroke}" ` +
      `stroke-dasharray="${greenLen} ${grayLen}" ` +
      `stroke-dashoffset="${circ * 0.25}" ` +
      `stroke-linecap="round"/>` +
      `<text x="${r}" y="${r}" text-anchor="middle" dominant-baseline="central" ` +
      `fill="#e6edf3" font-size="${size <= 28 ? 11 : 12}" font-weight="700" ` +
      `font-family="Inter,system-ui,sans-serif">${count}</text>` +
      `</svg>`;

    return L.divIcon({
      html: svg,
      className: "dc-cluster-icon",
      iconSize: [size, size],
      iconAnchor: [r, r],
    });
  },

  /* ── DC Markers ───────────────────────────────────────────────────── */

  updateMarkers(statuses) {
    if (!this._clusterGroup) return;
    this._clusterGroup.clearLayers();
    this._markerMap = {};
    this._dcCoordCache = {};

    for (const status of statuses) {
      const coords = this._resolveCoords(status.dc_name);
      if (!coords) continue;

      this._dcCoordCache[status.dc_name] = coords;

      const color = this.healthColors[status.health] || this.healthColors.unknown;

      const marker = L.circleMarker([coords.lat, coords.lon], {
        radius: 5,
        fillColor: color,
        fillOpacity: 0.9,
        color: color,
        weight: 1,
        _dcHealth: status.health,
        _dcName: status.dc_name,
      });

      const healthLabel = {
        healthy: "Healthy", degraded: "Degraded", critical: "Critical",
        unknown: "Unknown", disabled: "Disabled",
      };
      const ratio = status.checks_total > 0
        ? `${status.checks_passed}/${status.checks_total}` : "N/A";
      const failCount = status.checks_failed || 0;
      const runAt = status.details && status.details.run_at ? status.details.run_at : status.last_check_at;
      const lastCheck = runAt
        ? (typeof Portal !== "undefined" ? Portal.formatRelative(runAt) : runAt)
        : "never";
      const regionTag = coords.region
        ? `<span style="color:#6e7681;font-size:0.72rem;margin-left:6px;">${coords.region}</span>` : "";

      marker.bindPopup(
        `<div style="font-family:Inter,system-ui,sans-serif;min-width:200px;">` +
        `<div style="font-weight:700;font-size:1rem;margin-bottom:2px;">${status.dc_name.toUpperCase()}${regionTag}</div>` +
        `<div style="color:#8b949e;font-size:0.78rem;margin-bottom:10px;">${coords.label}</div>` +
        `<div style="display:grid;grid-template-columns:auto 1fr;gap:4px 14px;font-size:0.82rem;">` +
        `<span style="color:#8b949e;">Health</span><span style="color:${color};font-weight:600;">${healthLabel[status.health] || status.health}</span>` +
        `<span style="color:#8b949e;">Checks</span><span>${ratio}</span>` +
        `<span style="color:#8b949e;">Failed</span><span style="${failCount > 0 ? 'color:#fb7185;font-weight:600;' : ''}">${failCount}</span>` +
        `<span style="color:#8b949e;">Updated</span><span>${lastCheck}</span>` +
        `</div>` +
        `<div style="margin-top:10px;"><a href="/portal/dc/${encodeURIComponent(status.dc_name)}" style="color:#58a6ff;font-size:0.82rem;">View details &rarr;</a></div>` +
        `</div>`,
        { className: "dark-popup" },
      );

      marker.bindTooltip(status.dc_name.toUpperCase(), {
        direction: "top",
        offset: [0, -6],
        className: "dc-label-tooltip",
      });

      this._clusterGroup.addLayer(marker);
      this._markerMap[status.dc_name] = marker;
    }
  },

  /* ── Probe Markers ────────────────────────────────────────────────── */

  updateProbeMarkers(latencyData) {
    if (!this._probeLayer || !this._probeCoords) return;
    this._probeLayer.clearLayers();
    this._probeMarkerMap = {};

    const latencyByProbe = {};
    if (latencyData && latencyData.latencies) {
      for (const l of latencyData.latencies) {
        if (!latencyByProbe[l.probe_host]) latencyByProbe[l.probe_host] = [];
        latencyByProbe[l.probe_host].push(l);
      }
    }

    for (const [hostname, info] of Object.entries(this._probeCoords)) {
      const isActive = (info.health || "active") === "active";

      const marker = L.circleMarker([info.lat, info.lon], {
        radius: 4,
        fillColor: isActive ? "#58a6ff" : "#484f58",
        fillOpacity: 0.7,
        color: isActive ? "#79c0ff" : "#6e7681",
        weight: 1,
        _probeHost: hostname,
      });

      const latencies = latencyByProbe[hostname] || [];
      let latencyRows = "";
      if (latencies.length > 0) {
        const sorted = [...latencies].sort((a, b) => (a.latency_ms || 999) - (b.latency_ms || 999));
        latencyRows = sorted.map(l => {
          const c = this._latencyColor(l.latency_ms);
          const ms = l.latency_ms != null ? `${l.latency_ms}ms` : "\u2014";
          return `<div style="display:flex;justify-content:space-between;gap:12px;">` +
            `<span>${(l.dc_name || "").toUpperCase()}</span>` +
            `<span style="color:${c};font-weight:600;">${ms}</span></div>`;
        }).join("");
      } else {
        latencyRows = `<div style="color:#6e7681;">No latency data</div>`;
      }

      const regionTag = info.region
        ? `<span style="color:#6e7681;font-size:0.72rem;margin-left:6px;">${info.region}</span>` : "";

      const displayName = info.label || hostname.toUpperCase();
      marker.bindPopup(
        `<div style="font-family:Inter,system-ui,sans-serif;min-width:180px;">` +
        `<div style="display:flex;align-items:center;gap:6px;margin-bottom:2px;">` +
        `<span style="width:8px;height:8px;border-radius:50%;background:#58a6ff;display:inline-block;flex-shrink:0;"></span>` +
        `<span style="font-weight:700;font-size:0.95rem;">${displayName}</span>${regionTag}</div>` +
        `<div style="color:#8b949e;font-size:0.78rem;margin-bottom:10px;">${hostname} (probe)</div>` +
        `<div style="font-size:0.82rem;margin-bottom:4px;font-weight:600;">Latency to DCs</div>` +
        `<div style="font-size:0.82rem;display:flex;flex-direction:column;gap:2px;">${latencyRows}</div>` +
        `</div>`,
        { className: "dark-popup" },
      );

      marker.bindTooltip(displayName, {
        direction: "top",
        offset: [0, -5],
        className: "probe-label-tooltip",
      });

      this._probeLayer.addLayer(marker);
      this._probeMarkerMap[hostname] = marker;
    }
  },

  /* ── Latency Arcs — sci-fi style ──────────────────────────────────── */

  _arcCurvePoints(p1, p2, segments) {
    const n = segments || 40;
    const midLat = (p1[0] + p2[0]) / 2;
    const midLon = (p1[1] + p2[1]) / 2;
    const dx = p2[1] - p1[1];
    const dy = p2[0] - p1[0];
    const dist = Math.sqrt(dx * dx + dy * dy);
    if (dist < 0.01) return [p1, p2];
    const offset = Math.min(dist * 0.2, 12);
    const cpLat = midLat + (dx / dist) * offset;
    const cpLon = midLon - (dy / dist) * offset;

    const pts = [];
    for (let i = 0; i <= n; i++) {
      const t = i / n;
      const u = 1 - t;
      const lat = u * u * p1[0] + 2 * u * t * cpLat + t * t * p2[0];
      const lon = u * u * p1[1] + 2 * u * t * cpLon + t * t * p2[1];
      pts.push([lat, lon]);
    }
    return pts;
  },

  _animRAF: null,
  _animArcs: [],

  _startArcAnimation() {
    if (this._animRAF) return;
    let phase = 0;
    const step = () => {
      phase = (phase + 1) % 600;
      for (const a of this._animArcs) {
        if (a.trail && a.trail._path) {
          a.trail._path.style.strokeDashoffset = -phase * 0.5;
        }
      }
      this._animRAF = requestAnimationFrame(step);
    };
    this._animRAF = requestAnimationFrame(step);
  },

  _stopArcAnimation() {
    if (this._animRAF) {
      cancelAnimationFrame(this._animRAF);
      this._animRAF = null;
    }
    this._animArcs = [];
  },

  updateLatencyArcs(latencyData) {
    if (!this._arcLayer) return;
    this._arcLayer.clearLayers();
    this._particleLayer.clearLayers();
    this._stopArcAnimation();
    this._lastLatencyData = latencyData;

    if (!latencyData || !latencyData.latencies || !this._probeCoords) return;

    let hasAnim = false;

    for (const entry of latencyData.latencies) {
      const band = this._latencyBand(entry.latency_ms);
      const hasData = entry.latency_ms != null;
      if (hasData && band && !this._latencyFilter[band]) continue;

      const probeInfo = this._probeCoords[entry.probe_host];
      if (!probeInfo) continue;
      const dcCoords = this._dcCoordCache[entry.dc_name] || this._resolveCoords(entry.dc_name);
      if (!dcCoords) continue;

      const color = this._latencyColor(entry.latency_ms);
      const ms = entry.latency_ms != null ? `${entry.latency_ms}ms` : "no data";
      const method = entry.method || "median";
      const samples = entry.sample_count || 0;

      const p1 = [probeInfo.lat, probeInfo.lon];
      const p2 = [dcCoords.lat, dcCoords.lon];
      const curvePoints = this._arcCurvePoints(p1, p2);

      const arcLayers = [];

      if (hasData) {
        const outerGlow = L.polyline(curvePoints, {
          color, weight: 10, opacity: 0.04,
          smoothFactor: 1, interactive: false, className: "arc-glow-outer",
        });
        this._arcLayer.addLayer(outerGlow);
        arcLayers.push({ layer: outerGlow, restoreOpacity: 0.04, role: "outerGlow" });

        const innerGlow = L.polyline(curvePoints, {
          color, weight: 4, opacity: 0.12,
          smoothFactor: 1, interactive: false, className: "arc-glow-inner",
        });
        this._arcLayer.addLayer(innerGlow);
        arcLayers.push({ layer: innerGlow, restoreOpacity: 0.12, role: "innerGlow" });

        const core = L.polyline(curvePoints, {
          color, weight: 1.6, opacity: 0.85,
          smoothFactor: 1, interactive: false,
        });
        this._arcLayer.addLayer(core);
        arcLayers.push({ layer: core, restoreOpacity: 0.85, role: "core" });

        const trail = L.polyline(curvePoints, {
          color: "#fff", weight: 1.2, opacity: 0.35,
          dashArray: "2 14", smoothFactor: 1, interactive: false,
          className: "arc-trail",
        });
        this._arcLayer.addLayer(trail);
        this._animArcs.push({ trail });
        hasAnim = true;
      } else {
        const dimLine = L.polyline(curvePoints, {
          color: "#484f58", weight: 0.8, opacity: 0.2,
          dashArray: "3 6", smoothFactor: 1, interactive: false,
        });
        this._arcLayer.addLayer(dimLine);
      }

      const hitLine = L.polyline(curvePoints, {
        color: hasData ? color : "#484f58",
        weight: hasData ? 14 : 6,
        opacity: 0, smoothFactor: 1,
      });

      hitLine.on("mouseover", () => {
        for (const a of arcLayers) {
          if (a.role === "outerGlow") a.layer.setStyle({ opacity: 0.15 });
          else if (a.role === "innerGlow") a.layer.setStyle({ opacity: 0.35 });
          else if (a.role === "core") a.layer.setStyle({ weight: 2.5, opacity: 1 });
        }
      });
      hitLine.on("mouseout", () => {
        for (const a of arcLayers) {
          if (a.role === "outerGlow") a.layer.setStyle({ opacity: a.restoreOpacity });
          else if (a.role === "innerGlow") a.layer.setStyle({ opacity: a.restoreOpacity });
          else if (a.role === "core") a.layer.setStyle({ weight: 1.6, opacity: a.restoreOpacity });
        }
      });

      hitLine.bindTooltip(
        `<div style="font-family:Inter,system-ui,sans-serif;font-size:0.82rem;">` +
        `<b>${entry.probe_host.toUpperCase()}</b> \u2192 <b>${entry.dc_name.toUpperCase()}</b>` +
        `<br><span style="color:${color};font-weight:600;font-size:0.95rem;">${ms}</span>` +
        `<span style="color:#6e7681;margin-left:6px;">(${method}, ${samples} samples)</span>` +
        `</div>`,
        { sticky: true, className: "dark-popup" },
      );

      this._arcLayer.addLayer(hitLine);
    }

    if (hasAnim) this._startArcAnimation();
  },

  startAutoRefresh() {},
  stopAutoRefresh() {},
};
