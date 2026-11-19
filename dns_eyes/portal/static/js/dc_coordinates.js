/**
 * DC IATA code to geographic coordinate mapping.
 * Used by the world map SVG renderer to place DC markers.
 *
 * The key is the IATA prefix (digits stripped).  For DCs like "nrt15",
 * the lookup strips trailing digits to match "nrt".
 */

const DC_COORDINATES = {
  // North America — East
  jfk: { lat: 40.64, lon: -73.78, label: "New York (JFK)", region: "NAM" },
  iad: { lat: 38.95, lon: -77.45, label: "Washington DC", region: "NAM" },
  atl: { lat: 33.64, lon: -84.43, label: "Atlanta", region: "NAM" },
  yyz: { lat: 43.68, lon: -79.63, label: "Toronto", region: "NAM" },
  yul: { lat: 45.47, lon: -73.74, label: "Montreal", region: "NAM" },

  // North America — Central
  ord: { lat: 41.98, lon: -87.90, label: "Chicago", region: "NAM" },
  dfw: { lat: 32.90, lon: -97.04, label: "Dallas/Fort Worth", region: "NAM" },
  dfwl: { lat: 32.93, lon: -96.84, label: "Dallas Lab", region: "NAM" },

  // North America — West
  sjc: { lat: 37.36, lon: -121.93, label: "San Jose", region: "NAM" },
  lax: { lat: 33.94, lon: -118.41, label: "Los Angeles", region: "NAM" },
  den: { lat: 39.86, lon: -104.67, label: "Denver", region: "NAM" },

  // Europe
  ams: { lat: 52.31, lon: 4.76,   label: "Amsterdam", region: "EMEA" },
  fra: { lat: 50.03, lon: 8.57,   label: "Frankfurt", region: "EMEA" },
  lhr: { lat: 51.47, lon: -0.46,  label: "London", region: "EMEA" },

  // Asia Pacific
  nrt: { lat: 35.77, lon: 139.78, label: "Tokyo (Narita)", region: "APAC" },
  sin: { lat: 1.36,  lon: 103.99, label: "Singapore", region: "APAC" },
  hkg: { lat: 22.31, lon: 113.91, label: "Hong Kong", region: "APAC" },
  syd: { lat: -33.95, lon: 151.18, label: "Sydney", region: "APAC" },
  bom: { lat: 19.09, lon: 72.87,  label: "Mumbai", region: "APAC" },
  maa: { lat: 12.99, lon: 80.17,  label: "Chennai", region: "APAC" },

  // South America
  gru: { lat: -23.43, lon: -46.47, label: "São Paulo", region: "LATAM" },

  // Middle East / Africa
  dxb: { lat: 25.25, lon: 55.36,  label: "Dubai", region: "MEA" },
  jed: { lat: 21.49, lon: 39.19,  label: "Jeddah", region: "MEA" },
  ruh: { lat: 24.96, lon: 46.70,  label: "Riyadh", region: "MEA" },
  jnb: { lat: -26.13, lon: 28.24, label: "Johannesburg", region: "MEA" },
};

const MAP_WIDTH = 960;
const MAP_HEIGHT = 500;

/**
 * Mercator projection: convert lat/lon to SVG x/y coordinates.
 * Clamps latitude to [-82, 82] to avoid infinity at poles.
 */
function projectToSvg(lat, lon) {
  const clampedLat = Math.max(-82, Math.min(82, lat));
  const x = (lon + 180) * (MAP_WIDTH / 360);
  const latRad = (clampedLat * Math.PI) / 180;
  const mercN = Math.log(Math.tan(Math.PI / 4 + latRad / 2));
  const y = MAP_HEIGHT / 2 - (MAP_WIDTH * mercN) / (2 * Math.PI);
  return { x, y };
}

/**
 * Convert an array of [lat, lon] pairs to an SVG path "d" string
 * using the Mercator projection.
 */
function geoPathToSvg(coords) {
  if (!coords || coords.length < 2) return "";
  const parts = [];
  for (let i = 0; i < coords.length; i++) {
    const { x, y } = projectToSvg(coords[i][0], coords[i][1]);
    parts.push((i === 0 ? "M" : "L") + x.toFixed(1) + "," + y.toFixed(1));
  }
  parts.push("Z");
  return parts.join(" ");
}
