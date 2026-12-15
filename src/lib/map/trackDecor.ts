/**
 * What the report's map draws on the route besides the line: where it began,
 * where it ended, and which way it went.
 *
 * A line alone says where the receiver was and nothing about the order. On a
 * drive that crosses itself, or comes back along the street it left by, the
 * reader could not tell the start from the end.
 *
 * Arrows are short line features, not a symbol layer: a symbol needs an image or
 * glyphs from the style, and the offline basemap a field laptop falls back to
 * may have neither. Two short legs drawn as a line need nothing.
 */
import { M_PER_DEG_LAT, metresBetween, mPerDegLon } from '../localization';

type LonLat = readonly [number, number];

/** Closer than this, the start and the end are drawn as one marker. */
export const SAME_SPOT_M = 25;
/** Shorter than this, the route has no direction worth drawing. */
export const ARROW_MIN_ROUTE_M = 40;

// On the globe as well as finite: a marker placed at latitude 500 makes
// MapLibre throw, from inside the effect that draws the route.
const finite = (c: unknown): c is LonLat =>
  Array.isArray(c) && c.length >= 2 && Number.isFinite(c[0]) && Number.isFinite(c[1])
  && Math.abs(c[0]) <= 180 && Math.abs(c[1]) <= 90;

export interface TrackEnds {
  start: LonLat;
  end: LonLat;
  /** The receiver finished where it started, or never left. */
  sameSpot: boolean;
}

export function trackEnds(coords: readonly unknown[]): TrackEnds | null {
  const pts = coords.filter(finite);
  if (pts.length === 0) return null;
  const start = pts[0];
  const end = pts[pts.length - 1];
  return { start, end, sameSpot: metresBetween(start[0], start[1], end[0], end[1]) < SAME_SPOT_M };
}

/**
 * Chevrons along the route, evenly spaced by distance, each pointing the way
 * the receiver was travelling there.
 *
 * Their size is a fraction of the route, inside limits, so a 300 m walk and a
 * 30 km drive both get arrows that read at the zoom that frames them -- small,
 * because they are a footnote to the route rather than data.
 */
/** The longest a chevron's arm gets, in metres. */
export const ARROW_MAX_ARM_M = 30;

/**
 * `segments` is the route between bridges (src/lib/track.ts): legs are taken
 * within a segment only, so no arrow is drawn on, or spaced by, a stretch where
 * no position was recorded.
 */
export function trackArrows(segments: readonly (readonly unknown[])[], count = 10): GeoJSON.FeatureCollection {
  const legs: { a: LonLat; b: LonLat; len: number }[] = [];
  for (const segment of segments) {
    const pts = segment.filter(finite);
    for (let i = 1; i < pts.length; i++) {
      const len = metresBetween(pts[i - 1][0], pts[i - 1][1], pts[i][0], pts[i][1]);
      if (len > 0) legs.push({ a: pts[i - 1], b: pts[i], len });
    }
  }
  const total = legs.reduce((s, l) => s + l.len, 0);
  const features: GeoJSON.Feature[] = [];
  if (total < ARROW_MIN_ROUTE_M) return { type: 'FeatureCollection', features };

  /*
    Half what it was (60 m at most, a sixtieth of the route): on a real survey
    the chevrons read as long white Y shapes, as prominent as the data. They say
    which way the route went and nothing else, so they stay small and faint.
  */
  const arm = Math.min(ARROW_MAX_ARM_M, Math.max(2, total / 120));
  let leg = 0;
  let walked = 0;
  for (let k = 0; k < count; k++) {
    const at = ((k + 0.5) / count) * total;
    while (leg < legs.length - 1 && walked + legs[leg].len < at) { walked += legs[leg].len; leg++; }
    const { a, b, len } = legs[leg];
    const f = Math.min(1, Math.max(0, (at - walked) / len));
    const lon = a[0] + (b[0] - a[0]) * f;
    const lat = a[1] + (b[1] - a[1]) * f;

    // Heading as a unit vector in metres east and north.
    const mLon = mPerDegLon(lat);
    const east = (b[0] - a[0]) * mLon;
    const north = (b[1] - a[1]) * M_PER_DEG_LAT;
    const norm = Math.hypot(east, north) || 1;
    const hx = east / norm;
    const hy = north / norm;
    // Each leg of the chevron runs back from the tip, 35 degrees off the heading.
    const back = (side: 1 | -1): [number, number] => {
      const c = Math.cos(Math.PI * 35 / 180);
      const s = Math.sin(Math.PI * 35 / 180) * side;
      const dx = -(hx * c - hy * s) * arm;
      const dy = -(hy * c + hx * s) * arm;
      return [lon + dx / mLon, lat + dy / M_PER_DEG_LAT];
    };
    features.push({
      type: 'Feature',
      properties: { kind: 'arrow' },
      geometry: { type: 'LineString', coordinates: [back(1), [lon, lat], back(-1)] },
    });
  }
  return { type: 'FeatureCollection', features };
}

/** The receiver during a replay: an arrow pointing north, turned by the marker. */
export function vehicleElement(): HTMLDivElement {
  const el = document.createElement('div');
  el.dataset.testid = 'replay-vehicle';
  el.style.width = '26px';
  el.style.height = '26px';
  el.style.filter = 'drop-shadow(0 2px 3px rgba(0,0,0,0.7))';
  // Above the S and E markers, which are redrawn whenever the data is.
  el.style.zIndex = '3';
  el.innerHTML = '<svg width="26" height="26" viewBox="0 0 26 26">'
    + '<circle cx="13" cy="13" r="11" fill="rgba(2,6,23,0.85)" stroke="#38bdf8" stroke-width="2"/>'
    + '<path d="M13 5 L18.5 18 L13 15 L7.5 18 Z" fill="#7dd3fc"/></svg>';
  return el;
}

/** The dot at either end of the route. `S`, `E`, or one dot for both. */
export function trackEndElement(kind: 'start' | 'end' | 'both'): HTMLDivElement {
  const el = document.createElement('div');
  el.dataset.testid = `track-${kind}`;
  el.className = 'flex items-center justify-center rounded-full border-2 text-[9px] font-tactical font-bold shadow-lg pointer-events-auto cursor-help '
    + (kind === 'start' ? 'bg-emerald-500 border-emerald-200 text-space-950'
      : kind === 'end' ? 'bg-space-950 border-neon-400 text-neon-300'
      : 'bg-emerald-500 border-neon-400 text-space-950');
  const size = kind === 'both' ? 26 : 20;
  el.style.width = `${size}px`;
  el.style.height = `${size}px`;
  el.textContent = kind === 'start' ? 'S' : kind === 'end' ? 'E' : 'S·E';
  el.title = kind === 'start' ? 'Start of the route'
    : kind === 'end' ? 'End of the route'
    : 'The route started and ended here';
  return el;
}
