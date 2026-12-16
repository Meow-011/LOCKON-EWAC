/**
 * The route as it is drawn: where the receiver was, joined only where it was
 * recording, and steadied where it was crawling.
 *
 * Why this exists.
 *
 * Both maps drew `pathCoords` as one line. It carried no time, so the last fix
 * before a GPS dropout or a PAUSE was joined to the first fix after it by a
 * straight line -- 91 m across a 56 s dropout on one real survey, 211 m across
 * 95 s on another -- straight through the buildings in between. The PDF figure
 * already broke its line there (`surveyTracks.ts`), and coverage already left
 * that leg out of the distance; the two screens a reader actually looks at did
 * neither.
 *
 * So the track now carries its times beside it, and this module decides, once
 * for every consumer, where the line is the route and where it is a *bridge*:
 * two consecutive fixes more than `GAP_THRESHOLD_SECONDS` apart, or with a
 * PAUSE or RESUME between them. A bridge is drawn thin, dashed and muted, says
 * "no position recorded", carries no direction arrows and adds nothing to the
 * distance.
 *
 * The representation is a parallel array, not a third element on each pair.
 * `[lon, lat, t]` would have been read as an altitude by every GeoJSON and KML
 * consumer, and an archive written before this change has no times at all: its
 * path is drawn whole, as one segment, exactly as before.
 *
 * Display smoothing lives here too, and only for display. The recorded track,
 * `gps_logs`, the localizer's sightings and the coverage distance all stay raw;
 * see `smoothSegment`.
 */
import { metresBetween } from './localization';

/**
 * A gap longer than this between two fixes is a dropout: no position was
 * recorded across it. The one threshold for coverage, the PDF and both maps
 * (`coverageDB.ts` re-exports it under the same name).
 */
export const GAP_THRESHOLD_SECONDS = 30;

/** A [lon, lat] pair, the order GeoJSON and MapLibre use. */
export type LonLat = [number, number];

/** One recorded position and, where it is known, when (ms since the epoch). */
export interface TimedPoint {
  lon: number;
  lat: number;
  t: number | null;
}

/**
 * The route as stored: positions, their times in a parallel array, and when the
 * operator paused or resumed. `times` is absent for an archive written before
 * this, and `pauses` for one with no pause.
 */
export interface TimedTrack {
  coords: readonly (readonly [number, number])[];
  times?: readonly (number | null | undefined)[] | null;
  pauses?: readonly number[] | null;
}

/** Why there is no route between two consecutive fixes. */
export type BridgeReason = 'gap' | 'pause';

export interface TrackBridge {
  from: LonLat;
  to: LonLat;
  reason: BridgeReason;
  /** Seconds between the two fixes, where both times are known. */
  seconds: number | null;
  metres: number;
}

export interface TrackPieces {
  /** The route between bridges, raw, each with at least one point. */
  segments: TimedPoint[][];
  bridges: TrackBridge[];
  /** Whether any time was known: an untimed track is one segment. */
  timed: boolean;
  /** Isolated impossible positions left out of the line (`spikeFlags`). */
  spikes: number;
}

const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);

/*
  Impossible jumps.

  On one survey the laptop slept for 22 minutes with the lid closed, and three
  seconds after wake the receiver's buffered backlog delivered a fix from
  before: recorded as current, 529 m from the last point and 694 m from the
  next, nine seconds later -- 278 km/h, drawn as solid route straight across the
  district and back. The engine now drops such a fix by its own time
  (engine/gps/reader.py); this is for the tracks already recorded, and for
  anything that still gets through.

  `JUMP_KMH` is the speed nothing on this survey's roads does: the engine's own
  outlier check uses the same 200 km/h. Above it, between two fixes at most a
  gap apart, a leg is not travel. A highway at 120 km/h is well under it, and
  at one fix a second so is a receiver wandering 40 m under a bridge.
*/
export const JUMP_KMH = 200;

/**
 * km/h between two points, or null where a time is missing. The interval is
 * taken as at least a second: two fixes from one receiver are a second apart
 * however close together they were written, so a sub-second interval would
 * turn a few metres into an impossible speed.
 */
export function legKmh(a: TimedPoint, b: TimedPoint): number | null {
  if (a.t === null || b.t === null) return null;
  const dt = Math.max(1, (b.t - a.t) / 1000);
  return (metresBetween(a.lon, a.lat, b.lon, b.lat) / dt) * 3.6;
}

const tooFast = (k: number | null) => k !== null && k > JUMP_KMH;
const plausible = (k: number | null) => k !== null && k <= JUMP_KMH;

/**
 * Which points of one stretch of route (no bridge inside it) are isolated
 * spikes: a point both of whose legs are impossibly fast while its neighbours
 * agree with each other. At an end of the stretch, where there is one
 * neighbour, the leg to it is impossible and the next two legs (or the one
 * there is) are not: the route carries on from the neighbour, not from it.
 *
 * Only an isolated point. Two bad points in a row, or a jump the next fixes
 * carry on from, are not dropped: which side is wrong cannot be told, and the
 * line is left as recorded. A stretch of two points is left alone for the same
 * reason.
 */
export function spikesIn(points: readonly TimedPoint[]): boolean[] {
  const n = points.length;
  const out = new Array<boolean>(n).fill(false);
  if (n < 3) return out;
  for (let i = 0; i < n; i++) {
    if (i === 0) {
      out[i] = tooFast(legKmh(points[0], points[1])) && plausible(legKmh(points[1], points[2]))
        && (n < 4 || plausible(legKmh(points[2], points[3])));
    } else if (i === n - 1) {
      out[i] = tooFast(legKmh(points[n - 2], points[n - 1])) && plausible(legKmh(points[n - 3], points[n - 2]))
        && (n < 4 || plausible(legKmh(points[n - 4], points[n - 3])));
    } else {
      out[i] = tooFast(legKmh(points[i - 1], points[i])) && tooFast(legKmh(points[i], points[i + 1]))
        && plausible(legKmh(points[i - 1], points[i + 1]));
    }
  }
  return out;
}

/** The track's valid points, in order, with their index in `coords`. */
function timedPoints(track: TimedTrack): { p: TimedPoint; i: number }[] {
  const times = track.times ?? null;
  const out: { p: TimedPoint; i: number }[] = [];
  for (let i = 0; i < track.coords.length; i++) {
    const c = track.coords[i];
    if (!Array.isArray(c) || !finite(c[0]) || !finite(c[1])) continue;
    const t = times && finite(times[i]) ? (times[i] as number) : null;
    out.push({ p: { lon: c[0], lat: c[1], t }, i });
  }
  return out;
}

/** Split points into stretches at every bridge: the indexes into `pts` of each. */
function stretches(pts: readonly TimedPoint[], pauses: readonly number[], thresholdS: number): number[][] {
  const out: number[][] = [];
  let current: number[] = [];
  for (let k = 0; k < pts.length; k++) {
    const prev = current.length ? pts[current[current.length - 1]] : null;
    if (prev && bridgeBetween(prev.t, pts[k].t, pauses, thresholdS)) {
      out.push(current);
      current = [];
    }
    current.push(k);
  }
  if (current.length) out.push(current);
  return out;
}

/**
 * For each entry of `track.coords`, whether it is an isolated spike
 * (`spikesIn`), judged within the stretch between bridges it belongs to. The
 * one rule for both maps, the PDF figure and the coverage distance.
 */
export function spikeFlags(track: TimedTrack, thresholdS = GAP_THRESHOLD_SECONDS): boolean[] {
  const flags = new Array<boolean>(track.coords.length).fill(false);
  const pts = timedPoints(track);
  const pauses = (track.pauses ?? []).filter(finite);
  for (const stretch of stretches(pts.map(x => x.p), pauses, thresholdS)) {
    const spikes = spikesIn(stretch.map(k => pts[k].p));
    stretch.forEach((k, j) => { if (spikes[j]) flags[pts[k].i] = true; });
  }
  return flags;
}

/**
 * Whether the stretch between two consecutive fixes is a bridge, and why.
 *
 * A pause wins over a gap: it is the reason the gap exists. An event counts
 * when it falls at or after the earlier fix and before the later one, so a fix
 * stamped in the same second as PAUSE (the database keeps seconds) is still
 * the last one before it. Unknown times are never a bridge, as in coverage.
 */
export function bridgeBetween(
  tPrev: number | null | undefined,
  tNext: number | null | undefined,
  pauses: readonly number[] = [],
  thresholdS = GAP_THRESHOLD_SECONDS,
): BridgeReason | null {
  if (!finite(tPrev) || !finite(tNext)) return null;
  if (pauses.some(p => finite(p) && p >= tPrev && p < tNext)) return 'pause';
  return (tNext - tPrev) / 1000 > thresholdS ? 'gap' : null;
}

/**
 * Split a track into the route and the bridges across what it did not record,
 * leaving out isolated impossible positions (`spikeFlags`): the recorded rows
 * keep them, the line and its length do not.
 */
export function trackPieces(track: TimedTrack, thresholdS = GAP_THRESHOLD_SECONDS): TrackPieces {
  const pauses = (track.pauses ?? []).filter(finite);
  const spike = spikeFlags(track, thresholdS);
  const segments: TimedPoint[][] = [];
  const bridges: TrackBridge[] = [];
  let current: TimedPoint[] = [];
  let timed = false;
  let spikes = 0;
  for (const { p, i } of timedPoints(track)) {
    if (p.t !== null) timed = true;
    if (spike[i]) {
      spikes++;
      continue;
    }
    const prev = current[current.length - 1];
    if (prev) {
      const reason = bridgeBetween(prev.t, p.t, pauses, thresholdS);
      if (reason) {
        bridges.push({
          from: [prev.lon, prev.lat],
          to: [p.lon, p.lat],
          reason,
          seconds: (p.t! - prev.t!) / 1000,
          metres: metresBetween(prev.lon, prev.lat, p.lon, p.lat),
        });
        segments.push(current);
        current = [];
      }
    }
    current.push(p);
  }
  if (current.length) segments.push(current);
  return { segments, bridges, timed, spikes };
}

/** Metres along a list of points, in order. */
export function pathLengthM(points: readonly (readonly [number, number])[] | readonly TimedPoint[]): number {
  let total = 0;
  const at = (i: number): [number, number] => {
    const p = points[i] as any;
    return Array.isArray(p) ? [p[0], p[1]] : [p.lon, p.lat];
  };
  for (let i = 1; i < points.length; i++) {
    const [a0, a1] = at(i - 1);
    const [b0, b1] = at(i);
    if (![a0, a1, b0, b1].every(Number.isFinite)) continue;
    total += metresBetween(a0, a1, b0, b1);
  }
  return total;
}

/*
  Display smoothing.

  At walking pace and in car parks the route zig-zags: a point is recorded once
  it is five metres from the last (`gpsStepFloorM`), and when the receiver is
  crawling most of what clears five metres is the fix wandering, not the
  vehicle. Smoothing the *drawing* removes that without touching the record.

  The smoother is a centred [1, 2, 1] / 4 average, run `SMOOTH_PASSES` times,
  applied to a point in proportion to how slowly the receiver was moving there:
  fully below `SMOOTH_FULL_BELOW_KMH`, not at all above `SMOOTH_NONE_ABOVE_KMH`,
  linearly between. A light smoother because a light one is enough -- it
  cancels an alternating excursion exactly -- and because at five-metre spacing
  it moves a right-angle corner by under 3 m. At driving speed it does nothing,
  so a corner taken at 30 km/h is drawn exactly where it was recorded.

  Never across a bridge (it runs per segment), never on the first and last
  point (the route's S and E stay where they were recorded), and never on an
  untimed track, whose speed cannot be known.
*/
export const SMOOTH_FULL_BELOW_KMH = 6;
export const SMOOTH_NONE_ABOVE_KMH = 15;
/**
 * Times the [1, 2, 1] / 4 kernel is applied: twice is [1, 4, 6, 4, 1] / 16.
 * Measured on seven real surveys, the length of the legs driven or walked under
 * 10 km/h -- which is mostly zig-zag -- fell by 25% with one pass, 34% with
 * two and 38% with three, while the most a point moved grew from 5.8 m to 8.5 m
 * to 10.3 m. Two.
 */
export const SMOOTH_PASSES = 2;

/** How much of the smoothing a point gets at a speed: 1 crawling, 0 driving. */
export function smoothingWeight(kmh: number | null): number {
  if (kmh === null || !Number.isFinite(kmh)) return 0;
  if (kmh <= SMOOTH_FULL_BELOW_KMH) return 1;
  if (kmh >= SMOOTH_NONE_ABOVE_KMH) return 0;
  return (SMOOTH_NONE_ABOVE_KMH - kmh) / (SMOOTH_NONE_ABOVE_KMH - SMOOTH_FULL_BELOW_KMH);
}

/**
 * One segment, smoothed for drawing. A pure function of the timed points.
 *
 * Consecutive repeats of one position (the heartbeat a parked receiver writes,
 * `GPS_HEARTBEAT_MS`) are drawn once; the time it sat there is kept, so a leg
 * leaving a long stop is measured from when it left, not from when it arrived.
 */
export function smoothSegment(points: readonly TimedPoint[]): LonLat[] {
  const pts: { lon: number; lat: number; tFirst: number | null; tLast: number | null }[] = [];
  for (const p of points) {
    const last = pts[pts.length - 1];
    if (last && last.lon === p.lon && last.lat === p.lat) {
      if (p.t !== null) last.tLast = p.t;
      continue;
    }
    pts.push({ lon: p.lon, lat: p.lat, tFirst: p.t, tLast: p.t });
  }
  const n = pts.length;
  const out: LonLat[] = pts.map(p => [p.lon, p.lat]);
  if (n < 3) return out;

  // The speed of each leg, km/h, or null where a time is missing or does not advance.
  const legKmh: (number | null)[] = [];
  for (let i = 1; i < n; i++) {
    const a = pts[i - 1], b = pts[i];
    const dt = a.tLast !== null && b.tFirst !== null ? (b.tFirst - a.tLast) / 1000 : NaN;
    legKmh.push(dt > 0 ? (metresBetween(a.lon, a.lat, b.lon, b.lat) / dt) * 3.6 : null);
  }
  // The faster of the two legs decides: a corner is left alone if either side
  // of it was driven.
  const weight = (i: number) => {
    const before = legKmh[i - 1], after = legKmh[i];
    return smoothingWeight(before === null || after === null ? null : Math.max(before, after));
  };
  const w = out.map((_, i) => (i === 0 || i === n - 1 ? 0 : weight(i)));
  let cur = out;
  for (let pass = 0; pass < SMOOTH_PASSES; pass++) {
    const next = cur.map(p => [p[0], p[1]] as LonLat);
    for (let i = 1; i < n - 1; i++) {
      if (w[i] === 0) continue;
      const a = cur[i - 1], p = cur[i], b = cur[i + 1];
      const sLon = (a[0] + 2 * p[0] + b[0]) / 4;
      const sLat = (a[1] + 2 * p[1] + b[1]) / 4;
      next[i] = [p[0] + w[i] * (sLon - p[0]), p[1] + w[i] * (sLat - p[1])];
    }
    cur = next;
  }
  return cur;
}

/** What a map draws for a route. */
export interface DrawnTrack {
  /** The route between bridges, smoothed for display. A one-point segment draws nothing. */
  segments: LonLat[][];
  bridges: TrackBridge[];
  /** Metres along the recorded route, bridges excluded. Raw, not smoothed. */
  routeM: number;
  /** Metres the bridges span: drawn, never counted as travel. */
  bridgeM: number;
  timed: boolean;
  /** Isolated impossible positions left out of the line. */
  spikes: number;
}

export function drawTrack(track: TimedTrack, thresholdS = GAP_THRESHOLD_SECONDS): DrawnTrack {
  const pieces = trackPieces(track, thresholdS);
  return {
    segments: pieces.segments.map(s => (pieces.timed ? smoothSegment(s) : s.map(p => [p.lon, p.lat] as LonLat))),
    bridges: pieces.bridges,
    routeM: pieces.segments.reduce((sum, s) => sum + pathLengthM(s), 0),
    bridgeM: pieces.bridges.reduce((sum, b) => sum + b.metres, 0),
    timed: pieces.timed,
    spikes: pieces.spikes,
  };
}

/** The drawn route as GeoJSON: one MultiLineString for the route, one for the bridges. */
export function trackGeoJson(drawn: Pick<DrawnTrack, 'segments' | 'bridges'>): { route: GeoJSON.Feature; bridges: GeoJSON.Feature } {
  return {
    route: {
      type: 'Feature',
      properties: {},
      geometry: { type: 'MultiLineString', coordinates: drawn.segments.filter(s => s.length > 1) },
    },
    bridges: {
      type: 'Feature',
      properties: {},
      geometry: { type: 'MultiLineString', coordinates: drawn.bridges.map(b => [b.from, b.to]) },
    },
  };
}
