/**
 * Tests for how the route is drawn, and for when the GPS counts as settled.
 *
 *     npm run test:track
 *
 * Why this exists.
 *
 * Both maps joined the last fix before a GPS dropout or a PAUSE to the first
 * after it: 91 m across a 56 s dropout on one real survey, 211 m across 95 s on
 * another, straight through the buildings between. The route zig-zagged at
 * walking pace, where what clears the five-metre step floor is mostly the fix
 * wandering. And the first fix of a survey became its start point however the
 * receiver was converging. `src/lib/track.ts` and `src/lib/gpsSettling.ts` are
 * the rules for all three, and they are pure so they can be held to numbers.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  bridgeBetween,
  trackPieces,
  drawTrack,
  trackGeoJson,
  smoothSegment,
  smoothingWeight,
  pathLengthM,
  GAP_THRESHOLD_SECONDS,
  SMOOTH_FULL_BELOW_KMH,
  SMOOTH_NONE_ABOVE_KMH,
  settleStep,
  unsettled,
  windowAgrees,
  SETTLE_FIXES,
  SETTLE_MAX_HDOP,
  SETTLE_MAX_WAIT_MS,
  trackArrows,
  metresBetween,
} from '../.test-build/track.mjs';

const LAT0 = 13.75, LON0 = 100.5;
const M_LAT = 1 / 111320;
const M_LON = 1 / (111320 * Math.cos((LAT0 * Math.PI) / 180));
/** [lon, lat] at metres east and north of the origin. */
const at = (e, n) => [LON0 + e * M_LON, LAT0 + n * M_LAT];
const T0 = Date.parse('2026-12-13T00:00:00Z');

// ── Where the line is route and where it is a bridge ────────────────────────

test('consecutive fixes more than the dropout threshold apart are a bridge, not route', () => {
  const coords = [at(0, 0), at(10, 0), at(20, 0), at(111, 0), at(121, 0)];
  const times = [0, 1, 2, 2 + 56, 2 + 57].map(s => T0 + s * 1000);
  const p = trackPieces({ coords, times });
  assert.equal(p.segments.length, 2);
  assert.deepEqual(p.segments.map(s => s.length), [3, 2]);
  assert.equal(p.bridges.length, 1);
  assert.equal(p.bridges[0].reason, 'gap');
  assert.equal(p.bridges[0].seconds, 56);
  assert.ok(Math.abs(p.bridges[0].metres - 91) < 0.5, `bridge was ${p.bridges[0].metres} m`);
  // At the threshold itself it is still route, exactly as coverage counts it.
  assert.equal(bridgeBetween(T0, T0 + GAP_THRESHOLD_SECONDS * 1000), null);
  assert.equal(bridgeBetween(T0, T0 + GAP_THRESHOLD_SECONDS * 1000 + 1), 'gap');
});

test('a pause between two fixes is a bridge however short it was', () => {
  const coords = [at(0, 0), at(10, 0), at(200, 0), at(210, 0)];
  const times = [0, 1, 12, 13].map(s => T0 + s * 1000);
  const pauses = [T0 + 2000, T0 + 11_000];
  const p = trackPieces({ coords, times, pauses });
  assert.equal(p.bridges.length, 1);
  assert.equal(p.bridges[0].reason, 'pause', 'eleven seconds is no dropout, but nobody was recording');
  // A fix stamped in the same second as PAUSE (the database keeps seconds) is
  // the last one before it, not the first one after.
  assert.equal(bridgeBetween(T0, T0 + 5000, [T0]), 'pause');
  assert.equal(bridgeBetween(T0, T0 + 5000, [T0 + 5000]), null);
});

test('an archive written before the route carried times is drawn whole, as one segment', () => {
  const coords = [at(0, 0), at(10, 0), at(500, 0)];
  for (const times of [undefined, null, []]) {
    const d = drawTrack({ coords, times });
    assert.equal(d.timed, false);
    assert.equal(d.segments.length, 1);
    assert.equal(d.bridges.length, 0);
    assert.deepEqual(d.segments[0], coords, 'and not smoothed either: its speed is unknown');
  }
  // A time that cannot be read is not a dropout, as in coverage.
  assert.equal(trackPieces({ coords, times: [T0, null, T0 + 600_000] }).bridges.length, 0);
});

test('distance is counted along the route only, never across a bridge', () => {
  const coords = [at(0, 0), at(100, 0), at(300, 0), at(400, 0)];
  const times = [0, 10, 200, 210].map(s => T0 + s * 1000);
  const d = drawTrack({ coords, times });
  assert.ok(Math.abs(d.routeM - 200) < 0.5, `route ${d.routeM}`);
  assert.ok(Math.abs(d.bridgeM - 200) < 0.5, `bridge ${d.bridgeM}`);
  const geo = trackGeoJson(d);
  assert.equal(geo.route.geometry.type, 'MultiLineString');
  assert.equal(geo.route.geometry.coordinates.length, 2);
  assert.deepEqual(geo.bridges.geometry.coordinates, [[coords[1], coords[2]]]);
});

test('a lone fix between two dropouts draws no line of its own, and is still joined by bridges', () => {
  const coords = [at(0, 0), at(10, 0), at(300, 0), at(600, 0), at(610, 0)];
  const times = [0, 1, 100, 200, 201].map(s => T0 + s * 1000);
  const d = drawTrack({ coords, times });
  assert.equal(d.bridges.length, 2);
  assert.equal(trackGeoJson(d).route.geometry.coordinates.length, 2, 'a one-point LineString is not valid GeoJSON');
});

test('direction arrows are spaced along the route and never drawn on a bridge', () => {
  const a = [at(0, 0), at(100, 0)];
  const b = [at(1000, 0), at(1100, 0)];
  const arrows = trackArrows([a, b], 10).features;
  assert.equal(arrows.length, 10);
  for (const f of arrows) {
    const tip = f.geometry.coordinates[1];
    const e = (tip[0] - LON0) / M_LON;
    assert.ok(e <= 100.5 || e >= 999.5, `an arrow at ${e.toFixed(0)} m east is on the bridge`);
  }
});

// ── Display smoothing ───────────────────────────────────────────────────────

/** A route at a constant speed with one fix a second, through `pts` metres. */
function drive(kmh, legs) {
  const v = kmh / 3.6;
  const out = [];
  let t = T0;
  for (let i = 0; i < legs.length; i++) {
    const [e, n] = legs[i];
    if (i > 0) {
      const [pe, pn] = legs[i - 1];
      t += (Math.hypot(e - pe, n - pn) / v) * 1000;
    }
    const [lon, lat] = at(e, n);
    out.push({ lon, lat, t });
  }
  return out;
}
/** A right-angle corner at the origin, legs of `step` metres. */
const corner = (step, n = 6) => [
  ...Array.from({ length: n }, (_, i) => [-(n - i) * step, 0]),
  [0, 0],
  ...Array.from({ length: n }, (_, i) => [0, (i + 1) * step]),
];
const cornerShiftM = (pts, smoothed) => {
  const i = pts.findIndex(p => Math.abs(p.lon - LON0) < 1e-12 && Math.abs(p.lat - LAT0) < 1e-12);
  return metresBetween(pts[i].lon, pts[i].lat, smoothed[i][0], smoothed[i][1]);
};

test('a corner taken at 30 km/h is drawn where it was recorded', () => {
  // One fix a second at 30 km/h is a point every 8.3 m.
  const pts = drive(30, corner(30 / 3.6));
  const smoothed = smoothSegment(pts);
  assert.ok(cornerShiftM(pts, smoothed) <= 2, `the corner moved ${cornerShiftM(pts, smoothed).toFixed(2)} m`);
  assert.equal(cornerShiftM(pts, smoothed), 0, 'at driving speed the smoother does nothing at all');
});

test('a corner walked at five-metre steps moves under three metres', () => {
  const pts = drive(5, corner(5));
  const shift = cornerShiftM(pts, smoothSegment(pts));
  assert.ok(shift > 0 && shift < 3, `the corner moved ${shift.toFixed(2)} m`);
});

test('a zig-zag at crawling speed is drawn much shorter, and its ends stay put', () => {
  // A crawl north at 2 km/h, each recorded point thrown 3 m either side.
  const legs = Array.from({ length: 30 }, (_, i) => [i % 2 === 0 ? 3 : -3, i * 5]);
  const pts = drive(2, legs);
  const raw = pathLengthM(pts);
  const smoothed = smoothSegment(pts);
  const drawn = pathLengthM(smoothed);
  assert.ok(drawn < raw * 0.8, `zig-zag ${raw.toFixed(0)} m drawn as ${drawn.toFixed(0)} m`);
  assert.deepEqual(smoothed[0], [pts[0].lon, pts[0].lat], 'the S marker is where the route was recorded to start');
  assert.deepEqual(smoothed.at(-1), [pts.at(-1).lon, pts.at(-1).lat]);
});

test('the smoothing fades out between crawling and driving speed', () => {
  assert.equal(smoothingWeight(SMOOTH_FULL_BELOW_KMH), 1);
  assert.equal(smoothingWeight(SMOOTH_NONE_ABOVE_KMH), 0);
  const mid = smoothingWeight((SMOOTH_FULL_BELOW_KMH + SMOOTH_NONE_ABOVE_KMH) / 2);
  assert.ok(mid > 0.4 && mid < 0.6);
  assert.equal(smoothingWeight(null), 0, 'an unknown speed is left alone');
});

test('a parked receiver\'s repeated position is drawn once, and leaving it is measured from when it left', () => {
  // Parked 60 s at one spot (heartbeats), then 5 m a second: driving off.
  const pts = [
    { ...ll(0, 0), t: T0 }, { ...ll(0, 0), t: T0 + 30_000 }, { ...ll(0, 0), t: T0 + 60_000 },
    { ...ll(20, 0), t: T0 + 61_000 }, { ...ll(20, 20), t: T0 + 62_000 }, { ...ll(40, 20), t: T0 + 63_000 },
  ];
  const smoothed = smoothSegment(pts);
  assert.equal(smoothed.length, 4);
  // 20 m in a second is 72 km/h: the corner at (20, 0) is not touched.
  assert.deepEqual(smoothed[1], at(20, 0));
});
function ll(e, n) { const [lon, lat] = at(e, n); return { lon, lat }; }

test('smoothing never reaches across a bridge', () => {
  const crawl = (e0, s0) => Array.from({ length: 5 }, (_, i) => ({ e: e0 + i * 5, n: i % 2 ? 3 : -3, s: s0 + i * 8 }));
  const pts = [...crawl(0, 0), ...crawl(500, 200)];
  const d = drawTrack({ coords: pts.map(p => at(p.e, p.n)), times: pts.map(p => T0 + p.s * 1000) });
  assert.equal(d.segments.length, 2);
  // Each segment's ends are its own recorded fixes, not averaged with the other side.
  assert.deepEqual(d.segments[0].at(-1), at(20, -3));
  assert.deepEqual(d.segments[1][0], at(500, -3));
  assert.ok(Math.abs(d.routeM - 2 * pathLengthM(pts.slice(0, 5).map(p => at(p.e, p.n)))) < 0.5,
    'the distance is the raw route, not the smoothed drawing');
});

// ── When the GPS has settled ────────────────────────────────────────────────

const fixAt = (e, n, s, hdop = 0.9) => ({ ...ll(e, n), hdop, t: T0 + s * 1000 });
function run(fixes) {
  let st = unsettled();
  const states = [];
  for (const f of fixes) { st = settleStep(st, f); states.push(st.settled); }
  return states;
}

test('a receiver settles on its fifth fix in a row that agrees', () => {
  const states = run(Array.from({ length: SETTLE_FIXES + 2 }, (_, i) => fixAt(0.3 * (i % 2), 0, i)));
  assert.deepEqual(states.slice(0, SETTLE_FIXES - 1), Array(SETTLE_FIXES - 1).fill(false));
  assert.equal(states[SETTLE_FIXES - 1], true);
  assert.ok(states.slice(SETTLE_FIXES).every(Boolean), 'and stays settled');
});

test('a converging receiver is not settled until its fixes stop jumping', () => {
  // 40 m, 20 m, 8 m off, then still: the jumps do not agree with each other.
  const fixes = [fixAt(40, 0, 0), fixAt(20, 0, 1), fixAt(8, 0, 2), ...Array.from({ length: 6 }, (_, i) => fixAt(0, 0, 3 + i))];
  const states = run(fixes);
  const first = states.indexOf(true);
  assert.ok(first >= 6, `settled on fix ${first + 1}, while it was still converging`);
});

test('a survey started on the move is not held until the vehicle stops', () => {
  // 10 m a second, steadily: moving the way it was moving is agreement.
  const states = run(Array.from({ length: SETTLE_FIXES }, (_, i) => fixAt(i * 10, 0, i)));
  assert.equal(states.at(-1), true);
});

test('HDOP over the limit holds the route, but never past the longest wait', () => {
  const poor = SETTLE_MAX_HDOP + 0.5;
  assert.equal(windowAgrees(Array.from({ length: SETTLE_FIXES }, (_, i) => fixAt(0, 0, i, poor))), false);
  assert.equal(windowAgrees(Array.from({ length: SETTLE_FIXES }, (_, i) => fixAt(0, 0, i, null))), true,
    'a receiver that states no HDOP is judged on agreement alone');
  const states = run(Array.from({ length: 40 }, (_, i) => fixAt(0, 0, i, poor)));
  assert.equal(states.indexOf(true), SETTLE_MAX_WAIT_MS / 1000, 'a survey under a poor sky still gets its route');
});

test('a gap in the fixes starts the settling again', () => {
  let st = unsettled();
  for (let i = 0; i < SETTLE_FIXES; i++) st = settleStep(st, fixAt(0, 0, i));
  assert.equal(st.settled, true);
  st = settleStep(st, fixAt(0, 0, SETTLE_FIXES + GAP_THRESHOLD_SECONDS + 1));
  assert.equal(st.settled, false, 'after a dropout the receiver is re-acquiring');
});
