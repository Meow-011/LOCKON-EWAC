/**
 * Tests for the live route drawn as a frozen part and a tail.
 *
 *     npm run test:tracksplit
 *
 * Why this exists.
 *
 * The live map redrew the whole route on every GPS fix, at a cost that grew
 * with the survey; v2.0.13 drew it less often instead. `src/lib/map/trackSplit.ts`
 * draws the old part of the route once in a while and only the last few
 * hundred fixes on each fix. The drawing is not prefix-stable -- spikes,
 * smoothing, repeated positions and segment ends all depend on the fixes
 * after a point -- so the two parts can only meet where none of that reaches
 * across. These hold the joined parts to `drawTrack` over the whole route,
 * exactly, on random routes with dropouts, pauses, spikes, stops and crawling
 * at and around the cuts.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  TrackSplitter,
  drawBetween,
  joinLines,
  cleanCut,
  isTimed,
  drawTrack,
  SEAM_MARGIN,
  TAIL_CHUNK,
} from '../.test-build/trackSplit.mjs';

/** A small seeded generator, so a failure can be replayed. */
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const T0 = Date.parse('2026-12-16T08:00:00Z');
const M_LAT = 1 / 111_320;

/**
 * A route as a receiver records one: driving and crawling, with dropouts,
 * pauses, heartbeats at a stop, isolated spikes, a pair of alternating ones,
 * the odd untimed or unreadable fix. `rate` is how often something happens.
 */
function randomRoute(seed, n, { rate = 0.04, untimed = false } = {}) {
  const r = rng(seed);
  const coords = [], times = [], pauses = [];
  let lon = 100.5, lat = 13.75, t = T0, heading = r() * Math.PI * 2, crawl = false;
  const push = (x, y, tt) => { coords.push([x, y]); times.push(tt); };
  while (coords.length < n) {
    if (r() < 0.02) crawl = !crawl;
    heading += (r() - 0.5) * (crawl ? 2 : 0.3);
    const step = crawl ? 1 + r() * 4 : 8 + r() * 10;   // metres a second
    const roll = r();
    if (roll < rate * 0.2) {
      t += (31 + r() * 120) * 1000;                     // a dropout
    } else if (roll < rate * 0.35) {
      pauses.push(t + 500);                             // a pause, however short
      t += (2 + r() * 60) * 1000;
    } else if (roll < rate * 0.5) {
      for (let k = 0, m = 1 + Math.floor(r() * 4); k < m && coords.length < n; k++) {
        t += 10_000;
        push(lon, lat, t);                              // heartbeats at a stop
      }
      continue;
    } else if (roll < rate * 0.65) {
      t += 1000;
      push(lon + 600 * M_LAT, lat + 400 * M_LAT, t);    // an isolated spike
      continue;
    } else if (roll < rate * 0.75) {
      const far = [lon + 900 * M_LAT, lat];
      for (let k = 0; k < 4 && coords.length < n; k++) {
        t += 1000;
        push(k % 2 ? lon : far[0], k % 2 ? lat : far[1], t);   // alternating
      }
      continue;
    } else if (roll < rate * 0.8) {
      t += 1000;
      coords.push([Number.NaN, lat]);                   // unreadable
      times.push(t);
      continue;
    } else if (roll < rate * 0.85) {
      t += 1000;
      coords.push([lon, lat]);
      times.push(null);                                 // no time
      lon += 3 * M_LAT;
      continue;
    } else if (roll < rate) {
      t += 0;                                           // same second, as SQLite keeps it
    } else {
      t += 1000;
    }
    lon += Math.cos(heading) * step * M_LAT;
    lat += Math.sin(heading) * step * M_LAT;
    push(lon, lat, t);
  }
  return { coords, times: untimed ? null : times, pauses };
}

/** The whole route as one drawing would draw it, in the parts' shape. */
const whole = track => {
  const d = drawTrack(track);
  return { segments: d.segments, bridges: d.bridges };
};

const prefix = (track, n) => ({
  coords: track.coords.slice(0, n),
  times: track.times ? track.times.slice(0, n) : track.times,
  pauses: track.pauses,
});

const cleanCuts = track => {
  const timed = isTimed(track);
  const out = [];
  for (let c = 0; c < track.coords.length; c++) if (cleanCut(track, c, timed)) out.push(c);
  return out;
};

test('a route cut at any clean fix and joined again is the route drawn whole, exactly', () => {
  let checked = 0;
  for (let seed = 1; seed <= 12; seed++) {
    const track = randomRoute(seed, 400, { rate: 0.12 });
    const full = whole(track);
    const cuts = cleanCuts(track);
    assert.ok(cuts.length > 20, `seed ${seed}: ${cuts.length} clean cuts`);
    for (const c of cuts) {
      const joined = joinLines(drawBetween(track, null, c), drawBetween(track, c, null));
      assert.deepEqual(joined, full, `seed ${seed}, cut at ${c}`);
      checked++;
    }
  }
  assert.ok(checked > 500);
});

test('so is a route cut in several places, each part drawn from its own span', () => {
  for (let seed = 20; seed <= 40; seed++) {
    const track = randomRoute(seed, 600, { rate: 0.1 });
    const r = rng(seed);
    const cuts = cleanCuts(track).filter(() => r() < 0.05);
    let lines = { segments: [], bridges: [] };
    let from = null;
    for (const c of [...cuts, null]) {
      lines = joinLines(lines, drawBetween(track, from, c));
      from = c;
    }
    assert.deepEqual(lines, whole(track), `seed ${seed}, cuts ${cuts}`);
  }
});

test('the frozen part ends on the vertex the tail starts from', () => {
  const track = randomRoute(7, 300);
  for (const c of cleanCuts(track)) {
    const frozen = drawBetween(track, null, c), tail = drawBetween(track, c, null);
    assert.deepEqual(frozen.segments.at(-1).at(-1), tail.segments[0][0], `cut at ${c}`);
    assert.ok(frozen.segments.at(-1).length > SEAM_MARGIN && tail.segments[0].length > SEAM_MARGIN);
  }
});

test('a fix near a dropout, a pause, a spike, a stop or an untimed fix is never a cut', () => {
  const step = 10 * M_LAT;
  const line = n => Array.from({ length: n }, (_, i) => [100.5 + i * step, 13.75]);
  const coords = line(40);
  const times = coords.map((_, i) => T0 + i * 1000 + (i >= 20 ? 60_000 : 0));   // dropout between 19 and 20
  const track = { coords, times, pauses: [] };
  for (let c = 17; c <= 22; c++) assert.equal(cleanCut(track, c, true), false, `next to the dropout: ${c}`);
  assert.equal(cleanCut(track, 16, true), true);
  assert.equal(cleanCut(track, 23, true), true);

  const paused = { coords, times: coords.map((_, i) => T0 + i * 1000), pauses: [T0 + 10_500] };
  assert.equal(cleanCut(paused, 10, true), false);
  assert.equal(cleanCut(paused, 13, true), false);
  assert.equal(cleanCut(paused, 14, true), true);

  const spiked = { ...paused, pauses: [], coords: coords.map((c, i) => (i === 30 ? [c[0] + 0.01, c[1]] : c)) };
  assert.equal(cleanCut(spiked, 33, true), false);
  assert.equal(cleanCut(spiked, 34, true), true);

  const stopped = { ...paused, pauses: [], coords: coords.map((c, i) => (i === 30 ? coords[29] : c)) };
  assert.equal(cleanCut(stopped, 27, true), false);
  assert.equal(cleanCut(stopped, 26, true), true);

  const untimedFix = { ...paused, pauses: [], times: paused.times.map((t, i) => (i === 30 ? null : t)) };
  assert.equal(cleanCut(untimedFix, 32, true), false);
  assert.equal(cleanCut(untimedFix, 33, true), false);
  assert.equal(cleanCut(untimedFix, 34, true), true);
  // On a route with no times at all, only the positions are asked about.
  assert.equal(cleanCut({ coords, times: null }, 19, false), true);
});

test('fix by fix, the frozen part and the tail always join into the route drawn whole', () => {
  let advances = 0;
  for (let seed = 50; seed <= 56; seed++) {
    const track = randomRoute(seed, 700, { rate: 0.08 });
    const split = new TrackSplitter(60);
    for (let n = 0; n <= track.coords.length; n++) {
      const out = split.update(prefix(track, n));
      if (out.frozen && !out.rebuilt) advances++;
      // Drawn from scratch only at the start, and when the first time arrives.
      const firstTime = n > 1 && isTimed(prefix(track, n)) !== isTimed(prefix(track, n - 1));
      assert.equal(out.rebuilt, n <= 1 || firstTime, `seed ${seed}, ${n} fixes: extended, not rebuilt`);
      assert.deepEqual(joinLines(split.frozen, out.tail), whole(prefix(track, n)), `seed ${seed}, ${n} fixes`);
    }
  }
  assert.ok(advances > 50, `${advances} chunks frozen`);
});

test('the tail stays short however long the route, and the frozen part is sent once a chunk', () => {
  const track = randomRoute(99, 6000, { rate: 0.03 });
  const split = new TrackSplitter();
  let frozenSends = 0, longestTail = 0;
  for (let n = 1; n <= track.coords.length; n++) {
    const out = split.update(prefix(track, n));
    if (out.frozen) frozenSends++;
    longestTail = Math.max(longestTail, out.tail.segments.reduce((s, l) => s + l.length, 0));
  }
  // Drawn whole on every fix, the last fix alone sent ~6000 vertices.
  assert.ok(longestTail <= TAIL_CHUNK + 2 * SEAM_MARGIN + 20, `longest tail ${longestTail}`);
  assert.ok(frozenSends <= Math.ceil(6000 / TAIL_CHUNK) + 2, `${frozenSends} frozen sends`);
  assert.ok(frozenSends >= 6000 / TAIL_CHUNK - 2, `${frozenSends} frozen sends`);
  const last = split.update(track);
  assert.deepEqual(joinLines(split.frozen, last.tail), whole(track));
});

test('a route replaced, shortened, paused or newly timed is drawn from scratch, and right', () => {
  const a = randomRoute(3, 900), b = randomRoute(4, 300);
  const split = new TrackSplitter(100);
  for (let n = 1; n <= 900; n += 7) split.update(prefix(a, n));
  const check = (track, why) => {
    const out = split.update(track);
    assert.equal(out.rebuilt, true, why);
    assert.ok(out.frozen, `${why}: the frozen part is sent`);
    assert.deepEqual(joinLines(out.frozen, out.tail), whole(track), why);
  };
  check(b, 'another mission');
  check(prefix(b, 150), 'a replay scrubbed back');
  check({ ...b, pauses: [...b.pauses, b.times.at(-1) + 1] }, 'a pause recorded');
  const untimed = { coords: b.coords, times: null, pauses: [] };
  check(untimed, 'times dropped');
  check(b, 'times back');
  // Copies of the same fixes are not the same fixes: drawn again, the same.
  check({ coords: b.coords.map(c => [...c]), times: b.times, pauses: b.pauses }, 'reloaded');
  check({ coords: [], times: [], pauses: [] }, 'a reset');
});

test('a dropout straddling the chunk boundary falls wholly on one side, drawn once', () => {
  // Steady driving, and a dropout right where the tail outgrows its chunk.
  const n = 260, chunk = 100;
  const coords = Array.from({ length: n }, (_, i) => [100.5 + i * 10 * M_LAT, 13.75 + (i % 2) * M_LAT]);
  for (const gapAt of [chunk - 1, chunk, chunk + 1, chunk + 2, chunk + SEAM_MARGIN + 1]) {
    const times = coords.map((_, i) => T0 + i * 1000 + (i >= gapAt ? 90_000 : 0));
    const track = { coords, times, pauses: [] };
    const split = new TrackSplitter(chunk);
    let out;
    for (let k = 1; k <= n; k++) {
      out = split.update(prefix(track, k));
      assert.deepEqual(joinLines(split.frozen, out.tail), whole(prefix(track, k)), `gap at ${gapAt}, ${k} fixes`);
    }
    const bridges = [...split.frozen.bridges, ...out.tail.bridges];
    assert.equal(bridges.length, 1, `gap at ${gapAt}`);
    assert.deepEqual(bridges[0].from, coords[gapAt - 1]);
    assert.deepEqual(bridges[0].to, coords[gapAt]);
  }
});

test('drawn alone, the newest fixes are not the end of the route drawn whole', () => {
  // Why the cut needs its margin: the tail drawn from the cut itself starts a
  // segment there, unsmoothed, where the whole route smooths it.
  const track = randomRoute(5, 300, { rate: 0 });
  const crawl = { ...track, coords: track.coords.map((c, i) => [c[0] + (i % 2) * 2 * M_LAT, c[1]]) };
  const slow = { ...crawl, times: crawl.times.map((_, i) => T0 + i * 4000) };
  const c = cleanCuts(slow)[100];
  const naive = drawTrack({ coords: slow.coords.slice(c), times: slow.times.slice(c), pauses: [] });
  const right = drawBetween(slow, c, null);
  assert.notDeepEqual(naive.segments[0].slice(0, 3), right.segments[0].slice(0, 3));
  assert.deepEqual(joinLines(drawBetween(slow, null, c), right), whole(slow));
});
