/**
 * Tests for the survey map's live read on the route.
 *
 *     npm run test:routeadvice
 *
 * Why this exists.
 *
 * A straight road leaves every access point beside it with two equally good
 * positions, and a parked rig leaves no baseline at all. The report said so
 * after the drive, and Settings assessed the route on a page nobody has open
 * while driving. This says it on the map while the street that would resolve
 * it is still ahead. What matters most: **silence when there is nothing to
 * do** -- a banner that is always there is one nobody reads.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { routeAdvice, recentRouteState, RECENT_PATH_POINTS, STATIONARY_AFTER_MS } from '../.test-build/routeAdvice.mjs';

const LAT0 = 13.75, LON0 = 100.5;
const M = 1 / 111320;

/** A path of n fixes, [lon, lat], from a function of the index to metres east/north. */
function path(n, f) {
  return Array.from({ length: n }, (_, i) => {
    const [e, nth] = f(i);
    return [LON0 + e * M, LAT0 + nth * M];
  });
}
const parked = path(30, i => [(i % 3) - 1, (i % 2) - 0.5]);
const straight = path(30, i => [i * 10, 0]);
const corner = path(30, i => (i < 15 ? [i * 10, 0] : [140, (i - 14) * 10]));

const ap = (extra = {}) => ({ latitude: LAT0, longitude: LON0, geometry_ambiguous: 0, ...extra });

test('the recent route is classified the way Settings classifies the whole one', () => {
  assert.equal(recentRouteState([]), 'no-data');
  assert.equal(recentRouteState(parked), 'stationary');
  assert.equal(recentRouteState(straight), 'line');
  assert.equal(recentRouteState(corner), 'shaped');
});

test('only the last stretch counts: an old corner does not excuse a straight road now', () => {
  const longStraightAfterCorner = [...corner, ...path(RECENT_PATH_POINTS, i => [140, 150 + i * 10])];
  assert.equal(recentRouteState(longStraightAfterCorner), 'line');
});

test('ambiguous positions on a straight road ask for a turn', () => {
  const r = routeAdvice([ap({ geometry_ambiguous: 1 }), ap(), ap({ location_resolved: false })], straight);
  assert.equal(r.positioned, 3);
  assert.equal(r.ambiguous, 2);
  assert.match(r.advice, /turn or a parallel street/);
});

test('parked with positions says moving is what helps', () => {
  assert.match(routeAdvice([ap()], parked).advice, /Stationary/);
});

test('nothing to say when every position is resolved, or nothing is positioned', () => {
  assert.equal(routeAdvice([ap(), ap()], straight).advice, null);
  assert.equal(routeAdvice([{ latitude: null, longitude: null, geometry_ambiguous: 1 }], straight).advice, null);
  assert.equal(routeAdvice([], parked).advice, null);
});

test('a rig parked after a drive is stationary, though its last points are the drive', () => {
  // The route grows only on movement, so parking adds no points and the last
  // sixty were still the corner just driven: it read 'shaped', never stationary.
  const now = 1_000_000;
  const parkedAfter = routeAdvice([ap()], corner, { lastMovedAt: now - STATIONARY_AFTER_MS, now });
  assert.equal(parkedAfter.recent, 'stationary');
  assert.match(parkedAfter.advice, /Stationary/);
  // Still moving: the shape of the route decides, as before.
  assert.equal(routeAdvice([ap()], corner, { lastMovedAt: now - 2000, now }).recent, 'shaped');
  // No route yet says nothing, however long it has been.
  assert.equal(recentRouteState([], STATIONARY_AFTER_MS * 10), 'no-data');
});

test('a stop\'s heartbeat repeats do not push the drive out of the recent window', () => {
  // A stopped rig repeats its last point every heartbeat so the track does not
  // read as a dropout; a long stop is then many copies of one point, which on
  // their own would look like no baseline at all once the rig drives on.
  const last = corner[corner.length - 1];
  const stopped = [...corner, ...Array.from({ length: RECENT_PATH_POINTS * 2 }, () => [last[0], last[1]])];
  assert.equal(recentRouteState(stopped), 'shaped');
});
