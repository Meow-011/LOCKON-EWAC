/**
 * The live map has to admit what it does not know.
 *
 *     npm run test:livemap
 *
 * Why this exists.
 *
 * Every access point on the tactical map was a 5 or 7 pixel dot, and a dot is an
 * assertion. The estimators have published an uncertainty radius and, on a
 * straight pass, a second equally good position on the other side of the road
 * since migration 011; the exported PDF, CSV and KML all print both.
 * `location_error_m`, `geometry_ambiguous` and `location_mirror_lat`/`lon` reached
 * `MapView` on every feature and were never read.
 *
 * So one mission produced two different pictures. On screen, during the survey, a
 * transmitter known to ±90 m that could equally well be across the street looked
 * exactly like one pinned to five metres; in the report afterwards the same radio
 * carried a ring, an AMBIGUOUS flag and a twin. The screen was the confident one,
 * and the screen is what decides where the operator drives next.
 *
 * These tests are mostly about absences, because that is where this goes wrong.
 * A radius too wide to draw, a position with no radius at all, and an access
 * point flagged ambiguous whose second candidate was never stored are three
 * different states, and on a map all three look like a clean dot unless something
 * counts them and says so.
 */
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  RING_LIMIT_M,
  uncertaintyCaveat,
  uncertaintyFeatures,
  FeatureLedger,
  featureSignature,
  FULL_REPLACE_SHARE,
  spreadOffsets,
  spreadRadius,
  FIRST_RING_PX,
  SPACING_PX,
  markSdf,
  markIconName,
  markIconExpression,
  shapeDistance,
  addMarkImages,
  MARK_ICON_PX,
  MARK_ICON_RADIUS,
  groupUnresolved,
  GROUP_SEVERITY_CLASSES,
  SPREAD_DOT_CLASSES,
  apMark,
  HEADING_MIN_SPEED_KMH,
  STILL_SPEED_KMH,
  STILL_AFTER_MS,
  HOLD_RELEASE_FLOORS,
  VEHICLE_HOLD_START,
  displayHeading,
  stepVehicleHold,
  applyFollowZoom,
  followDoubleClickZoom,
  sameLonLat,
} from '../.test-build/liveMap.mjs';

const LAT = 13.7563;
const LON = 100.5018;

function ap(over = {}) {
  return { bssid: 'AA:BB:CC:DD:EE:FF', ssid: 'TEST', latitude: LAT, longitude: LON, ...over };
}

const kinds = (u, kind) => u.features.filter(f => f.properties.kind === kind);

// ── The ring ────────────────────────────────────────────────────────────────

test('a stated radius is drawn as a closed ring around its own dot', () => {
  const u = uncertaintyFeatures([ap({ location_error_m: 40 })]);
  const rings = kinds(u, 'ring');
  assert.equal(rings.length, 1);
  assert.equal(u.noRadius, 0);

  const outline = rings[0].geometry.coordinates[0];
  assert.deepEqual(outline[0], outline[outline.length - 1], 'the ring is not closed');

  // Centred on the access point, at the radius it was given. A degree of
  // longitude is shorter than one of latitude by cos(lat), so one scale for both
  // axes would draw the wrong shape at the wrong size.
  const north = outline[16];
  const east = outline[0];
  const dLat = Math.abs(north[1] - LAT) * 111320;
  const dLon = Math.abs(east[0] - LON) * 111320 * Math.cos((LAT * Math.PI) / 180);
  assert.ok(Math.abs(dLat - 40) < 0.5, `north radius ${dLat}`);
  assert.ok(Math.abs(dLon - 40) < 0.5, `east radius ${dLon}`);
});

test('a radius too wide to draw is counted, not dropped', () => {
  /*
    Drawing every radius was tried on the report figure and produced a solid disc
    with the city underneath it: a real survey puts a hundred and sixty rings
    within a few streets, overlapping hundreds deep, and no fill opacity is low
    enough to survive that. So wide ones are left out — and a map that quietly
    leaves out the widest uncertainties it has is worse than one that draws none,
    because the dots that remain look like the well-measured ones.
  */
  const u = uncertaintyFeatures([
    ap({ bssid: '1', location_error_m: RING_LIMIT_M }),
    ap({ bssid: '2', location_error_m: RING_LIMIT_M + 1 }),
    ap({ bssid: '3', location_error_m: 4000 }),
  ]);
  assert.equal(kinds(u, 'ring').length, 1, 'the limit itself is inclusive');
  assert.equal(u.ringsOmitted, 2);
  assert.match(uncertaintyCaveat(u), /2 radius over 120 m not drawn/);
});

test('no radius at all is its own state', () => {
  /*
    Three rows that all render as a bare dot and mean different things: a null
    column, a column the estimator could not fill, and a zero. None of them is a
    tight position, and on a map where most dots carry a ring the bare ones read
    as the precise ones — the exact inversion of the truth.
  */
  const u = uncertaintyFeatures([
    ap({ bssid: '1' }),
    ap({ bssid: '2', location_error_m: null }),
    ap({ bssid: '3', location_error_m: 0 }),
  ]);
  assert.equal(kinds(u, 'ring').length, 0);
  assert.equal(u.noRadius, 3);
  assert.match(uncertaintyCaveat(u), /3 with no stated radius/);
});

test('an access point with no position is not annotated at all', () => {
  const u = uncertaintyFeatures([
    ap({ latitude: null, location_error_m: 40 }),
    ap({ latitude: 0, longitude: 0, location_error_m: 40 }),
  ]);
  assert.equal(u.features.length, 0);
  // And it is not counted as a position whose radius is missing, because it is
  // not a position.
  assert.equal(u.noRadius, 0);
  assert.equal(uncertaintyCaveat(u), null);
});

// ── The second candidate ────────────────────────────────────────────────────

test('an ambiguous position is drawn twice, joined', () => {
  const u = uncertaintyFeatures([ap({
    location_error_m: 90,
    geometry_ambiguous: 1,
    location_mirror_lat: LAT + 0.0008,
    location_mirror_lon: LON,
    location_mirror_distance_m: 89,
  })]);

  assert.equal(u.ambiguous, 1);
  assert.equal(u.mirrorsDrawn, 1);

  const mirrors = kinds(u, 'mirror');
  const links = kinds(u, 'link');
  assert.equal(mirrors.length, 1);
  assert.equal(links.length, 1);

  /*
    The line is not decoration. Without it an amber ring 90 m from a dot is read
    as another radio on the next street, which is the opposite of what it means:
    it is the same transmitter, in the place the geometry cannot rule out.
  */
  assert.deepEqual(links[0].geometry.coordinates[0], [LON, LAT], 'the link does not start at the dot');
  assert.deepEqual(links[0].geometry.coordinates[1], mirrors[0].geometry.coordinates);

  // The separation travels with both, so the popup can state what the ambiguity
  // costs instead of printing "n/r apart".
  assert.equal(mirrors[0].properties.distanceM, 89);
  assert.equal(links[0].properties.distanceM, 89);

  // The ring belongs to the access point, not to the candidate.
  assert.equal(kinds(u, 'ring').length, 1);
});

test('the ambiguity flag and a stored candidate are independent', () => {
  /*
    `isMirrorAmbiguous` ORs the two columns, and the report's survey map learned
    why: a row can carry mirror coordinates with a null flag, and treating it as a
    confident fix because one column happened to be empty is precisely the failure
    being guarded against.
  */
  const u = uncertaintyFeatures([ap({
    location_error_m: 60,
    geometry_ambiguous: null,
    location_mirror_lat: LAT + 0.0005,
    location_mirror_lon: LON,
  })]);
  assert.equal(u.ambiguous, 1);
  assert.equal(u.mirrorsDrawn, 1);
  // Amber, not grey: which side of the road is undetermined, and that is a
  // different statement from a position that is merely imprecise.
  assert.equal(kinds(u, 'ring')[0].properties.ambiguous, true);
});

test('flagged ambiguous with no candidate recorded says so', () => {
  /*
    The count the report's caption got wrong in the other direction: it claimed
    every ambiguous access point was drawn twice, while a twin is only drawn when
    both mirror coordinates are present and finite, so a reader counting double
    dots found the figure short.

    Here the consequence is worse, because the map is what the operator acts on: a
    single dot for a radio the estimator says could be in two places reads as a
    resolved position. `ambiguous` and `mirrorsDrawn` are therefore separate
    numbers and the difference is stated.
  */
  const u = uncertaintyFeatures([ap({
    location_error_m: 60,
    geometry_ambiguous: 1,
    location_mirror_lat: null,
    location_mirror_lon: null,
  })]);
  assert.equal(u.ambiguous, 1);
  assert.equal(u.mirrorsDrawn, 0);
  assert.equal(kinds(u, 'mirror').length, 0);
  assert.match(uncertaintyCaveat(u), /1 ambiguous with no second candidate recorded/);
});

test('a mirror at 0, 0 is an absent column, not the Atlantic', () => {
  // The old helper turned a NULL into 0, and the map ran a dashed line to the
  // Gulf of Guinea labelled "equally good position".
  const u = uncertaintyFeatures([ap({
    location_error_m: 60,
    geometry_ambiguous: 1,
    location_mirror_lat: 0,
    location_mirror_lon: 0,
  })]);
  assert.equal(u.mirrorsDrawn, 0);
  assert.equal(u.features.filter(f => f.properties.kind !== 'ring').length, 0);
});

// ── What the caveat line is allowed to say ──────────────────────────────────

test('nothing outstanding renders no caveat rather than a reassuring zero', () => {
  /*
    A permanent line reading "0 omitted" is a line the operator stops seeing, and
    the only survey it matters on is the one where it is not zero.
  */
  const u = uncertaintyFeatures([ap({ location_error_m: 30 })]);
  assert.equal(u.ringsOmitted, 0);
  assert.equal(u.noRadius, 0);
  assert.equal(uncertaintyCaveat(u), null);
});

test('every kind of absence appears in the caveat together', () => {
  const u = uncertaintyFeatures([
    ap({ bssid: '1', location_error_m: 900 }),
    ap({ bssid: '2' }),
    ap({ bssid: '3', location_error_m: 50, geometry_ambiguous: 1 }),
  ]);
  const note = uncertaintyCaveat(u);
  assert.match(note, /1 radius over 120 m not drawn/);
  assert.match(note, /1 with no stated radius/);
  assert.match(note, /1 ambiguous with no second candidate recorded/);
});

test('an absence the estimator always produces is named, not reported as a loss', () => {
  /*
    TRACK POSITION publishes no radius for anything. `estimateTrackPosition`
    returns `errorRadiusM: null` by construction -- a weighted average of the
    sighting positions has no uncertainty model behind it -- and `assessGeometry`
    still reports a straight route as mirror-ambiguous, which is true of the route
    while the estimator has no second candidate to offer.

    So on a straight survey using it, *every* access point lands in both counts.
    "47 with no stated radius - 47 ambiguous with no second candidate recorded"
    describes the method the operator chose, not damage to the data, and a caveat
    that says the same alarming thing on every survey is wallpaper by the second
    one.
  */
  const aps = Array.from({ length: 5 }, (_, i) => ap({
    bssid: `0${i}`,
    location_method: 'weighted_centroid',
    location_error_m: null,
    geometry_ambiguous: 1,
  }));
  const u = uncertaintyFeatures(aps);

  assert.equal(u.noRadius, 5);
  assert.equal(u.ambiguous, 5);
  assert.equal(u.mirrorsDrawn, 0);

  const note = uncertaintyCaveat(u);
  assert.match(note, /5 from Track position[^,]*, which states no radius/i);
  assert.match(note, /5 from Track position[^,]*, which offers no second candidate/i);
  // And it does not describe the method's own behaviour as a missing record.
  assert.doesNotMatch(note, /no second candidate recorded/);
});

test('a mixed set does not blame one estimator for the others', () => {
  /*
    The attribution is only honest when one estimator accounts for all of it.
    Here the grid produced a radius for one access point and not for another, which
    is a per-position absence and has to be reported as one.
  */
  const u = uncertaintyFeatures([
    ap({ bssid: '1', location_method: 'weighted_centroid', location_error_m: null }),
    ap({ bssid: '2', location_method: 'bayesian_grid', location_error_m: null }),
  ]);
  assert.equal(u.noRadiusMethod, null);
  assert.match(uncertaintyCaveat(u), /2 with no stated radius/);
});

test('a row that does not name its estimator explains nothing', () => {
  /*
    `locationMethodLabel(null)` is "not recorded", and reading that as the single
    shared estimator would have produced "3 from not recorded, which states no
    radius" -- a missing field offered as the explanation for itself.
  */
  const u = uncertaintyFeatures([
    ap({ bssid: '1', location_error_m: null }),
    ap({ bssid: '2', location_method: 'weighted_centroid', location_error_m: null }),
  ]);
  assert.equal(u.noRadiusMethod, null);
  assert.match(uncertaintyCaveat(u), /2 with no stated radius/);
});

test('an empty or absent list is not an error', () => {
  for (const input of [[], null, undefined]) {
    const u = uncertaintyFeatures(input);
    assert.equal(u.features.length, 0);
    assert.equal(uncertaintyCaveat(u), null);
  }
});

test('the ring limit is the report\'s, not a second opinion', () => {
  // Shared so the live map and the exported figure omit the same radii. Two
  // constants is how the screen and the document came to disagree in the first
  // place.
  assert.equal(RING_LIMIT_M, 120);
});

// ── Sending the map only what changed ─────────────────────────────────────────
//
// The live map handed MapLibre's worker every feature of every ring on every
// batch: 24 MB per batch at 10,000 access points, most of which had not moved.
// The ledger turns the next full set into the smallest diff that produces it.

const dot = (id, lon = LON, lat = LAT, props = {}) =>
  ({ id, type: 'Feature', properties: { bssid: id, ...props }, geometry: { type: 'Point', coordinates: [lon, lat] } });

test('the first batch for a source is a full replacement', () => {
  const plan = new FeatureLedger().plan('src', [dot('a'), dot('b')]);
  assert.equal(plan.kind, 'full');
  assert.equal(plan.data.features.length, 2);
});

test('a batch in which nothing changed sends nothing', () => {
  const ledger = new FeatureLedger();
  ledger.plan('src', [dot('a'), dot('b')]);
  assert.equal(ledger.plan('src', [dot('a'), dot('b')]).kind, 'none');
});

test('only the radio that moved is sent, and one that vanished is removed', () => {
  const ledger = new FeatureLedger();
  const many = Array.from({ length: 10 }, (_, i) => dot(`ap${i}`, LON + i * 1e-4));
  ledger.plan('src', many);
  const next = many.slice(0, 9).map(f => f);            // ap9 is gone
  next[3] = dot('ap3', LON + 3e-4, LAT + 1e-4);          // ap3 moved
  const plan = ledger.plan('src', next);
  assert.equal(plan.kind, 'diff');
  assert.deepEqual(plan.diff.add.map(f => f.id), ['ap3']);
  assert.deepEqual(plan.diff.remove, ['ap9']);
});

test('a changed property is a change, even with the position unchanged', () => {
  const ledger = new FeatureLedger();
  ledger.plan('src', [dot('a', LON, LAT, { rssi: -60 }), dot('b'), dot('c')]);
  const plan = ledger.plan('src', [dot('a', LON, LAT, { rssi: -70 }), dot('b'), dot('c')]);
  assert.deepEqual(plan.kind === 'diff' && plan.diff.add.map(f => f.id), ['a']);
});

test('a ring whose radius changed is a change', () => {
  // Rings are signed by vertex count and two vertices, not stringified whole.
  const ring = r => uncertaintyFeatures([ap({ location_error_m: r })]).features[0];
  assert.notEqual(featureSignature(ring(40)), featureSignature(ring(41)));
  assert.equal(featureSignature(ring(40)), featureSignature(ring(40)));
});

test('past the threshold one replacement is used instead of a diff', () => {
  const ledger = new FeatureLedger();
  const n = 10;
  ledger.plan('src', Array.from({ length: n }, (_, i) => dot(`ap${i}`)));
  const moved = Array.from({ length: n }, (_, i) => dot(`ap${i}`, i < n * FULL_REPLACE_SHARE + 1 ? LON + 1e-3 : LON));
  assert.equal(ledger.plan('src', moved).kind, 'full');
});

test('a recreated source gets everything again', () => {
  // A style switch recreates the sources; a diff against the old one's
  // contents would leave the new one empty.
  const ledger = new FeatureLedger();
  ledger.plan('old', [dot('a')]);
  assert.equal(ledger.plan('new', [dot('a')]).kind, 'full');
});

test('duplicate ids fall back to full replacement for good', () => {
  // A diff against duplicated ids is undefined in MapLibre.
  const ledger = new FeatureLedger();
  ledger.plan('src', [dot('a'), dot('a')]);
  assert.equal(ledger.plan('src', [dot('a'), dot('a')]).kind, 'full');
  assert.equal(ledger.plan('src', [dot('a'), dot('b')]).kind, 'full');
});

// ── SPREAD: unlocated radios fanned out so each can be clicked ────────────────

test('a spread group places every radio, starting at the top of the first ring', () => {
  for (const n of [1, 5, 30, 200]) assert.equal(spreadOffsets(n).length, n);
  const [first] = spreadOffsets(5);
  assert.equal(first.x, 0);
  assert.equal(first.y, -FIRST_RING_PX);
});

test('no two dots of a spread group overlap, however many there are', () => {
  // A dot is 14 px across; anything closer than that is two dots in one place.
  for (const n of [6, 30, 120]) {
    const o = spreadOffsets(n);
    let closest = Infinity;
    for (let i = 0; i < o.length; i++) {
      for (let j = i + 1; j < o.length; j++) closest = Math.min(closest, Math.hypot(o[i].x - o[j].x, o[i].y - o[j].y));
    }
    assert.ok(closest >= 14, `n=${n}: closest pair ${closest.toFixed(1)} px`);
    assert.ok(closest >= SPACING_PX * 0.75 || n <= 6, `n=${n}: spacing collapsed to ${closest.toFixed(1)} px`);
  }
});

test('a larger group reaches further out, ring by ring', () => {
  assert.ok(Math.abs(spreadRadius(5) - FIRST_RING_PX) < 0.2, 'five dots fit on the first ring');
  assert.ok(spreadRadius(30) > spreadRadius(5));
  assert.ok(spreadRadius(200) > spreadRadius(30));
});

// ── The marks: shape images, the second candidate, the unlocated groups ─────

const SHAPES = ['diamond', 'triangle', 'square', 'circle'];
/** The alpha (0..1) of the distance field at image pixel (col, row). */
const alphaAt = (img, col, row) => img.data[(row * img.width + col) * 4 + 3] / 255;
const centre = MARK_ICON_PX / 2;

test('each shape is a distance field: solid inside, the edge at 0.75, empty well outside', () => {
  for (const shape of SHAPES) {
    const img = markSdf(shape);
    assert.equal(img.width, MARK_ICON_PX);
    assert.equal(img.height, MARK_ICON_PX);
    assert.equal(img.data.length, MARK_ICON_PX * MARK_ICON_PX * 4);
    assert.equal(alphaAt(img, centre, centre), 1, `${shape}: the centre is not inside`);
    // Every border pixel is beyond the six pixels a halo can reach, so no shape
    // is clipped by the edge of its image.
    for (let i = 0; i < MARK_ICON_PX; i++) {
      for (const [c, r] of [[i, 0], [i, MARK_ICON_PX - 1], [0, i], [MARK_ICON_PX - 1, i]]) {
        assert.equal(alphaAt(img, c, r), 0, `${shape}: touches its border at ${c},${r}`);
      }
    }
  }
  // MapLibre's edge is alpha 0.75: a circle's radius lands there.
  assert.ok(Math.abs(shapeDistance('circle', MARK_ICON_RADIUS, 0)) < 1e-9);
});

test('the four shapes are four different images, and a triangle points up', () => {
  const sig = shape => Array.from(markSdf(shape).data.filter((_, i) => i % 4 === 3)).join(',');
  assert.equal(new Set(SHAPES.map(sig)).size, 4);
  // Up the middle: the apex is inside the triangle, the same distance down is outside it.
  assert.ok(shapeDistance('triangle', 0, -12) < 0, 'the apex is not at the top');
  assert.ok(shapeDistance('triangle', 0, 12) > 0);
  // A diamond is a square stood on its corner.
  assert.ok(shapeDistance('diamond', 0, -11) < 0 && shapeDistance('square', 0, -11) > 0);
  assert.ok(shapeDistance('square', 8, 8) < 0 && shapeDistance('diamond', 8, 8) > 0);
});

test('a hollow mark is an outline: empty in the middle, solid on the edge', () => {
  for (const shape of SHAPES) {
    const img = markSdf(shape, true);
    // Well short of the 0.75 edge, and of where a halo starts: nothing is drawn there.
    assert.ok(alphaAt(img, centre, centre) < 0.5, `${shape}: the hollow mark is filled`);
    // Somewhere along the row through the centre the outline is solid.
    const row = Array.from({ length: MARK_ICON_PX }, (_, c) => alphaAt(img, c, centre));
    // Inside the 0.75 edge is drawn; the band peaks at 0.75 + 1.5/8.
    assert.ok(Math.max(...row) > 0.8, `${shape}: no outline crosses the middle row`);
  }
  assert.equal(markIconName('square'), 'ap-mark-square');
  assert.equal(markIconName('square', true), 'ap-mark-square-hollow');
  assert.deepEqual(markIconExpression(true), ['concat', 'ap-mark-', ['coalesce', ['get', 'shape'], 'circle'], '-hollow']);
});

test('the images are registered once per style, as distance fields, and put back when lost', () => {
  const images = new Map();
  const handlers = {};
  const map = {
    hasImage: id => images.has(id),
    addImage: (id, image, options) => {
      if (images.has(id)) throw new Error(`duplicate ${id}`);
      images.set(id, { image, options });
    },
    on: (event, fn) => { (handlers[event] ??= []).push(fn); },
  };
  addMarkImages(map);
  addMarkImages(map);
  assert.equal(images.size, 8);
  for (const { options } of images.values()) assert.equal(options.sdf, true);
  assert.equal(handlers.styleimagemissing.length, 1, 'a listener per call would pile up');

  // A style swap drops them; a missing image named like a mark is put back,
  // and one that is not a mark is left to whoever owns it.
  images.clear();
  handlers.styleimagemissing[0]({ id: 'ap-mark-triangle-hollow' });
  handlers.styleimagemissing[0]({ id: 'some-basemap-icon' });
  assert.deepEqual([...images.keys()], ['ap-mark-triangle-hollow']);
  addMarkImages(map);
  assert.equal(images.size, 8);
});

test('the second candidate carries its access point\'s mark, to be drawn hollow', () => {
  const twin = ap({
    encryption: 'OPEN', geometry_ambiguous: 1,
    location_mirror_lat: LAT + 0.0008, location_mirror_lon: LON, location_mirror_distance_m: 89,
  });
  const u = uncertaintyFeatures([twin], { markOf: a => apMark(a) });
  const [mirror] = kinds(u, 'mirror');
  assert.equal(mirror.properties.shape, 'triangle');
  assert.equal(mirror.properties.severity, 'CRITICAL');
  // Without a mark it is the neutral circle, not a guess.
  const [plain] = kinds(uncertaintyFeatures([twin]), 'mirror');
  assert.deepEqual([plain.properties.shape, plain.properties.severity], ['circle', 'INFO']);
});

test('an unlocated group is coloured by its worst member, and stays a circle', () => {
  const here = { latitude: LAT, longitude: LON, location_resolved: false };
  const groups = groupUnresolved([
    { ...here, bssid: '01', encryption: 'WPA2' },
    { ...here, bssid: '02', rogue_verdict: 'SUSPECTED', encryption: 'WPA2' },
    { ...here, bssid: '03', encryption: 'WPA2' },
  ], a => apMark(a));
  assert.equal(groups.length, 1);
  assert.equal(groups[0].worst, apMark({ rogue_verdict: 'SUSPECTED' }).severity);
  assert.equal(groups[0].risk, groups[0].aps.filter(a => a.isHighRisk).length);
  assert.deepEqual(groups[0].aps.map(a => a.severity), ['INFO', groups[0].worst, 'INFO']);

  const quiet = groupUnresolved([{ ...here, bssid: '04', encryption: 'WPA2' }], a => apMark(a));
  assert.equal(quiet[0].worst, 'INFO');
  // Every level has its own classes, written out for Tailwind, and none is green for "none".
  for (const table of [GROUP_SEVERITY_CLASSES, SPREAD_DOT_CLASSES]) {
    assert.deepEqual(Object.keys(table).sort(), ['CRITICAL', 'HIGH', 'INFO', 'LOW', 'MEDIUM']);
    assert.ok(!table.INFO.includes('risk-'), 'no finding is drawn as a level');
  }
});

/*
  The vehicle on the live map: which way it points, where it is held while
  stopped, and how the map zooms while following it. Display only -- none of it
  reaches the track or the database. The component side is
  tests/components/mapFollow.test.tsx.
*/
const M_LAT = 1 / 111320;
const P0 = [LON, LAT];
const north = (m) => [LON, LAT + m * M_LAT];

test('the heading is believed from walking pace up, and held below it', () => {
  assert.equal(HEADING_MIN_SPEED_KMH, 5);
  assert.equal(displayHeading(90, 30, null), 90);
  assert.equal(displayHeading(90, HEADING_MIN_SPEED_KMH, 10), 90);
  // Parked: the course over ground is the receiver's noise, or 0 for a sentence with none.
  assert.equal(displayHeading(0, 1, 90), 90);
  assert.equal(displayHeading(213, 4.9, 90), 90);
  // Nothing worth drawing yet stays nothing, which the marker draws as north.
  assert.equal(displayHeading(213, 0, null), null);
  // No heading reported keeps the last one, at any speed.
  assert.equal(displayHeading(null, 40, 90), 90);
  assert.equal(displayHeading(Number.NaN, 40, 90), 90);
  // A receiver that never reports speed would freeze the icon for the whole drive if held.
  assert.equal(displayHeading(120, null, 90), 120);
  // Drawn as a bearing.
  assert.equal(displayHeading(-90, 30, null), 270);
  assert.equal(displayHeading(370, 30, null), 10);
});

test('a stopped vehicle is held after three slow seconds, at where it stood, through a hop past the floor', () => {
  assert.equal(STILL_SPEED_KMH, 2);
  assert.equal(STILL_AFTER_MS, 3000);
  const floorM = 5;
  let s = stepVehicleHold(VEHICLE_HOLD_START, { at: P0, speedKmh: 20, floorM, now: 0 });
  assert.deepEqual(s.shown, P0);
  s = stepVehicleHold(s, { at: P0, speedKmh: 1.5, floorM, now: 1000 });
  assert.equal(s.slowSince, 1000);
  // Slow, but not for long enough: a hop still shows.
  const early = stepVehicleHold(s, { at: north(8), speedKmh: 0.5, floorM, now: 3999 });
  assert.deepEqual(early.shown, north(8));
  assert.equal(early.held, false);
  // Three seconds on: the hop is the step that starts the hold, and is not what is held.
  s = stepVehicleHold(s, { at: north(8), speedKmh: 0.5, floorM, now: 4000 });
  assert.equal(s.held, true);
  assert.deepEqual(s.shown, P0);
  // Held for as long as it scatters inside two floors, slow or not reporting.
  s = stepVehicleHold(s, { at: north(-6), speedKmh: 3, floorM, now: 9000 });
  s = stepVehicleHold(s, { at: north(9.9), speedKmh: null, floorM, now: 12000 });
  assert.deepEqual([s.shown, s.held], [P0, true]);
});

test('the hold lets go on a walking-pace speed, or a move of two floors, and is taken again where it stopped', () => {
  const floorM = 5;
  const held = { shown: P0, held: true, slowSince: 0 };
  const off = stepVehicleHold(held, { at: north(6), speedKmh: HEADING_MIN_SPEED_KMH, floorM, now: 10_000 });
  assert.deepEqual([off.shown, off.held, off.slowSince], [north(6), false, null]);

  // Rolled forward with the speed reading still low: two floors is real.
  assert.equal(HOLD_RELEASE_FLOORS, 2);
  const rolled = stepVehicleHold(held, { at: north(10.5), speedKmh: 1, floorM, now: 10_000 });
  assert.deepEqual([rolled.shown, rolled.held], [north(10.5), false]);
  // Still slow, and long since: the next scatter is held at the new place.
  const again = stepVehicleHold(rolled, { at: north(16), speedKmh: 1, floorM, now: 11_000 });
  assert.deepEqual([again.shown, again.held], [north(10.5), true]);

  // The floor is the fix's: 12 m at HDOP 4 (floor 20 m) is scatter, at HDOP 1 (5 m) it is a move.
  assert.equal(stepVehicleHold(held, { at: north(12), speedKmh: 0, floorM: 20, now: 10_000 }).held, true);
  assert.equal(stepVehicleHold(held, { at: north(12), speedKmh: 0, floorM: 5, now: 10_000 }).held, false);
});

test('no speed is no evidence of stopping, and no fix is no vehicle', () => {
  let s = VEHICLE_HOLD_START;
  for (let i = 0; i < 10; i++) {
    s = stepVehicleHold(s, { at: north(i * 6), speedKmh: null, floorM: 5, now: i * 1000 });
    assert.deepEqual([s.shown, s.held, s.slowSince], [north(i * 6), false, null]);
  }
  const held = { shown: P0, held: true, slowSince: 0 };
  assert.deepEqual(stepVehicleHold(held, { at: null, speedKmh: 0, floorM: 5, now: 1 }), VEHICLE_HOLD_START);
  assert.equal(sameLonLat(P0, [LON, LAT]), true);
  assert.equal(sameLonLat(P0, north(1)), false);
  assert.equal(sameLonLat(null, null), true);
  assert.equal(sameLonLat(P0, null), false);
});

test('following zooms around the centre, and the scroll handler is switched off first or the option is ignored', () => {
  // MapLibre's scroll handler returns from `enable` when already enabled; the pinch one sets its option every time.
  const handler = (returnsIfEnabled) => {
    const h = {
      mode: 'pointer',
      enable(o) { if (returnsIfEnabled && h.mode !== 'off') return; h.mode = o?.around === 'center' ? 'center' : 'pointer'; },
      disable() { h.mode = 'off'; },
    };
    return h;
  };
  const map = {
    scrollZoom: handler(true),
    touchZoomRotate: handler(false),
    doubleClickZoom: { on: true, enable() { this.on = true; }, disable() { this.on = false; } },
  };
  const state = () => [map.scrollZoom.mode, map.touchZoomRotate.mode, map.doubleClickZoom.on];
  applyFollowZoom(map, true);
  assert.deepEqual(state(), ['center', 'center', false]);
  applyFollowZoom(map, true);
  assert.deepEqual(state(), ['center', 'center', false]);
  applyFollowZoom(map, false);
  assert.deepEqual(state(), ['pointer', 'pointer', true]);
  applyFollowZoom(map, true);
  assert.deepEqual(state(), ['center', 'center', false]);
  // The double click it stands in for: in by one level, out with Shift.
  assert.equal(followDoubleClickZoom(14, false), 15);
  assert.equal(followDoubleClickZoom(14, true), 13);
});
