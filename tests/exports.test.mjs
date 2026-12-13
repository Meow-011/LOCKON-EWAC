/**
 * The three text exports, and what they are allowed to place on a map.
 *
 *     npm run test:exports
 *
 * Why this exists.
 *
 * The CSV, the KML and the GeoJSON are what a client actually receives alongside
 * the PDF, and until now the only one with any coverage was the zip container the
 * KML travels inside — `tests/kmz.test.mjs` packs the literal `<kml>hello</kml>`.
 * Nothing had ever asserted a placemark, a coordinate, an escape, or which access
 * points were in the file at all.
 *
 * The first thing this found is why it was worth writing. Each export decided
 * separately whether an access point had a position, and they did not agree:
 *
 *   - KML filtered on `coordinatePair`, which rejects exactly `0, 0` — the value
 *     a NULL column decays into — and anything out of range;
 *   - GeoJSON filtered on `typeof === 'number' && Number.isFinite`, so it placed
 *     that access point in the Gulf of Guinea;
 *   - CSV did not filter at all and printed `0.000000, 0.000000` as a coordinate.
 *
 * One archive, three documents, three different sets of located transmitters. The
 * rule lives in `apRows.ts` now and these tests hold all three to it.
 */
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  apExportRows,
  positionedRows,
  exportBaseName,
  buildCsv,
  buildKml,
  buildGeoJson,
  PROVENANCE_LABEL,
  provenanceOf,
} from '../.test-build/exports.mjs';

const AP = (over = {}) => ({
  bssid: 'AA:BB:CC:DD:EE:01',
  ssid: 'TEST-NET',
  encryption: 'WPA2',
  latitude: 13.7563,
  longitude: 100.5018,
  ...over,
});

function wirelessReport(aps, over = {}) {
  return {
    id: 'WIFI-1',
    targetName: 'Test Survey',
    type: 'WIFI_WARDRIVE',
    timestamp: '2026-01-01T00:00:00Z',
    simulated: false,
    rawData: { accessPoints: aps, pathCoords: [] },
    ...over,
  };
}

// ── One rule for what counts as a position ──────────────────────────────────

test('exactly 0, 0 is an absent column in every export, not the Atlantic', () => {
  /*
    The defect this file was written for. A NULL latitude read as 0 is the single
    most common way a coordinate goes wrong in this codebase — the survey map once
    drew 189 access points into the Gulf of Guinea over it — and two of the three
    exports still placed it.
  */
  const report = wirelessReport([
    AP({ bssid: 'AA:BB:CC:DD:EE:01', latitude: 0, longitude: 0 }),
    AP({ bssid: 'AA:BB:CC:DD:EE:02' }),
  ]);

  assert.equal(positionedRows(report).length, 1, 'the 0,0 row was treated as placed');

  const geo = buildGeoJson(report);
  assert.equal(geo.features.length, 1);
  assert.deepEqual(geo.features[0].geometry.coordinates, [100.5018, 13.7563]);

  const kml = buildKml(report);
  assert.equal((kml.match(/<Placemark>/g) ?? []).length, 1);
  assert.doesNotMatch(kml, /0\.000000,0\.000000/);

  // The CSV keeps the row — it is an inventory — but states no coordinate for it.
  const csv = buildCsv(report);
  const rows = csv.trim().split('\n');
  const zeroRow = rows.find(r => r.includes('EE:01'));
  assert.ok(zeroRow, 'the unplaced access point was dropped from the inventory');
  assert.doesNotMatch(zeroRow, /0\.000000/, 'the CSV printed 0,0 as a measurement');
});

test('an out-of-range coordinate is not a position either', () => {
  // A corrupted row that survives `finiteNumber` still has to be kept off a map.
  const report = wirelessReport([AP({ latitude: 95, longitude: 200 })]);
  assert.equal(positionedRows(report).length, 0);
  assert.equal(buildKml(report), null);
  assert.equal(buildGeoJson(report), null);
});

test('a single zero component is a real place', () => {
  // The equator and the prime meridian are not absences.
  for (const over of [{ latitude: 0 }, { longitude: 0 }]) {
    const report = wirelessReport([AP(over)]);
    assert.equal(positionedRows(report).length, 1, JSON.stringify(over));
  }
});

test('nothing placed produces no document rather than an empty one', () => {
  /*
    Null, not an empty `FeatureCollection` or a `<kml>` with no placemarks: an
    empty map reads as "nothing was there", and the caller has to be able to say
    "nothing could be located" instead.
  */
  const report = wirelessReport([AP({ latitude: null, longitude: null })]);
  assert.equal(buildKml(report), null);
  assert.equal(buildGeoJson(report), null);
});

// ── The KML document ────────────────────────────────────────────────────────

test('an SSID cannot close a tag', () => {
  /*
    An SSID is text chosen by whoever owns the access point. This one is a valid
    network name and a KML injection at the same time.
  */
  const nasty = ']]></name><Placemark><name>INJECTED</name></Placemark><name>';
  const kml = buildKml(wirelessReport([AP({ ssid: nasty })]));
  assert.doesNotMatch(kml, /INJECTED<\/name><\/Placemark>/);
  assert.equal((kml.match(/<Placemark>/g) ?? []).length, 1, 'a second placemark was injected');
  assert.match(kml, /&lt;Placemark&gt;/, 'the angle brackets were not escaped');
});

test('coordinates are written longitude first, as KML requires', () => {
  // The one ordering mistake that produces a plausible-looking map in the wrong
  // hemisphere, and the reason this is asserted rather than eyeballed.
  const kml = buildKml(wirelessReport([AP()]));
  assert.match(kml, /<coordinates>100\.501800,13\.756300,0<\/coordinates>/);
});

test('an ambiguous access point is drawn twice and joined', () => {
  /*
    The second placemark is the same transmitter in the place the survey geometry
    cannot rule out. A document that draws only one of the two is asserting a coin
    flip, and one that draws the second without the line joining them is claiming
    a radio that does not exist.
  */
  const report = wirelessReport([AP({
    geometry_ambiguous: 1,
    location_mirror_lat: 13.7571,
    location_mirror_lon: 100.5018,
    location_mirror_distance_m: 89,
  })]);
  const kml = buildKml(report);
  // Three placemarks, not two: KML has no bare geometry, so the line joining the
  // pair is a placemark of its own. Counted by geometry rather than by element,
  // which is the distinction that matters -- two *points* is the claim.
  assert.equal((kml.match(/<Point>/g) ?? []).length, 2, 'the second candidate was not drawn');
  assert.equal((kml.match(/<LineString>/g) ?? []).length, 1, 'the two candidates were not joined');
  assert.equal((kml.match(/<Placemark>/g) ?? []).length, 3);
  assert.match(kml, /89(\.0)? m/, 'the separation was not stated');
});

test('a mirror flag with no stored candidate draws one placemark, not two', () => {
  // `geometry_ambiguous` and the coordinates are independent columns; a flag on
  // its own is not a second position and must not become one.
  const kml = buildKml(wirelessReport([AP({ geometry_ambiguous: 1 })]));
  assert.equal((kml.match(/<Point>/g) ?? []).length, 1);
  assert.doesNotMatch(kml, /<LineString>/);
});

// ── The GeoJSON document ────────────────────────────────────────────────────

test('the collection carries the model behind its own coordinates', () => {
  /*
    A consumer weighing a radius needs the path-loss model that produced it, and
    will not have this application to hand.
  */
  const geo = buildGeoJson(wirelessReport([AP()]));
  assert.equal(geo.type, 'FeatureCollection');
  assert.ok(geo.properties.localization, 'no localization methodology was stated');
  assert.match(String(geo.properties.methodology), /@/, 'no rule set version');
  assert.equal(geo.properties.report_id, 'WIFI-1');
});

test('GeoJSON is longitude, latitude — the opposite of how it is usually said', () => {
  const geo = buildGeoJson(wirelessReport([AP()]));
  assert.deepEqual(geo.features[0].geometry.coordinates, [100.5018, 13.7563]);
});

// ── The CSV ─────────────────────────────────────────────────────────────────

test('a quote in an SSID does not shift every following column', () => {
  const csv = buildCsv(wirelessReport([AP({ ssid: 'HOME "GUEST" NET' })]));
  const header = csv.trim().split('\n')[0].split(',').length;
  const row = csv.trim().split('\n')[1];
  // Counting commas outside quotes is the point: a naive writer produces more
  // fields than the header has.
  let fields = 1, inQuotes = false;
  for (const ch of row) {
    if (ch === '"') inQuotes = !inQuotes;
    else if (ch === ',' && !inQuotes) fields++;
  }
  assert.equal(fields, header, 'the row and the header disagree about column count');
});

test('an SSID is not handed to a spreadsheet as a program', () => {
  // The cell is chosen by whoever owns the access point.
  const csv = buildCsv(wirelessReport([AP({ ssid: '=cmd|\' /C calc\'!A0' })]));
  const row = csv.trim().split('\n')[1];
  assert.doesNotMatch(row, /(^|,)"?=cmd/, 'a formula reached the cell unneutralised');
});

test('the filename is derived from the archive, not invented', () => {
  assert.equal(
    exportBaseName({ targetName: 'Sukhumvit / Soi 11', id: 'WIFI-9' }),
    'Sukhumvit_Soi_11_WIFI-9'
  );
});

test('every row carries the rule set\'s verdict, not a second opinion', () => {
  const rows = apExportRows(wirelessReport([AP({ encryption: 'WEP' })]));
  assert.equal(rows.length, 1);
  assert.ok(rows[0].findings.length > 0);
  // WEP is CRITICAL in this rule set, not HIGH -- the export must report what the
  // rule set says rather than a severity chosen at the call site.
  assert.equal(rows[0].worst.severity, 'CRITICAL');
  // This AP carries no rogue verdict: nothing scored it, and the export says
  // so rather than CLEAR. See the NOT SCORED tests below.
  assert.equal(rows[0].verdict, 'NOT SCORED');
});

test('a LAN row carries what the inspections found, as the PDF does', () => {
  /*
    Host rows were scored on their ports alone, so an unauthenticated Redis the
    inspection proved was CRITICAL in the PDF and on screen and INFO here.
  */
  const csv = buildCsv({
    id: 'SCAN-1', targetName: '10.0.0.0/24', type: 'INTRUSION', timestamp: 0, simulated: false,
    rawData: {
      hosts: [{ ip: '10.0.0.7', hostname: 'cache', os: 'Linux', open_ports: [] }],
      serviceObservations: [{ target: '10.0.0.7', findings: [{ code: 'redis_no_auth', port: 6379 }] }],
    },
  });
  const [header, row] = csv.trim().split(/\r?\n/);
  const unquote = line => line.split('","').map(c => c.replace(/^"|"$/g, ''));
  const cols = unquote(header);
  const cells = unquote(row);
  assert.equal(cells[cols.indexOf('SEVERITY')], 'CRITICAL');
  assert.match(cells[cols.indexOf('FINDINGS')], /Redis accepts unauthenticated commands/);
});

// ── Times a machine reads ───────────────────────────────────────────────────

test('first_seen and last_seen leave as UTC with a Z, not as a bare local-looking stamp', () => {
  /*
    `first_seen` is SQLite's datetime('now'): UTC written with no zone. It went
    out as written, so a spreadsheet or a GIS tool read 10:00 UTC as 10:00 local
    and every sighting moved by the machine's offset.
  */
  const report = wirelessReport([AP({ first_seen: '2026-12-08 10:00:00', last_seen: '2026-12-08 10:05:30' })]);

  const csv = buildCsv(report);
  assert.ok(csv.includes('2026-12-08T10:00:00Z'), 'CSV first_seen is not ISO UTC');
  assert.ok(csv.includes('2026-12-08T10:05:30Z'), 'CSV last_seen is not ISO UTC');
  assert.ok(!csv.includes('2026-12-08 10:00:00'), 'CSV still carries the zoneless stamp');

  const props = buildGeoJson(report).features[0].properties;
  assert.equal(props.first_seen, '2026-12-08T10:00:00Z');
  assert.equal(props.last_seen, '2026-12-08T10:05:30Z');
  assert.match(buildGeoJson(report).properties.exported_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);

  const kml = buildKml(report);
  assert.ok(kml.includes('First seen: 2026-12-08T10:00:00Z'), 'KML first_seen is not ISO UTC');
  assert.match(kml, /exported \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\./);
});

test('a stamp that is not a time is kept as written, and an absent one stays absent', () => {
  const report = wirelessReport([AP({ first_seen: 'garbled', last_seen: null })]);
  const props = buildGeoJson(report).features[0].properties;
  assert.equal(props.first_seen, 'garbled');
  assert.equal(props.last_seen, null);
  assert.ok(buildKml(report).includes('Last seen: n/r'));
});

// ── Not scored is not clear ──────────────────────────────────────────────────
//
// An AP the rogue scorer never assessed (an older or imported archive) exported
// as ROGUE_VERDICT CLEAR in all three formats, while the PDF printed "-" for it.

test('an AP nobody scored exports as NOT SCORED in every format', () => {
  const report = wirelessReport([AP()]);
  assert.match(buildCsv(report), /"NOT SCORED"/);
  assert.match(buildKml(report), /Rogue-AP verdict: NOT SCORED/);
  assert.equal(buildGeoJson(report).features[0].properties.rogue_verdict, 'NOT SCORED');
});

test('an AP the scorer cleared still exports as CLEAR', () => {
  const rows = apExportRows(wirelessReport([AP({ rogue_verdict: 'CLEAR', rogue_score: 0 })]));
  assert.equal(rows[0].verdict, 'CLEAR');
});

// ── Unresolved is not ambiguous ──────────────────────────────────────────────
//
// An estimate that could not place the AP at all also carries
// geometry_ambiguous = 1. The exports read only that flag, so an AP heard while
// parked was named "[CANDIDATE A OF 2]", described as on a straight route, and
// pointed at a mirror position that was null.

const parked = () => AP({ location_resolved: false, geometry_ambiguous: 1, location_mirror_lat: null, location_mirror_lon: null });

test('an unresolved AP is not called one of two candidates in the KML', () => {
  const kml = buildKml(wirelessReport([parked()]));
  assert.doesNotMatch(kml, /CANDIDATE A OF 2/);
  assert.doesNotMatch(kml, /ONE OF TWO CANDIDATES/);
  assert.match(kml, /NO POSITION DERIVED/);
});

test('the GeoJSON says an unresolved position was not derived', () => {
  const props = buildGeoJson(wirelessReport([parked()])).features[0].properties;
  assert.equal(props.location_resolved, false);
  assert.equal(props.geometry_ambiguous, 0);
  assert.match(props.position_caveat, /NO POSITION DERIVED/);
  assert.doesNotMatch(props.position_caveat, /mirror_latitude/);
});

// A hotspot that travelled with the rig carries the receiver's coordinate. No
// export may place it; the CSV keeps the row, with its findings, and no position.
const tether = () => AP({ location_resolved: false, location_moving: true, location_error_m: null });

test('an AP that moved with the rig is not placed in any export, and keeps its row', () => {
  const report = wirelessReport([tether()]);
  assert.equal(apExportRows(report)[0].fix, null);
  assert.equal(buildKml(report), null, 'nothing to place, so no KML');
  assert.equal(buildGeoJson(report), null);
  const [header, row] = buildCsv(report).trim().split(/\r?\n/).filter(l => !l.startsWith('#'));
  const cols = csvCells(header), cells = csvCells(row);
  assert.equal(cells[cols.indexOf('LOCATION_RESOLVED')], '0');
  assert.equal(cells[cols.indexOf('LATITUDE')], '');
  assert.match(row, /MOVES WITH THE RIG/);
});

// Every CSV cell is quoted; none of these fixtures puts a quote inside one.
const csvCells = line => line.slice(1, -1).split('","');

test('the CSV carries LOCATION_RESOLVED', () => {
  const [header, row] = buildCsv(wirelessReport([parked()])).trim().split(/\r?\n/).filter(l => !l.startsWith('#'));
  const cols = csvCells(header);
  const at = cols.indexOf('LOCATION_RESOLVED');
  assert.ok(at >= 0, 'no LOCATION_RESOLVED column');
  assert.equal(csvCells(row)[at], '0');
  assert.equal(csvCells(row)[cols.indexOf('GEOMETRY_AMBIGUOUS')], '0');
});

test('a resolved AP still reads LOCATION_RESOLVED 1', () => {
  const [header, row] = buildCsv(wirelessReport([AP({ location_resolved: true })])).trim().split(/\r?\n/).filter(l => !l.startsWith('#'));
  assert.equal(csvCells(row)[csvCells(header).indexOf('LOCATION_RESOLVED')], '1');
});

test('the CSV carries the PDF\'s position codes beside the notes they stand for', () => {
  // The PDF prints a caveat as a code (legend under POSITIONS); the sentence and
  // its figures are here, so a row in the report can be found and read in full.
  const rows = buildCsv(wirelessReport([
    parked(),
    AP({ bssid: 'AA:BB:CC:DD:EE:02', location_error_m: 40, location_notes: ['Solver stopped after 50 iterations; treat the position as approximate.'] }),
    AP({ bssid: 'AA:BB:CC:DD:EE:03', location_error_m: 40 }),
  ])).trim().split(/\r?\n/).filter(l => !l.startsWith('#'));
  const cols = csvCells(rows[0]);
  const codes = cols.indexOf('POSITION_CODES');
  assert.ok(codes >= 0, 'no POSITION_CODES column');
  assert.equal(cols[codes + 1], 'POSITION_NOTES', 'the codes are not beside the notes');
  assert.deepEqual(rows.slice(1).map(r => csvCells(r)[codes]), ['S', 'A', '']);
  assert.match(csvCells(rows[2])[codes + 1], /treat the position as approximate/);
});

// ── Provenance ──────────────────────────────────────────────────────────────
//
// The exports read `simulated` alone, so an imported archive left as FIELD and
// "live hardware" while the PDF cover called it imported, not gathered by this
// rig. One rule now names it in every output.

const sourceOf = (report) => {
  const [header, row] = buildCsv(report).trim().split(/\r?\n/).filter(l => !l.startsWith('#'));
  const geo = buildGeoJson(report);
  return {
    csv: csvCells(row)[csvCells(header).indexOf('DATA_SOURCE')],
    feature: geo.features[0].properties.data_source,
    collection: geo.properties.data_source,
    kml: (buildKml(report).match(/Data source: ([^\n&<]*)/) || [])[1],
  };
};

test('an imported archive is not exported as field data', () => {
  const report = wirelessReport([AP()], { origin: 'IMPORTED' });
  assert.deepEqual(sourceOf(report), {
    csv: 'IMPORTED', feature: 'IMPORTED', collection: 'IMPORTED',
    kml: 'IMPORTED FILE - NOT GATHERED BY THIS RIG',
  });
  assert.match(buildKml(report), /\[IMPORTED\]<\/name>/);
});

test('every export names simulated, imported and field data by the one rule', () => {
  for (const [over, kind] of [
    [{}, 'FIELD'], [{ simulated: true }, 'SIMULATED'],
    [{ origin: 'IMPORTED' }, 'IMPORTED'], [{ origin: 'IMPORTED', simulated: true }, 'IMPORTED'],
  ]) {
    const report = wirelessReport([AP()], over);
    assert.equal(provenanceOf(report), kind);
    assert.deepEqual(sourceOf(report), {
      csv: PROVENANCE_LABEL[kind].code, feature: PROVENANCE_LABEL[kind].code,
      collection: PROVENANCE_LABEL[kind].code, kml: PROVENANCE_LABEL[kind].text,
    });
  }
  const lan = { id: 'INT-1', type: 'INTRUSION', targetName: 'LAN', timestamp: 0, origin: 'IMPORTED',
    rawData: { hosts: [{ ip: '10.0.0.5', open_ports: [{ port: 23 }] }] } };
  const [header, row] = buildCsv(lan).trim().split(/\r?\n/).filter(l => !l.startsWith('#'));
  assert.equal(csvCells(row)[csvCells(header).indexOf('DATA_SOURCE')], 'IMPORTED');
});
