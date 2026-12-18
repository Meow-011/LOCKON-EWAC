/**
 * Tests for the field accuracy check.
 *
 *     npm run test:fieldaccuracy
 *
 * Why this exists.
 *
 * `scripts/field-accuracy.mjs` turns a real drive into the first accuracy figures
 * that do not come from the simulator. A figure from it will be quoted, so what
 * sits under it is held here: that the positions it scores are the ones the app's
 * own replay produces, that the error, the radius check and the summary are
 * computed as its docs say, that it refuses what the app refuses, that it prints
 * no coordinate unless asked, that a bad truth row stops the run, and that it
 * reads the database without changing it.
 *
 * The drive is written through the app's own writers (`createMission`, `logGps`,
 * `logAccessPoint`) into the real schema, then copied to a file, which is what
 * the script reads in the field. It lies in open ocean, so the test names no real
 * place, and every BSSID is locally administered (02:...), so none is a real
 * device's.
 */
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  completeMission, createMission, getDb, getMissionData, logAccessPoint, logGps, saveApLocation, useEngineStore,
} from '../.test-build/db.mjs';
import {
  DEFAULT_METHOD, METHODS, UsageError, canonicalBssid, maskBssid, parseTruth, percentile, run,
} from '../scripts/field-accuracy.mjs';

const SCRIPT = fileURLToPath(new URL('../scripts/field-accuracy.mjs', import.meta.url));

// ── The drive ───────────────────────────────────────────────────────────────

/** Open North Atlantic: a legal coordinate that is nobody's address. */
const ORIGIN = { lat: 47.123456, lon: -35.234567 };

/** A point `east` and `north` metres from the origin. */
const at = (east, north) => ({
  lat: ORIGIN.lat + north / 111_320,
  lon: ORIGIN.lon + east / (111_320 * Math.cos(ORIGIN.lat * Math.PI / 180)),
});

/** Great-circle distance, worked independently of the app's `metresBetween`. */
function haversineM(a, b) {
  const rad = Math.PI / 180;
  const h = Math.sin(((b.lat - a.lat) * rad) / 2) ** 2
    + Math.cos(a.lat * rad) * Math.cos(b.lat * rad) * Math.sin(((b.lon - a.lon) * rad) / 2) ** 2;
  return 2 * 6_371_008.8 * Math.asin(Math.sqrt(h));
}

/** Equal to within half a percent: the app measures on a flat local grid. */
function near(actual, expected, what) {
  assert.ok(Math.abs(actual - expected) <= 0.005 * expected + 0.01, `${what}: ${actual} against ${expected}`);
}

/** The log-distance model the estimator assumes, at 2.4 GHz, rounded as an adapter reports it. */
const rssiAt = (metres) => Math.round(-40 - 25 * Math.log10(Math.max(1, metres)));
const HEARD_DBM = -92;

const wifi = (ap, rssi) => ({
  bssid: ap.bssid, ssid: ap.ssid ?? null, vendor: null, encryption: 'WPA2', is_vulnerable: false,
  channel: 6, frequency: 2437, band: '2.4G', rssi,
});

/** Where each transmitter really is, in metres east and north of the origin. */
const A = { bssid: '02:46:41:00:10:0A', ssid: 'FIELD-A', east: 330, north: 35 };    // inside the corner
const B = { bssid: '02:46:41:00:20:0B', ssid: 'FIELD-B', east: 370, north: -45 };   // outside it
const C = { bssid: '02:46:41:00:30:0C', ssid: 'FIELD-C', east: -40, north: -30 };   // heard while parked
const D = { bssid: '02:46:41:00:40:0D' };                                            // never heard
const E = { bssid: '02:46:41:00:50:0E', ssid: 'FIELD-E' };                           // heard with no fix
const F = { bssid: '02:46:41:00:60:0F', ssid: 'FIELD-PHONE' };                       // rides in the car
const G = { bssid: '02:46:41:00:70:01', ssid: 'ELSEWHERE' };                         // another mission's

/** East along one road, then north along another: a route with a turn in it. */
const ROUTE = [
  ...Array.from({ length: 41 }, (_, i) => [i * 10, 0]),
  ...Array.from({ length: 40 }, (_, i) => [400, (i + 1) * 10]),
];
const distanceTo = (ap, [east, north]) => Math.hypot(east - ap.east, north - ap.north);
const heardFrom = (ap) => ROUTE.filter(p => rssiAt(distanceTo(ap, p)) >= HEARD_DBM).length;

let dir;
let dbPath;
let truthPath;
let older;
let drive;
let newest;
/** The truth rows as written, B 500 m north of where it really is. */
const TRUTH = {
  A: at(A.east, A.north),
  B: at(B.east, B.north + 500),
  C: at(C.east, C.north),
  D: at(100, 100),
  E: at(200, 200),
  F: at(0, 0),
};

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ewac-field-'));

  // An earlier, shorter drive that heard A. The default must not pick it.
  older = await createMission('OLDER DRIVE');
  for (const point of [[300, 0], [320, 0], [340, 0], [360, 0]]) {
    const p = at(...point);
    await logGps(older, p.lat, p.lon, 90, 36);
    await logAccessPoint(older, wifi(A, rssiAt(distanceTo(A, point))), p.lat, p.lon);
  }
  await completeMission(older);

  drive = await createMission('FIELD CHECK');
  // Parked at the start, the fix wandering within a metre: only C is in range.
  for (let i = 0; i < 15; i++) {
    const point = [(i % 3) * 0.4, (i % 5) * 0.3];
    const p = at(...point);
    await logGps(drive, p.lat, p.lon, null, 0);
    await logAccessPoint(drive, wifi(C, rssiAt(distanceTo(C, point))), p.lat, p.lon);
  }
  // Heard three times before the receiver had a fix.
  for (let i = 0; i < 3; i++) await logAccessPoint(drive, wifi(E, -70), null, null);
  for (const point of ROUTE) {
    const p = at(...point);
    await logGps(drive, p.lat, p.lon, point[1] === 0 ? 90 : 0, 36);
    for (const ap of [A, B]) {
      const rssi = rssiAt(distanceTo(ap, point));
      if (rssi >= HEARD_DBM) await logAccessPoint(drive, wifi(ap, rssi), p.lat, p.lon);
    }
    await logAccessPoint(drive, wifi(F, -35), p.lat, p.lon);
  }
  await completeMission(drive);
  // A position on E's shared row, as an earlier survey would have left it.
  const stale = at(-500, -500);
  await saveApLocation(E.bssid, stale.lat, stale.lon, 'bayesian_grid', { errorRadiusM: 5 });

  // The newest mission of all, which heard none of them.
  newest = await createMission('UNRELATED');
  const p = at(5000, 5000);
  await logGps(newest, p.lat, p.lon, 0, 30);
  await logAccessPoint(newest, wifi(G, -60), p.lat, p.lon);
  await completeMission(newest);

  // The file, as the app leaves it: WAL mode, closed cleanly.
  dbPath = join(dir, 'ewac.db');
  (await getDb()).raw.exec(`VACUUM INTO '${dbPath.replaceAll("'", "''")}'`);
  const file = new DatabaseSync(dbPath);
  file.exec('PRAGMA journal_mode = WAL');
  file.close();

  truthPath = join(dir, 'truth.csv');
  const row = (ap, t, note) => `${ap.bssid},${t.lat.toFixed(7)},${t.lon.toFixed(7)},${note}`;
  writeFileSync(truthPath, [
    'bssid,lat,lon,note',
    row(A, TRUTH.A, 'corner'),
    // The engine's spelling is upper case with colons; a truth file need not be.
    row({ bssid: B.bssid.toLowerCase().replaceAll(':', '-') }, TRUTH.B, 'wrong on purpose'),
    row(C, TRUTH.C, 'parked'),
    row(D, TRUTH.D, 'never heard'),
    row(E, TRUTH.E, 'no fix'),
    row(F, TRUTH.F, 'phone'),
  ].join('\r\n'));
});

after(() => rmSync(dir, { recursive: true, force: true }));

const score = (...extra) => run(['--truth', truthPath, '--db', dbPath, ...extra]);
const recordOf = async (missionId, method, bssid) =>
  (await getMissionData(missionId, method)).aps.find(ap => ap.bssid === bssid);
const pointOf = (ap) => ({ lat: ap.latitude, lon: ap.longitude });

// ── What it scores ──────────────────────────────────────────────────────────

test('scores each access point against its truth row, from the app\'s own replay', async () => {
  const { json } = await score();
  const a = json.results.bayesian_grid[0];
  const app = await recordOf(drive, 'bayesian_grid', A.bssid);

  assert.equal(a.status, 'placed');
  assert.equal(a.method, 'bayesian_grid');
  near(a.errorM, haversineM(TRUTH.A, pointOf(app)), 'error');
  assert.equal(a.radiusM, app.location_error_m, 'the radius is the one the app states');
  assert.equal(a.covered, a.errorM <= a.radiusM);
  assert.equal(a.sightings, heardFrom(A), 'every positioned reading, as stored');
  assert.equal(a.withoutPosition, 0);
  // Readings that follow the model exactly, from both sides of a corner.
  assert.ok(a.errorM < 25, `close to the truth on a clean drive: ${a.errorM} m`);
  assert.equal(a.covered, true);
  assert.deepEqual(a.codes, []);
});

test('a truth row in the wrong place is a miss its radius does not cover', async () => {
  const { json } = await score();
  const b = json.results.bayesian_grid[1];
  const app = await recordOf(drive, 'bayesian_grid', B.bssid);

  assert.equal(b.status, 'placed');
  near(b.errorM, haversineM(TRUTH.B, pointOf(app)), 'error');
  assert.ok(b.errorM > 450, `the truth row is 500 m off: ${b.errorM} m`);
  assert.equal(b.radiusM, app.location_error_m);
  assert.equal(b.covered, false);
});

test('refuses to score what the app does not place, and says why', async () => {
  const { json, text } = await score();
  const [, , c, d, e, f] = json.results.bayesian_grid;

  // Parked: the app marks where the receiver stood and claims only a radius.
  const mark = await recordOf(drive, 'bayesian_grid', C.bssid);
  assert.equal(c.status, 'too_little_travel');
  assert.ok(c.alongTrackM < 25, `${c.alongTrackM} m of travel`);
  assert.equal(c.sightings, 15);
  near(c.errorM, haversineM(TRUTH.C, pointOf(mark)), 'distance from where the receiver stood');
  assert.ok(Math.abs(c.errorM - 50) < 2, `C is 50 m from the parking spot: ${c.errorM} m`);
  assert.equal(c.radiusM, mark.location_error_m);
  assert.equal(c.covered, c.errorM <= c.radiusM);
  assert.match(text, /not placed: too little travel \(\d+\.\d m of travel, 25 m needed\); the mark is where the receiver stood, 50\.\d m from the truth/);

  assert.equal(d.status, 'not_heard');
  assert.equal(d.sightings, 0);

  // The replay leaves E with the position an earlier survey stored. It is not
  // this mission's, and scoring it would credit the estimator with it.
  const stale = await recordOf(drive, 'bayesian_grid', E.bssid);
  assert.ok(Number.isFinite(stale.latitude), 'the stale position is there to be mistaken');
  assert.equal(e.status, 'no_position');
  assert.equal(e.errorM, null);
  assert.equal(e.withoutPosition, 3);
  assert.match(text, /not placed: no reading with a GPS position \(heard 3 times without one\)/);

  // The phone in the car: heard strongly the whole way, so no position and no radius.
  assert.equal(f.status, 'moving');
  assert.equal(f.radiusM, null);
  assert.equal(f.covered, null);
  assert.match(text, /not placed: moves with the rig/);
});

test('the summary: median, 90th percentile and coverage over the placed access points', async () => {
  const { json, text } = await score();
  const [a, b] = json.results.bayesian_grid;
  const s = json.summaries.bayesian_grid;
  const [lo, hi] = [a.errorM, b.errorM].sort((x, y) => x - y);

  assert.equal(s.accessPoints, 6);
  assert.equal(s.placed, 2);
  assert.deepEqual(s.notPlaced, { too_little_travel: 1, not_heard: 1, no_position: 1, moving: 1 });
  assert.ok(Math.abs(s.medianErrorM - (lo + hi) / 2) < 1e-9, 'median of two is their mean');
  assert.ok(Math.abs(s.p90ErrorM - (lo + 0.9 * (hi - lo))) < 1e-9, '90th percentile of two is 90% of the way up');
  assert.equal(s.withRadius, 2);
  assert.equal(s.covered, 1);
  assert.equal(s.coveredShare, 0.5);
  assert.match(text, /bayesian_grid, Bayesian probability grid: 2 of 6 placed; 1 too little travel, 1 not heard in this mission, 1 no reading with a GPS position, 1 moves with the rig/);
  assert.match(text, /radius covered the truth: 1 of 2 \(50%\)/);
});

test('percentile interpolates between ranks, as PERCENTILE.INC does', () => {
  assert.equal(percentile([], 0.5), null);
  assert.equal(percentile([7], 0.9), 7);
  assert.equal(percentile([1, 2, 3, 4, 10], 0.5), 3);
  assert.ok(Math.abs(percentile([1, 2, 3, 4, 10], 0.9) - 7.6) < 1e-9);
  assert.equal(percentile([10, 20], 0.5), 15);
});

// ── What it prints ──────────────────────────────────────────────────────────

test('prints metres and masked BSSIDs, never a coordinate, unless --reveal', async () => {
  const { text, json } = await score();
  assert.doesNotMatch(text, /\d\.\d{4,}/, 'nothing with the precision of a coordinate');
  for (const ap of [A, B, C, D, E, F]) assert.ok(!text.includes(ap.bssid), `${ap.bssid} is masked`);
  assert.match(text, /corner \.\.:10:0A/);
  assert.match(text, /No coordinates are printed/);

  // Nothing in the JSON within a few kilometres of the drive, read as degrees.
  const numbers = [];
  JSON.parse(JSON.stringify(json), (_key, value) => { if (typeof value === 'number') numbers.push(value); return value; });
  const degreesNearby = numbers.filter(v => Math.abs(v - ORIGIN.lat) < 0.05 || Math.abs(v - ORIGIN.lon) < 0.05);
  assert.deepEqual(degreesNearby, [], 'the JSON holds no coordinate either');
  assert.equal(json.results.bayesian_grid[0].bssid, maskBssid(A.bssid));
  assert.ok(json.results.bayesian_grid.every(r => !('estimate' in r) && !('mirror' in r)));

  const revealed = await score('--reveal');
  assert.ok(revealed.text.includes(A.bssid));
  assert.match(revealed.text, /truth 47\.12\d{4}, -35\.23\d{4}; estimate 47\.12\d{4}, -35\.23\d{4}/);
  assert.match(revealed.text, /keep this output private/);
  assert.ok(revealed.json.results.bayesian_grid[0].estimate);
});

test('--json writes the results to the file it names, and nowhere else', async () => {
  const out = join(dir, 'results.json');
  const before = readdirSync(dir).sort();
  const { json } = await score('--json', out);
  assert.deepEqual(JSON.parse(readFileSync(out, 'utf8')), json);
  assert.deepEqual(readdirSync(dir).sort(), [...before, 'results.json'].sort());
  rmSync(out);
});

// ── What it refuses ─────────────────────────────────────────────────────────

test('a bad truth row stops the run, naming the line and what is wrong with it', () => {
  const bad = join(dir, 'bad.csv');
  writeFileSync(bad, `bssid,lat,lon\n${A.bssid},47.1,-35.2\n${B.bssid},47.1.5,-35.2\n`);
  const result = spawnSync(process.execPath, [SCRIPT, '--truth', bad, '--db', dbPath], { encoding: 'utf8' });
  rmSync(bad);
  assert.equal(result.status, 2);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /bad\.csv line 3: latitude "47\.1\.5" is not a number/);
  assert.match(result.stderr, /Nothing was scored/);
  assert.doesNotMatch(result.stderr, /\n\s+at /, 'a mistake in the file, not a crash');
});

test('the truth file: what it accepts, and every row it refuses', () => {
  const good = parseTruth('\uFEFFBSSID,lat,lon,note\r\n# my access points\r\n\r\n'
    + '0a-1b-2c-3d-4e-5f, -45.5, -150.25 ,"hall, upstairs"\r\n0A1B2C3D4E60,47.5,-35.5\r\n');
  assert.deepEqual(good.problems, []);
  assert.deepEqual(good.rows, [
    { row: 1, bssid: '0A:1B:2C:3D:4E:5F', lat: -45.5, lon: -150.25, note: 'hall, upstairs' },
    { row: 2, bssid: '0A:1B:2C:3D:4E:60', lat: 47.5, lon: -35.5, note: '' },
  ]);

  const { rows, problems } = parseTruth([
    '0A:1B:2C:3D:4E:5F,47.5,-35.5',
    '0A:1B:2C:3D:4E,47.5,-35.5',
    '0A:1B:2C:3D:4E:60,95,-35.5',
    '0A:1B:2C:3D:4E:61,47.5,',
    '0A:1B:2C:3D:4E:62,0,0',
    '0a-1b-2c-3d-4e-5f,47.6,-35.6',
    '0A:1B:2C:3D:4E:63',
  ].join('\n'), 'truth.csv');
  assert.equal(rows.length, 1);
  assert.deepEqual(problems, [
    'truth.csv line 2: "0A:1B:2C:3D:4E" is not a BSSID (six pairs of hex digits, like 0A:1B:2C:3D:4E:5F)',
    'truth.csv line 3: latitude 95 is not between -90 and 90',
    'truth.csv line 4: longitude "" is not a number (decimal degrees, west negative)',
    'truth.csv line 5: 0, 0 is not a position',
    'truth.csv line 6: 0A:1B:2C:3D:4E:5F is already listed on line 1',
    'truth.csv line 7: expected bssid,lat,lon[,note], found "0A:1B:2C:3D:4E:63"',
  ]);
  assert.deepEqual(parseTruth('bssid,lat,lon\n', 'empty.csv').problems, ['empty.csv: no access points in it']);
  assert.equal(canonicalBssid('0a:1b:2c-3d:4e:5f'), null, 'one separator throughout');
});

// ── Which mission, which method ─────────────────────────────────────────────

test('scores the newest mission that heard the truth, or the one --mission names', async () => {
  const { json } = await score();
  assert.equal(json.mission.id, drive, 'not the newer mission that heard none of them');

  const { json: earlier } = await score('--mission', older.slice(0, 8));
  assert.equal(earlier.mission.name, 'OLDER DRIVE');
  assert.equal(earlier.results.bayesian_grid[0].sightings, 4);
  assert.equal(earlier.results.bayesian_grid[1].status, 'not_heard');

  await assert.rejects(score('--mission', 'zzzz'), (err) => err instanceof UsageError && /no mission with an id starting "zzzz"/.test(err.message));

  const { text } = await run(['--list', '--truth', truthPath, '--db', dbPath]);
  assert.match(text, new RegExp(`${newest.slice(0, 8)} .* 0 of 6\\s+UNRELATED`));
  assert.match(text, new RegExp(`${drive.slice(0, 8)} .* 5 of 6\\s+FIELD CHECK`));
});

test('the default method is the one a fresh install uses, and --method all runs all three', async () => {
  assert.equal(DEFAULT_METHOD, useEngineStore.getState().config.locationMethod);
  assert.ok(METHODS.includes(DEFAULT_METHOD));

  const { json, text } = await score('--method', 'all');
  assert.deepEqual(json.methods, METHODS);
  // Not heard is not heard by every method: said once, not three times.
  assert.equal(text.match(/^\s+not heard in this mission$/gm)?.length, 1);
  assert.match(text, /never heard \.\.:40:0D\s+any\s+0/);
  for (const method of METHODS) {
    const app = await recordOf(drive, method, A.bssid);
    const a = json.results[method][0];
    assert.equal(a.method, method);
    near(a.errorM, haversineM(TRUTH.A, pointOf(app)), `${method} error`);
    assert.equal(a.radiusM, app.location_error_m ?? null, `${method} radius`);
  }
  // The track position states no radius, so it has nothing to cover.
  assert.equal(json.summaries.weighted_centroid.withRadius, 0);
  assert.equal(json.summaries.weighted_centroid.coveredShare, null);
});

// ── What it leaves alone ────────────────────────────────────────────────────

const sha = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');

test('reads the database without changing it, or leaving a file beside it', async () => {
  const before = { hash: sha(dbPath), files: readdirSync(dir).sort() };
  await score('--method', 'all');
  await run(['--list', '--db', dbPath]);
  assert.equal(sha(dbPath), before.hash);
  assert.deepEqual(readdirSync(dir).sort(), before.files, 'no -wal or -shm left in the app\'s folder');
});

test('with the app still open, it reads what the app has not checkpointed yet', async () => {
  const live = join(dir, 'live.db');
  copyFileSync(dbPath, live);
  const app = new DatabaseSync(live);
  try {
    app.exec('PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;');
    app.exec("INSERT INTO missions (id, name, status, start_time) VALUES ('0000aaaa-still', 'STILL RECORDING', 'ACTIVE', datetime('now', '+1 hour'))");
    assert.ok(existsSync(`${live}-wal`), 'the new row is in the WAL only');
    const { text } = await run(['--list', '--db', live]);
    assert.match(text, /0000aaaa .* ACTIVE .*STILL RECORDING/);
  } finally {
    app.close();
  }
});
