/**
 * Tests for the database modules, against real SQLite and the real migrations.
 *
 *     npm run test:db
 *
 * Why this exists.
 *
 * Every `src/lib/*DB.ts` module was untested, and the reason was always the
 * database. This project has already paid for that twice: a backtick inside a
 * SQL comment silently terminated a template literal in `wardrivingDB.ts` (tsc
 * caught it; no test could, because there were none), and the retest delta
 * counted other engagements' remediation as its own. Both are SQL-shaped bugs
 * that a mocked `select`/`execute` cannot see.
 *
 * So these run `node:sqlite` with the project's own migrations applied. The
 * schema under test is the schema that ships, and a JOIN that reaches rows it
 * should not reach fails here.
 *
 * What this cannot test, and does not pretend to: anything that depends on which
 * connection in a pool served a statement — `PRAGMA secure_delete` is the live
 * example — and real WAL behaviour, which an in-memory database cannot have.
 */

import test, { beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { migrationFiles } from './stubs/plugin-sql-sqlite.mjs';
import {
  createMission,
  completeMission,
  closeInterruptedMissions,
  markMissionSimulated,
  logGps,
  logAccessPoint,
  getApReadings,
  saveApLocation,
  getMissions,
  getMissionData,
  deleteMission,
  getRecentSurveyCentres,
  computeAndStoreCoverage,
  getCoverage,
  GAP_THRESHOLD_SECONDS,
  formatCoverage,
  noteWifiFaultsLogged,
  spansOf,
  outageTotals,
  wifiOf,
  wifiFaultWindows,
  unrecordedSpans,
  describeSpan,
  SILENCE_HINT_SECONDS,
  getMissionPauses,
  recordMissionEvent,
  getMissionEvents,
  speedKmhSql,
  unixToDbTime,
  KNOTS_TO_KMH,
  upsertFindings,
  getFindings,
  setFindingStatus,
  createBaseline,
  compareToBaseline,
  createSession,
  completeSession,
  saveHost,
  getSessions,
  getSessionHosts,
  getDeviceHistory,
  getDeviceAddressChanges,
  deleteSession,
  deleteAllSessions,
  saveReport,
  reportExists,
  listReports,
  getReportRawData,
  removeReport,
  updateReportName,
  clearAllReports,
  recordExport,
  getExportProvenance,
  markImported,
  getDb,
  isHighRiskAp,
  HIGH_RISK_RULES_VERSION,
  HIGH_RISK_ROWS_SQL,
  highRiskCacheKey,
  reclaimSoon,
  runPendingReclaim,
  purgeCollectedData,
  rewritePending,
  portsProbedBy,
  recordedEnd,
  sweepEnd,
  useMissionStore,
  useIntrusionStore,
  usePassiveSigintStore,
  sameSweepArchive,
  archivedMissionId,
  archivedApCount,
  archivedPathLength,
  assembleReportData,
  assessReport,
  baselineSourceOf,
  nodeReport,
  apReads,
  archiveChecks,
  packChecks,
  packGaps,
  unpackChecks,
  readFirstHeard,
} from '../.test-build/db.mjs';

/*
  One database for the whole run, emptied between tests.

  Not a fresh database each time, and the reason is worth recording: the alias
  that swaps in this stub makes esbuild *bundle* it, so the copy `database.ts`
  holds and the copy this file imports are two separate module instances with
  two separate connections. Rebuilding the database from the test's copy would
  leave `database.ts` still holding the old one — which is exactly the kind of
  "passes for the wrong reason" the stub's own header warns about.

  Emptying the tables through the connection the code under test actually uses
  sidesteps that, and is closer to production anyway: one long-lived database
  with rows accumulating in it.
*/
let db;

beforeEach(async () => {
  db = await getDb();
  // Off for the duration of the wipe only: the delete order would otherwise
  // have to follow the reference graph, and `PRAGMA foreign_keys` being ON
  // during the tests themselves is asserted below.
  db.raw.exec('PRAGMA foreign_keys = OFF');
  const tables = db.raw
    .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
    .all();
  for (const { name } of tables) {
    /*
      `vault_meta` survives the wipe.

      The vault's key derivation is 600,000 PBKDF2 iterations by design, and
      `createVault` refuses to run twice because replacing the parameters would
      strand every encrypted row with a key nothing can derive again. So the
      vault is created once for the whole file and its row is kept, rather than
      paying half a second per test to rebuild something the tests do not vary.
    */
    if (name === 'vault_meta') continue;
    db.raw.exec(`DELETE FROM "${name}"`);
  }
  try {
    db.raw.exec('DELETE FROM sqlite_sequence');
  } catch {
    // Present only once an AUTOINCREMENT table has been written to.
  }
  db.raw.exec('PRAGMA foreign_keys = ON');
});

const raw = () => db;

const ap = (over = {}) => ({
  bssid: 'AA:BB:CC:DD:EE:01',
  ssid: 'CORP-WIFI',
  vendor: 'Cisco',
  encryption: 'WPA2',
  is_vulnerable: false,
  channel: 6,
  frequency: 2437,
  band: '2.4G',
  rssi: -55,
  ...over,
});

const finding = (over = {}) => ({
  subject_type: 'HOST',
  subject_id: '10.0.0.5',
  category: 'service_config',
  title: 'Something',
  risk_score: 70,
  severity: 'HIGH',
  confidence: 'CONFIRMED',
  rationale: 'because',
  methodology: 'lockon/1',
  remediation: 'fix it',
  fingerprint: 'fp-1',
  is_simulated: false,
  ...over,
});

// ── The harness itself ──────────────────────────────────────────────────────

test('every migration in the repository applies to a fresh database', async () => {
  // The guard against the hazard that nearly bricked this project: sqlx
  // checksums each migration over its whole file text, so editing one that has
  // already shipped is fatal at startup. This at least proves they all still
  // apply, and that a new one has not been written against a schema that does
  // not exist.
  // 34 since `034_session_probed_ports.sql` (33 since `033_drop_unsurveyed_access_points.sql`, 32 since `032_mission_risk_cache.sql`, 31 since `031_report_digest.sql`, 30 since `030_findings_per_scope.sql`, 29 since `029_per_mission_wps.sql`, 28 since `028_session_subnets.sql`, 27 since `027_mission_sleep_events.sql`, 26 since `026_route_fix_quality.sql`, 25 since `025_owe_transition_pair.sql`, 24 since `024_recording_record.sql`). This number is deliberately
  // hard-coded: sqlx checksums each migration over its whole file text, so a *new*
  // file is safe and an edit to a shipped one is fatal at startup — bumping this is
  // the moment to confirm which of the two happened.
  assert.equal(migrationFiles().length, 34);
  const tables = await raw().select(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
  );
  for (const expected of ['access_points', 'scan_logs', 'gps_logs', 'findings',
                          'evidence_files', 'mission_coverage', 'assessment_baselines',
                          'mission_access_points', 'baseline_findings', 'mission_events']) {
    assert.ok(tables.some(t => t.name === expected), `${expected} is missing`);
  }
  // 020 removed the tables that held recovered secrets and device histories.
  for (const gone of ['credentials', 'cracking_history', 'vault_meta', 'clients']) {
    assert.ok(!tables.some(t => t.name === gone), `${gone} should have been dropped`);
  }
});

test('a host and its ports are written together or not at all', async () => {
  // One failing port insert must roll back the host as well; a host stored with
  // half its ports reads as a host that had fewer services open.
  await createSession('S-TX', '10.8.0.0/24', 'QUICK', 'eth0');
  await assert.rejects(() => saveHost('S-TX', {
    ip: '10.8.0.5', hostname: 'h', os: 'Linux', isGateway: false,
    open_ports: [{ port: 22, service: 'ssh' }, { port: null, service: 'broken' }],
  }));
  const hosts = await raw().select("SELECT id FROM intrusion_hosts WHERE session_id = 'S-TX'");
  assert.equal(hosts.length, 0, 'the host survived a failed transaction');
});

test('foreign keys are on, so ON DELETE CASCADE in the migrations means something', async () => {
  const [row] = await raw().select('PRAGMA foreign_keys');
  assert.equal(row.foreign_keys, 1);
});

// ── Missions ────────────────────────────────────────────────────────────────

test('a mission records whether it was simulated', async () => {
  const real = await createMission('REAL-1', false);
  const sim = await createMission('SIM-1', true);
  const rows = await raw().select('SELECT id, name, is_simulated, status FROM missions ORDER BY name');
  assert.deepEqual(rows.map(r => [r.name, r.is_simulated]), [['REAL-1', 0], ['SIM-1', 1]]);
  assert.ok(real && sim && real !== sim);
  assert.equal(rows[0].status, 'ACTIVE');
});

test('a survey centre is the mean of its track; simulated and trackless missions are left out', async () => {
  // Settings asks whether the offline basemap covers these, so a simulated
  // scenario placed anywhere must not count as a place this rig surveys.
  const bkk = await createMission('BKK', false);
  await logGps(bkk, 13.70, 100.50, null, null);
  await logGps(bkk, 13.80, 100.60, null, null);
  const sim = await createMission('SIM', true);
  await logGps(sim, 43.77, 11.25, null, null);
  await createMission('NO-TRACK', false);

  const centres = await getRecentSurveyCentres();
  assert.equal(centres.length, 1);
  assert.equal(centres[0].name, 'BKK');
  assert.ok(Math.abs(centres[0].lat - 13.75) < 1e-9 && Math.abs(centres[0].lon - 100.55) < 1e-9);
});

test("datetime('now') is quoted so it survives a build with SQLITE_DQS=0", async () => {
  // The double-quoted form only ever worked through SQLite's
  // double-quoted-string misfeature, where an unresolvable identifier falls
  // back to a string literal. On a build without it, this throws
  // "no such column: now" and no mission can be created at all.
  const id = await createMission('QUOTED');
  const [row] = await raw().select('SELECT start_time FROM missions WHERE id = $1', [id]);
  assert.match(row.start_time, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
});

test('completing a mission stamps an end time', async () => {
  const id = await createMission('M');
  await completeMission(id);
  const [row] = await raw().select('SELECT status, end_time, end_reason FROM missions WHERE id = $1', [id]);
  assert.equal(row.status, 'COMPLETED');
  assert.ok(row.end_time);
  assert.equal(row.end_reason, 'OPERATOR');
});

test('a mission left ACTIVE is closed at its last observation, not at "now"', async () => {
  /*
    13 of 29 missions on the database this was found on were still ACTIVE, going
    back months: the app closed mid-survey, or a start that failed. Closing them
    at "now" would claim each survey ran until the app was next opened.
  */
  const db = raw();
  const withScans = await createMission('SCANS');
  const withGps = await createMission('GPS-LATER');
  const empty = await createMission('NOTHING');
  const finished = await createMission('DONE');
  await completeMission(finished);
  const [{ end_time: finishedEnd }] = await db.select('SELECT end_time FROM missions WHERE id = $1', [finished]);

  await db.execute("UPDATE missions SET start_time = '2026-05-06 01:00:00' WHERE id IN ($1, $2, $3)", [withScans, withGps, empty]);
  await db.execute("INSERT INTO access_points (bssid, ssid, encryption) VALUES ('AA:00:00:00:00:01', 'X', 'WPA2')");
  for (const [m, t] of [[withScans, '2026-05-06 01:10:00'], [withScans, '2026-05-06 01:42:00'], [withGps, '2026-05-06 01:20:00']]) {
    await db.execute('INSERT INTO scan_logs (mission_id, bssid, rssi, timestamp) VALUES ($1, $2, -60, $3)', [m, 'AA:00:00:00:00:01', t]);
  }
  await db.execute("INSERT INTO gps_logs (mission_id, latitude, longitude, timestamp) VALUES ($1, 13.7, 100.5, '2026-05-06 01:55:00')", [withGps]);

  const closed = await closeInterruptedMissions();
  assert.equal(closed, 3);

  const rows = Object.fromEntries((await db.select(
    'SELECT id, status, end_time, end_reason FROM missions WHERE id IN ($1, $2, $3, $4)', [withScans, withGps, empty, finished],
  )).map(r => [r.id, r]));
  assert.deepEqual([rows[withScans].status, rows[withScans].end_reason, rows[withScans].end_time],
                   ['COMPLETED', 'INTERRUPTED', '2026-05-06 01:42:00']);
  assert.equal(rows[withGps].end_time, '2026-05-06 01:55:00', 'the later of the scan log and the GPS track');
  assert.equal(rows[empty].end_time, '2026-05-06 01:00:00', 'nothing recorded: it ended where it started');
  assert.equal(rows[finished].end_reason, 'OPERATOR', 'a mission ended properly is not touched');
  assert.equal(rows[finished].end_time, finishedEnd);

  assert.equal(await closeInterruptedMissions(), 0, 'and running it again changes nothing');
});

test('an interrupted mission says so in its coverage', async () => {
  const id = await createMission('CUT-SHORT');
  await raw().execute("UPDATE missions SET start_time = '2026-05-06 01:00:00' WHERE id = $1", [id]);
  await raw().execute("INSERT INTO gps_logs (mission_id, latitude, longitude, timestamp) VALUES ($1, 13.7, 100.5, '2026-05-06 01:30:00')", [id]);
  await closeInterruptedMissions();
  const coverage = await computeAndStoreCoverage(id);
  assert.equal(coverage.duration_seconds, 1800, 'thirty minutes, to the last observation');
  assert.match(coverage.notes ?? '', /never ended with END MISSION/);
});

test('a mission can be flagged simulated after the fact', async () => {
  const id = await createMission('M', false);
  await markMissionSimulated(id);
  const [row] = await raw().select('SELECT is_simulated FROM missions WHERE id = $1', [id]);
  assert.equal(row.is_simulated, 1);
});

// ── GPS ─────────────────────────────────────────────────────────────────────

test('an unknown heading and speed are stored as unknown, not as stationary', async () => {
  const id = await createMission('M');
  await logGps(id, 13.7, 100.5, null, null);
  await logGps(id, 13.8, 100.6, NaN, undefined);
  const rows = await raw().select('SELECT heading, speed FROM gps_logs WHERE mission_id = $1', [id]);
  assert.equal(rows.length, 2);
  for (const r of rows) {
    // `heading || 0` recorded "stationary, facing due north" — a measurement
    // where there was none, in rows the coverage report reads back.
    assert.equal(r.heading, null);
    assert.equal(r.speed, null);
  }
});

test('a real heading of zero is kept', async () => {
  const id = await createMission('M');
  await logGps(id, 13.7, 100.5, 0, 0);
  const [row] = await raw().select('SELECT heading, speed_kmh FROM gps_logs WHERE mission_id = $1', [id]);
  assert.equal(row.heading, 0);
  assert.equal(row.speed_kmh, 0);
});

// ── Speed units and reading times (migration 024) ───────────────────────────

test('speed is written in km/h, to the column that says so, and the old column is left alone', async () => {
  const id = await createMission('M');
  await logGps(id, 13.7, 100.5, 90, 36.5);
  await logAccessPoint(id, ap(), 13.7, 100.5, { speedKmh: 36.5 });
  const [g] = await raw().select('SELECT speed, speed_kmh FROM gps_logs WHERE mission_id = $1', [id]);
  const [s] = await raw().select('SELECT speed, speed_kmh FROM scan_logs WHERE mission_id = $1', [id]);
  assert.deepEqual([g.speed, g.speed_kmh], [null, 36.5]);
  assert.deepEqual([s.speed, s.speed_kmh], [null, 36.5]);
});

test('a speed read back is km/h whichever build wrote it', async () => {
  /*
    Before migration 024 `speed` held the fix's own unit: knots from a real
    receiver, km/h from the simulator. Rows are not rewritten; the reader
    converts by the rule the migration states.
  */
  const field = await createMission('FIELD');
  const sim = await createMission('SIM', true);
  await raw().execute("INSERT INTO access_points (bssid, ssid, encryption) VALUES ('AA:00:00:00:00:09', 'X', 'WPA2')");
  const insert = 'INSERT INTO scan_logs (mission_id, bssid, rssi, speed, speed_kmh, is_simulated) VALUES ($1, $2, -60, $3, $4, $5)';
  await raw().execute(insert, [field, 'AA:00:00:00:00:09', 10, null, 0]);     // old field row: 10 knots
  await raw().execute(insert, [sim, 'AA:00:00:00:00:09', 40, null, 1]);       // old simulated row: km/h
  await raw().execute(insert, [field, 'AA:00:00:00:00:09', null, 50, 0]);     // new row
  await raw().execute(insert, [field, 'AA:00:00:00:00:09', null, null, 0]);   // no speed at all
  const rows = await raw().select(`SELECT ${speedKmhSql('s')} AS kmh FROM scan_logs s ORDER BY s.id`);
  assert.deepEqual(rows.map(r => r.kmh === null ? null : Math.round(r.kmh * 100) / 100), [18.52, 40, 50, null]);
  assert.equal(KNOTS_TO_KMH, 1.852);

  // gps_logs has no is_simulated of its own: the mission's is passed in.
  await raw().execute('INSERT INTO gps_logs (mission_id, latitude, longitude, speed) VALUES ($1, 13.7, 100.5, 20)', [field]);
  await raw().execute('INSERT INTO gps_logs (mission_id, latitude, longitude, speed) VALUES ($1, 13.7, 100.5, 20)', [sim]);
  const gps = await raw().select(
    `SELECT ${speedKmhSql('g', 'm.is_simulated')} AS kmh FROM gps_logs g JOIN missions m ON m.id = g.mission_id ORDER BY g.id`);
  assert.deepEqual(gps.map(r => Math.round(r.kmh * 100) / 100), [37.04, 20]);
});

test('a reading keeps when it was heard and which fix placed it, apart from when it was inserted', async () => {
  const id = await createMission('M');
  const heard = Date.UTC(2026, 11, 12, 11, 40, 5, 250) / 1000;
  const fixed = Date.UTC(2026, 11, 12, 11, 40, 4, 900) / 1000;
  await logAccessPoint(id, ap(), 13.7, 100.5, { hdop: 0.9, satellites: 11, heardAt: heard, fixAt: fixed });
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:02' }), 13.7, 100.5, { hdop: 2 });
  const rows = await raw().select('SELECT bssid, timestamp, heard_at, fix_at, hdop FROM scan_logs ORDER BY id');
  assert.equal(rows[0].heard_at, '2026-12-12 11:40:05.250');
  assert.equal(rows[0].fix_at, '2026-12-12 11:40:04.900');
  assert.equal(rows[0].hdop, 0.9);
  assert.notEqual(rows[0].timestamp, rows[0].heard_at, 'timestamp stays the insert time');
  // netsh and the simulator say neither: absent, not invented.
  assert.equal(rows[1].heard_at, null);
  assert.equal(rows[1].fix_at, null);
  assert.equal(unixToDbTime(0), null);
  assert.equal(unixToDbTime(Number.NaN), null);
  assert.equal(unixToDbTime(undefined), null);
});

// ── Access points ───────────────────────────────────────────────────────────

test('a sighting writes the access point and a signal measurement', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.7, 100.5, { hdop: 1.2, satellites: 9, altitude: 12, speedKmh: 3 });
  const [row] = await raw().select('SELECT * FROM access_points');
  assert.equal(row.bssid, 'AA:BB:CC:DD:EE:01');
  assert.equal(row.band, '2.4G');
  const [log] = await raw().select('SELECT * FROM scan_logs');
  assert.equal(log.rssi, -55);
  assert.equal(log.hdop, 1.2);
  assert.equal(log.satellites, 9);
  assert.equal(log.frequency, 2437);
  assert.equal(log.speed_kmh, 3);
});

// The report map's focus view draws where one access point was heard from. The
// archive keeps estimates, not readings, so they come from `scan_logs`.
test('the readings of one access point in one mission, one point per spot at its strongest', async () => {
  const m = await createMission('M');
  const other = await createMission('Other');
  await logAccessPoint(m, ap({ rssi: -70 }), 13.7, 100.5);
  await logAccessPoint(m, ap({ rssi: -60 }), 13.700001, 100.500001);   // the same spot, a metre at most
  await logAccessPoint(m, ap({ rssi: -80 }), 13.71, 100.5);
  await logAccessPoint(m, ap({ bssid: 'AA:BB:CC:DD:EE:02', rssi: -40 }), 13.72, 100.5);
  await logAccessPoint(other, ap({ rssi: -30 }), 13.73, 100.5);
  const readings = await getApReadings(m, 'AA:BB:CC:DD:EE:01');
  assert.deepEqual(readings.map(r => [r.lat, r.rssi]).sort((a, b) => a[0] - b[0]), [[13.7, -60], [13.71, -80]]);
});

test('a mission this computer does not hold has no readings, which is not the same as none', async () => {
  // An imported archive names a mission from another machine: null, so the map
  // can say the readings are not stored rather than draw an empty set.
  assert.equal(await getApReadings('not-here', 'AA:BB:CC:DD:EE:01'), null);
  const m = await createMission('M');
  assert.deepEqual(await getApReadings(m, 'AA:BB:CC:DD:EE:01'), []);
});

test('a sighting with no signal reading writes no invented measurement', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap({ rssi: null }), 13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:02', rssi: undefined }), 13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:03', rssi: NaN }), 13.7, 100.5);
  // The access points are still recorded — the sighting is not lost.
  const aps = await raw().select('SELECT count(*) n FROM access_points');
  assert.equal(aps[0].n, 3);
  // `rssi ?? -90` used to store a hard -90 dBm, indistinguishable from an
  // observed -90, and those invented readings then fed the localizer.
  const logs = await raw().select('SELECT count(*) n FROM scan_logs');
  assert.equal(logs[0].n, 0);
});

test('a sighting that reports no encryption is still stored, with its signal', async () => {
  // A real 23-minute survey on 2026-12-11 heard 22 access points whose WLAN API
  // row carried no security reading. `access_points.encryption` is NOT NULL, the
  // insert failed, and the mission row and every signal reading went with it:
  // they were on the map and in the archive, and nowhere in the database.
  const id = await createMission('M');
  await logAccessPoint(id, ap({ encryption: null }), 13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:02', encryption: undefined }), 13.7, 100.5);
  const aps = await raw().select('SELECT bssid, encryption FROM access_points ORDER BY bssid');
  assert.deepEqual(aps.map(r => r.encryption), ['UNKNOWN', 'UNKNOWN']);
  const mine = await raw().select('SELECT encryption FROM mission_access_points WHERE mission_id = $1', [id]);
  assert.equal(mine.length, 2);
  assert.ok(mine.every(r => r.encryption === null), 'the mission row says "not reported", not a reading');
  const logs = await raw().select('SELECT count(*) n FROM scan_logs WHERE mission_id = $1', [id]);
  assert.equal(logs[0].n, 2);
});

test('a sighting with no encryption reading does not erase one that had it', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap({ encryption: 'WPA2' }), 13.7, 100.5);
  await logAccessPoint(id, ap({ encryption: null }), 13.7, 100.5);
  const [row] = await raw().select('SELECT encryption FROM access_points');
  assert.equal(row.encryption, 'WPA2');
  const [mine] = await raw().select('SELECT encryption FROM mission_access_points');
  assert.equal(mine.encryption, 'WPA2');
});

test('a second sighting does not downgrade what an earlier one established', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap({ is_vulnerable: true, is_evil_twin: true, rogue_score: 80,
                                rogue_verdict: 'LIKELY_ROGUE', rogue_indicators: ['a', 'b'] }), 13.7, 100.5);
  // A later scan that saw fewer peers: lower rogue score, no twin verdict.
  await logAccessPoint(id, ap({ is_vulnerable: false, is_evil_twin: false, rogue_score: 10,
                                rogue_verdict: 'CLEAN' }), 13.7, 100.5);
  const [row] = await raw().select('SELECT * FROM access_points');
  assert.equal(row.is_vulnerable, 1, 'a vulnerability does not un-happen');
  assert.equal(row.is_evil_twin, 1);
  assert.equal(row.rogue_score, 80);
  assert.equal(row.rogue_verdict, 'LIKELY_ROGUE', 'the better-informed verdict survives');
  assert.equal(JSON.parse(row.rogue_indicators).length, 2);
});

test('a real sighting clears a simulated-only record, and never the reverse', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap({ simulated: true }), 13.7, 100.5);
  let [row] = await raw().select('SELECT is_simulated FROM access_points');
  assert.equal(row.is_simulated, 1);

  await logAccessPoint(id, ap({ simulated: false }), 13.7, 100.5);
  [row] = await raw().select('SELECT is_simulated FROM access_points');
  assert.equal(row.is_simulated, 0);

  await logAccessPoint(id, ap({ simulated: true }), 13.7, 100.5);
  [row] = await raw().select('SELECT is_simulated FROM access_points');
  assert.equal(row.is_simulated, 0, 'a simulated sighting must not re-flag a real access point');
});

test('an adapter that reports no BSS load stores absence, not zero clients', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap({ connected_stations: undefined, channel_utilization_pct: undefined,
                                radio_type: undefined }), 13.7, 100.5);
  const [row] = await raw().select('SELECT radio_type, connected_stations, channel_utilization_pct FROM access_points');
  // "measured, no devices" and "never measured" are different findings about an
  // open network.
  assert.equal(row.connected_stations, null);
  assert.equal(row.channel_utilization_pct, null);
  assert.equal(row.radio_type, null);
});

test('a sighting that carries a BSS load does not erase it later', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap({ connected_stations: 12, radio_type: '802.11ax' }), 13.7, 100.5);
  await logAccessPoint(id, ap({ connected_stations: undefined, radio_type: undefined }), 13.7, 100.5);
  const [row] = await raw().select('SELECT radio_type, connected_stations FROM access_points');
  assert.equal(row.connected_stations, 12);
  assert.equal(row.radio_type, '802.11ax');
});

// ── WPS measurement ─────────────────────────────────────────────────────────

test('a survey sighting never makes an access point look WPS-measured', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  const [row] = await raw().select('SELECT wps_enabled, wps_scanned_at FROM access_points');
  // The column defaults to 0 NOT NULL, so without `wps_scanned_at` every access
  // point ever seen carried a confident "no WPS" that nobody had measured.
  assert.equal(row.wps_scanned_at, null);
});

test('a beacon reading of WPS is a measurement; a sighting without one is not', async () => {
  const id = await createMission('M');
  // Fallback scan: no beacon elements, wps_enabled defaulted to false.
  await logAccessPoint(id, ap({ wps_enabled: false }), 13.7, 100.5);
  let [row] = await raw().select('SELECT wps_enabled, wps_scanned_at FROM access_points');
  assert.equal(row.wps_scanned_at, null, 'an unmeasured sighting must not read as "WPS off"');

  await logAccessPoint(id, ap({ wps_measured: true, wps_enabled: true, wps_locked: false }), 13.7, 100.5);
  [row] = await raw().select('SELECT wps_enabled, wps_scanned_at FROM access_points');
  assert.equal(row.wps_enabled, 1);
  assert.ok(row.wps_scanned_at, 'measured now');

  // WPS switched off and read again: the newer reading replaces the old one.
  await logAccessPoint(id, ap({ wps_measured: true, wps_enabled: false, wps_locked: false }), 13.7, 100.5);
  [row] = await raw().select('SELECT wps_enabled FROM access_points');
  assert.equal(row.wps_enabled, 0);

  // And a later unmeasured sighting leaves the measurement as it was.
  await logAccessPoint(id, ap({ wps_enabled: true }), 13.7, 100.5);
  [row] = await raw().select('SELECT wps_enabled, wps_scanned_at FROM access_points');
  assert.equal(row.wps_enabled, 0);
  assert.ok(row.wps_scanned_at);
});

// ── Stored locations ────────────────────────────────────────────────────────

test('a stored location keeps everything that says what it is worth', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  await saveApLocation('AA:BB:CC:DD:EE:01', 13.75, 100.55, 'gpr', {
    confidence: 62, errorRadiusM: 41, modeRadiusM: 18,
    mirrorLat: 13.70, mirrorLon: 100.50, mirrorDistanceM: 88,
    crossTrackM: 4, alongTrackM: 190, ambiguous: true, notes: ['mirror ambiguity'],
  });
  const [row] = await raw().select('SELECT * FROM access_points');
  assert.equal(row.location_method, 'gpr');
  assert.equal(row.location_confidence, 62);
  assert.equal(row.location_error_m, 41);
  assert.equal(row.geometry_ambiguous, 1, 'storing only the point is what let a coin flip read as a fact');
  assert.deepEqual(JSON.parse(row.location_notes), ['mirror ambiguity']);
});

test('a bare confidence number is still accepted from older callers', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  await saveApLocation('AA:BB:CC:DD:EE:01', 13.75, 100.55, 'trilateration', 40);
  const [row] = await raw().select('SELECT location_confidence, location_error_m FROM access_points');
  assert.equal(row.location_confidence, 40);
  assert.equal(row.location_error_m, null);
});

test('a stored location matches regardless of BSSID case', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  // netsh and PyWiFi do not agree on case. An exact match here silently updated
  // zero rows, discarding minutes of GPR computation with nothing logged.
  await saveApLocation('aa:bb:cc:dd:ee:01', 13.75, 100.55, 'gpr', 70);
  const [row] = await raw().select('SELECT latitude, location_method FROM access_points');
  assert.equal(row.location_method, 'gpr');
  assert.equal(row.latitude, 13.75);
});

test('a location for an unknown access point is reported rather than swallowed', async () => {
  const warnings = [];
  const original = console.warn;
  console.warn = (...args) => warnings.push(args.join(' '));
  try {
    await saveApLocation('00:00:00:00:00:00', 1, 2, 'gpr', 50);
  } finally {
    console.warn = original;
  }
  assert.equal(warnings.length, 1, warnings.join('\n'));
  assert.match(warnings[0], /matched no access point/);
});

// ── Reading a mission back ──────────────────────────────────────────────────

test('a replayed sighting carries its frequency to the localizer', async () => {
  // The bug this pins: the SELECT did not include `frequency`, and the read was
  // written `(log as any).frequency` — so it was always undefined and every
  // replayed 5 GHz access point reached the path-loss model as an unknown band.
  const id = await createMission('M');
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:05', frequency: 5180, band: '5G' }), 13.70, 100.50);
  const logs = await raw().select('SELECT frequency FROM scan_logs');
  assert.equal(logs[0].frequency, 5180);

  // And the behavioural half: RSSI-to-distance is frequency dependent, so two
  // access points with identical geometry and identical signal must not produce
  // the same error radius. They did, because both arrived as "unknown band".
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:24', frequency: 2437, band: '2.4G' }), 13.70, 100.50);

  const data = await getMissionData(id);
  const byBssid = Object.fromEntries(data.aps.map(a => [a.bssid, a]));
  const fiveGig = byBssid['AA:BB:CC:DD:EE:05'];
  const twoPointFour = byBssid['AA:BB:CC:DD:EE:24'];
  assert.ok(fiveGig.location_error_m > 0 && twoPointFour.location_error_m > 0);
  assert.notEqual(fiveGig.location_error_m, twoPointFour.location_error_m,
    'the same RSSI is a different distance at 5 GHz than at 2.4 GHz');
});

/*
  Opening a large mission read all its readings, and the coverage figures and
  the replay read them again, through `idx_scan_mission_bssid`: one network at a
  time from all over the table, about a second each on a made-up mission of
  338,460 readings. They now go through `idx_scan_mission_time`. Held here to
  the statements the code actually runs, and to the order each network's
  readings came in before, which is what its history is built from.
*/
test('a whole mission is read in time order, and each network\'s readings come in the order they did', async () => {
  const id = await createMission('Port Kestrel loop');
  const nets = ['00:00:5E:00:53:01', '00:00:5E:00:53:02', '00:00:5E:00:53:03'];
  for (let k = 0; k < 40; k++) {
    for (const [n, bssid] of nets.entries()) {
      if ((k + n) % 4 === 0) continue;   // not every network in every scan
      await logAccessPoint(id,
        ap({ bssid, rssi: -50 - ((k * 7 + n * 13) % 40), channel: [1, 6, 36][n], frequency: [2412, 2437, 5180][n] }),
        19.8421 + (k * 1.5) / 111320, -141.2367 + n * 0.0001,
        { hdop: 0.8 + (k % 5) / 10, satellites: 7 + (k % 4) });
    }
  }
  await logGps(id, 19.8421, -141.2367, 0, 20);

  const from = raw().statementLog.length;
  await getMissionData(id);
  await computeAndStoreCoverage(id);
  await readFirstHeard(id);
  const reads = raw().statementLog.slice(from).filter(sql => /FROM\s+scan_logs/i.test(sql));
  assert.ok(reads.length >= 5, `expected the mission's reads, got ${reads.length}`);
  for (const sql of reads) {
    const plan = (await raw().select(`EXPLAIN QUERY PLAN ${sql}`, [id])).map(r => r.detail).join(' | ');
    assert.doesNotMatch(plan, /USING INDEX idx_scan_mission_bssid/, `reads one network at a time:\n${sql}\n${plan}`);
  }

  // getMissionData's statement against the one it replaced, on the columns
  // they share.
  const now = reads.find(sql => /SELECT bssid, rssi, latitude, longitude, frequency/.test(sql));
  const before = `SELECT bssid, rssi, latitude, longitude, frequency FROM scan_logs
    WHERE mission_id = $1 AND latitude IS NOT NULL AND longitude IS NOT NULL`;
  const plan = (await raw().select(`EXPLAIN QUERY PLAN ${before}`, [id])).map(r => r.detail).join(' | ');
  assert.match(plan, /idx_scan_mission_bssid/, 'the old statement no longer shows what it did');
  const grouped = async sql => {
    const by = {};
    for (const { bssid, rssi, latitude, longitude, frequency } of await raw().select(sql, [id])) {
      (by[bssid] ??= []).push({ rssi, latitude, longitude, frequency });
    }
    return by;
  };
  assert.deepEqual(await grouped(now), await grouped(before));
});

test('a replayed parked radius takes the HDOP of the fixes that placed its readings', async () => {
  // As the live store does: the HDOP a reading stored counts only where the
  // reading names the fix behind it; without one the row holds whichever HDOP
  // the engine reported last.
  const radiusWith = async fix => {
    const id = await createMission('Parked at Port Kestrel');
    for (let k = 0; k < 6; k++) {
      await logAccessPoint(id, ap({ bssid: '00:00:5E:00:53:10', rssi: -45 - (k % 3) }),
        19.8421 + (k * 0.5) / 111320, -141.2367, fix);
    }
    const data = await getMissionData(id);
    return data.aps.find(a => a.bssid === '00:00:5E:00:53:10').location_error_m;
  };
  const fixAt = 1_790_000_000;
  const good = await radiusWith({ hdop: 1, fixAt });
  const poor = await radiusWith({ hdop: 3, fixAt });
  // The same readings, so only the receiver's 95% error differs, in quadrature.
  const g95 = Math.sqrt(-2 * Math.log(0.05)) * 5;
  assert.ok(Math.abs((poor ** 2 - good ** 2) - (9 - 1) * g95 ** 2) < 1e-6,
    `HDOP 3 gave ${poor} m against ${good} m at HDOP 1`);
  assert.equal(await radiusWith({ hdop: 3 }), good, 'an HDOP with no fix named is not the fix\'s');
});

test('a repeated record time changes no gap, so coverage reads each second once', () => {
  const s = k => Date.UTC(2026, 10, 2, 8, 0, 0) + k * 1000;
  const records = [0, 0, 1, 1, 1, 200, 200, 201, 500, 500].map(s);
  const events = [{ at: '2026-11-02 08:03:00', kind: 'PAUSED' }];
  const spans = unrecordedSpans(s(0), s(600), records, events);
  assert.equal(spans.length, 3);
  assert.deepEqual(unrecordedSpans(s(0), s(600), [...new Set(records)], events), spans);
});

test('a mission reads back its access points and its track in order', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.70, 100.50);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:02', rssi: -70 }), 13.71, 100.51);
  await logGps(id, 13.70, 100.50, 90, 5);
  await logGps(id, 13.71, 100.51, 91, 5);

  const data = await getMissionData(id);
  assert.equal(data.aps.length, 2);
  // GeoJSON order: longitude first. A swap here puts the whole survey in the
  // wrong hemisphere.
  assert.deepEqual(data.gpsPath[0], [100.50, 13.70]);
});

test('the route keeps each fix\'s HDOP and satellites, and a heartbeat\'s too (migration 026)', async () => {
  const id = await createMission('M');
  await logGps(id, 13.70, 100.50, 90, 5, { hdop: 0.8, satellites: 14 });
  await logGps(id, 13.70, 100.50, 90, 0, { hdop: 2.6, satellites: 7 });
  // Not stated, and HDOP 0, which the reader documents as "no figure".
  await logGps(id, 13.71, 100.51, null, null);
  await logGps(id, 13.72, 100.52, null, null, { hdop: 0, satellites: null });
  const rows = await raw().select('SELECT hdop, satellites FROM gps_logs WHERE mission_id = $1 ORDER BY id', [id]);
  assert.deepEqual(rows.map(r => [r.hdop, r.satellites]), [[0.8, 14], [2.6, 7], [null, null], [null, null]]);
});

test('a replay reads the route with its times and the operator\'s pauses', async () => {
  const id = await createMission('M');
  await gpsAt(id, 13.700, 100.500, '2026-09-29 10:00:00');
  await gpsAt(id, 13.701, 100.500, '2026-09-29 10:00:05');
  await raw().execute("INSERT INTO mission_events (mission_id, at, kind) VALUES ($1, '2026-09-29 10:00:06', 'PAUSED')", [id]);
  await raw().execute("INSERT INTO mission_events (mission_id, at, kind) VALUES ($1, '2026-09-29 10:00:20', 'RESUMED')", [id]);
  await raw().execute("INSERT INTO mission_events (mission_id, at, kind) VALUES ($1, '2026-09-29 10:00:21', 'SCAN_ERROR')", [id]);
  const data = await getMissionData(id);
  assert.equal(data.gpsTimes.length, data.gpsPath.length);
  assert.equal(data.gpsTimes[1] - data.gpsTimes[0], 5000);
  assert.deepEqual(data.pauses, [Date.parse('2026-09-29T10:00:06Z'), Date.parse('2026-09-29T10:00:20Z')],
    'PAUSED and RESUMED only; a scan fault is not a pause');
});

test('a mission does not read back another mission’s sightings', async () => {
  const a = await createMission('A');
  const b = await createMission('B');
  await logAccessPoint(a, ap(), 13.70, 100.50);
  await logAccessPoint(b, ap({ bssid: 'AA:BB:CC:DD:EE:09' }), 13.80, 100.60);

  const data = await getMissionData(a);
  assert.deepEqual(data.aps.map(x => x.bssid), ['AA:BB:CC:DD:EE:01']);
  const other = await getMissionData(b);
  assert.deepEqual(other.aps.map(x => x.bssid), ['AA:BB:CC:DD:EE:09']);
});

test('rogue indicators come back as an array, not as JSON text', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap({ rogue_score: 70, rogue_verdict: 'SUSPECT',
                                rogue_indicators: ['ssid twin', 'weaker encryption'] }), 13.7, 100.5);
  const data = await getMissionData(id);
  assert.deepEqual(data.aps[0].rogue_indicators, ['ssid twin', 'weaker encryption']);
});

test('a replayed simulator sighting is marked simulated under the name the app reads', async () => {
  // The column is is_simulated and every consumer reads `simulated`, so a
  // replayed simulator run archived as FIELD data.
  const id = await createMission('SIM');
  await logAccessPoint(id, ap({ simulated: true }), 13.7, 100.5);
  const [replayed] = (await getMissionData(id)).aps;
  assert.equal(replayed.simulated, true);
});

test('a GPR position an older version stored is recomputed from the sightings', async () => {
  /*
    It used to be kept in preference to the estimate. GPR returns the peak of a
    smoothed signal field, which lies on the route, not at the transmitter.
  */
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.70, 100.50);
  await logAccessPoint(id, ap({ rssi: -60 }), 13.71, 100.51);
  await saveApLocation('AA:BB:CC:DD:EE:01', 13.999, 100.999, 'gpr', 88);

  const data = await getMissionData(id);
  assert.notEqual(data.aps[0].location_method, 'gpr');
  assert.notEqual(data.aps[0].latitude, 13.999);
});

test('with no sightings to recompute from, a stored position is left alone', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap(), null, null);
  await saveApLocation('AA:BB:CC:DD:EE:01', 13.999, 100.999, 'gpr', 88);
  const data = await getMissionData(id);
  assert.equal(data.aps[0].latitude, 13.999);
});

test('missions list their access-point counts', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:02', encryption: 'OPEN' }), 13.7, 100.5);
  const [m] = await getMissions();
  assert.equal(m.total_aps, 2);
  assert.equal(m.high_risk_aps, 1, 'the open network is the risky one');
});

test('opening the archive list does not read scan_logs, and still returns every column', async () => {
  /*
    Both archive-list queries went through `scan_logs`, the largest table: on
    500,000 readings, close to a second and 12 MB of rows every time the drawer
    opened. `mission_access_points` holds the same (mission, network) pairs.
  */
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  await logAccessPoint(id, ap(), 13.71, 100.51);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:02', encryption: 'OPEN' }), 13.7, 100.5);
  const empty = await createMission('Nothing heard');

  const from = raw().statementLog.length;
  const missions = await getMissions();
  const read = raw().statementLog.slice(from);
  assert.ok(read.every(sql => !/scan_logs/.test(sql)), 'the archive list scanned scan_logs');

  const byId = Object.fromEntries(missions.map(m => [m.id, m]));
  assert.equal(byId[id].total_aps, 2, 'two readings of one network are one network');
  assert.equal(byId[id].high_risk_aps, 1);
  assert.equal(byId[empty].total_aps, 0);
  assert.equal(byId[empty].high_risk_aps, 0);
  const columns = (await raw().select('PRAGMA table_info(missions)')).map(c => c.name);
  // Less the stored HIGH RISK count and its key (migration 032), which are the
  // list's own business: `high_risk_aps` is the answer.
  const stored = ['high_risk_cache', 'high_risk_cache_key'];
  assert.deepEqual(Object.keys(byId[id]).sort(),
    [...columns.filter(c => !stored.includes(c)), 'total_aps', 'high_risk_aps'].sort());
});

test('a network heard without a signal reading counts in its mission\'s archive totals', async () => {
  // The one difference reading `mission_access_points` makes: no reading
  // writes no `scan_logs` row, so the old count left this network out.
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:02', encryption: 'OPEN', rssi: null }), 13.7, 100.5);
  const [m] = await getMissions();
  assert.equal(m.total_aps, 2);
  assert.equal(m.high_risk_aps, 1, 'the open network was heard in this mission');
});

test("the archive's HIGH RISK tile counts what the rule set rates HIGH, not its own rule", async () => {
  /*
    The tile counted `is_vulnerable OR encryption = 'OPEN'`. A likely rogue
    access point and an unlocked WPS PIN are HIGH to the rule set -- red on the
    live map, counted by the live KPI, raised in the report -- and the archive
    listed the same mission with nothing high risk in it.
  */
  const id = await createMission('M');
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:01', encryption: 'OPEN' }), 13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:02', rogue_verdict: 'LIKELY', rogue_score: 70 }), 13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:03', wps_measured: true, wps_enabled: true, wps_locked: false }),
    13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:04' }), 13.7, 100.5);
  // Rule set 9: unlocked WPS 2.0 is MEDIUM, so the tile has to read the version
  // too, or it would count this one as HIGH while the report does not.
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:05', wps_measured: true, wps_enabled: true, wps_locked: false, wps_version: '2.0' }),
    13.7, 100.5);
  // Rule set 8: WPA2 with TKIP only is scored as WPA1 (HIGH), which the tile
  // can see only if it reads the cipher.
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:06', encryption: 'WPA2', cipher: 'TKIP', auth_type: 'WPA2-Personal' }),
    13.7, 100.5);

  const [m] = await getMissions();
  const replay = await getMissionData(id);
  assert.equal(m.total_aps, 6);
  assert.equal(m.high_risk_aps, replay.aps.filter(a => isHighRiskAp(a)).length,
    'the tile and the rule set disagree');
  assert.equal(m.high_risk_aps, 4, 'open, likely rogue, unlocked WPS 1.0 and TKIP-only WPA2 are each HIGH or worse; WPS 2.0 is not');
});

// ── The archive list's stored HIGH RISK counts (migration 032) ──────────────

/** Every mission's HIGH RISK count, computed now from the rows, with nothing stored. */
async function freshHighRisk() {
  const ids = (await raw().select('SELECT id FROM missions')).map(r => r.id);
  const rows = await raw().select(HIGH_RISK_ROWS_SQL, [JSON.stringify(ids)]);
  const out = Object.fromEntries(ids.map(id => [id, 0]));
  for (const r of rows) if (isHighRiskAp(r)) out[r.mission_id]++;
  return out;
}

const storedHighRisk = async () => Object.fromEntries(
  (await raw().select('SELECT id, high_risk_cache c, high_risk_cache_key k FROM missions'))
    .map(r => [r.id, { count: r.c, key: r.k }]));

/**
 * The list agrees with a fresh count, and what it stored is that count under
 * the current key.
 */
async function assertListedHighRiskIsFresh(label) {
  const listed = Object.fromEntries((await getMissions()).map(m => [m.id, m.high_risk_aps]));
  const fresh = await freshHighRisk();
  assert.deepEqual(listed, fresh, `${label}: the list disagrees with a fresh count`);
  const stored = await storedHighRisk();
  for (const [id, n] of Object.entries(fresh)) {
    assert.deepEqual(stored[id], { count: n, key: highRiskCacheKey() }, `${label}: stored count of ${id}`);
  }
}

/** Two finished surveys of the same street, counted once so both are stored. */
async function twoStoredSurveys() {
  const a = await createMission('A');
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:01', encryption: 'OPEN' }), 13.7, 100.5);
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:02' }), 13.7, 100.5);
  // Heard without a security reading: this mission's row is empty there, so
  // the count reads the shared row's.
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:03', encryption: '' }), 13.7, 100.5);
  await completeMission(a);
  const b = await createMission('B');
  await logAccessPoint(b, ap({ bssid: 'AA:00:00:00:00:02' }), 13.7, 100.5);
  await completeMission(b);
  await assertListedHighRiskIsFresh('first open');
  assert.deepEqual(Object.values(await storedHighRisk()).map(s => s.count).sort(), [0, 1]);
  return { a, b };
}

test('the archive list stores each mission\'s HIGH RISK count, and the next open reads no access-point rows', async () => {
  /*
    Every open carried one row per (mission, access point) to the window,
    with every field the rule set reads, to recount what had not changed:
    about 11 MB per open on a test database of 50 missions and 30,000 rows.
  */
  const { a, b } = await twoStoredSurveys();
  const rows = await rowsSelectedDuring(() => getMissions());
  assert.equal(rows.length, 2, 'a second open read access-point rows again');
  assert.deepEqual(rows.map(r => r.id).sort(), [a, b].sort());

  // A sighting in A: only A is recounted, from A's rows.
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:04', encryption: 'WEP' }), 13.7, 100.5);
  const again = await rowsSelectedDuring(() => getMissions());
  const accessPointRows = again.filter(r => 'mission_id' in r);
  assert.ok(accessPointRows.length > 0, 'A was not recounted');
  assert.ok(accessPointRows.every(r => r.mission_id === a), 'B was recounted though nothing it read changed');
  await assertListedHighRiskIsFresh('after a sighting');
});

test('a stored count is used as it is: it is not recounted while its key is current', async () => {
  // The other half of the test above: if the list still recounted, a wrong
  // stored number would not show. It must, or the store would be decoration.
  const { a } = await twoStoredSurveys();
  await raw().execute('UPDATE missions SET high_risk_cache = 7 WHERE id = $1', [a]);
  const byId = Object.fromEntries((await getMissions()).map(m => [m.id, m.high_risk_aps]));
  assert.equal(byId[a], 7);
});

test('a count stored under another rule set or query is recounted', async () => {
  const { a, b } = await twoStoredSurveys();
  await raw().execute("UPDATE missions SET high_risk_cache = 7, high_risk_cache_key = 'rules 9.1; rows 00000000'");
  await assertListedHighRiskIsFresh('after a version change');
  // A key the app never wrote, and an empty one, are not the current one either.
  await raw().execute("UPDATE missions SET high_risk_cache = 7, high_risk_cache_key = NULL WHERE id = $1", [a]);
  await raw().execute("UPDATE missions SET high_risk_cache = NULL, high_risk_cache_key = $2 WHERE id = $1", [b, highRiskCacheKey()]);
  await assertListedHighRiskIsFresh('after a missing key or count');
  assert.match(highRiskCacheKey(), new RegExp(`^rules ${HIGH_RISK_RULES_VERSION.replace('.', '\\.')}; rows [0-9a-f]{8}$`));
});

test('every write a count depends on clears it, so the list always matches a fresh count', async () => {
  const { a, b } = await twoStoredSurveys();
  const cleared = async (id, label) => {
    const s = (await storedHighRisk())[id];
    assert.deepEqual(s, { count: null, key: null }, `${label}: the stored count of ${id} survived`);
  };

  // A new network in A.
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:05', encryption: 'OPEN' }), 13.7, 100.5);
  await cleared(a, 'new sighting');
  assert.equal((await storedHighRisk())[b].key, highRiskCacheKey(), 'B saw nothing new and keeps its count');
  await assertListedHighRiskIsFresh('new sighting');

  // A rogue verdict on a network A already had.
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:02', rogue_verdict: 'LIKELY', rogue_score: 80 }), 13.7, 100.5);
  await cleared(a, 'verdict');
  await assertListedHighRiskIsFresh('verdict');

  // WPS measured on, unlocked 1.0 (HIGH), then measured off.
  await logAccessPoint(b, ap({ bssid: 'AA:00:00:00:00:02', wps_measured: true, wps_enabled: true, wps_locked: false, wps_version: '1.0' }), 13.7, 100.5);
  await cleared(b, 'WPS on');
  await assertListedHighRiskIsFresh('WPS on');
  const withWps = (await freshHighRisk())[b];
  await logAccessPoint(b, ap({ bssid: 'AA:00:00:00:00:02', wps_measured: true, wps_enabled: false, wps_locked: false }), 13.7, 100.5);
  await cleared(b, 'WPS off');
  await assertListedHighRiskIsFresh('WPS off');
  assert.equal((await freshHighRisk())[b], withWps - 1, 'the WPS reading moved the count');

  // Another mission updates the shared row A's empty reading falls back to.
  const before = (await freshHighRisk())[a];
  const c = await createMission('C');
  await logAccessPoint(c, ap({ bssid: 'AA:00:00:00:00:03', encryption: 'OPEN' }), 13.7, 100.5);
  await cleared(a, 'shared row');
  await assertListedHighRiskIsFresh('shared row');
  assert.equal((await freshHighRisk())[a], before + 1, 'A reads the shared row where its own is empty');

  // Deletion: one of A's rows, a shared row, and a whole mission.
  await raw().execute("DELETE FROM mission_access_points WHERE mission_id = $1 AND bssid = 'AA:00:00:00:00:01'", [a]);
  await cleared(a, 'mission row deleted');
  await assertListedHighRiskIsFresh('mission row deleted');
  await logAccessPoint(b, ap({ bssid: 'AA:00:00:00:00:06', encryption: 'OPEN', rssi: null }), 13.7, 100.5);
  await assertListedHighRiskIsFresh('before the shared row goes');
  await raw().execute("DELETE FROM access_points WHERE bssid = 'AA:00:00:00:00:06'");
  await cleared(b, 'shared row deleted');
  await assertListedHighRiskIsFresh('shared row deleted');
  await deleteMission(c);
  await assertListedHighRiskIsFresh('mission deleted');

  // A write from outside this module is covered as well: the database clears it.
  raw().raw.exec(`UPDATE mission_access_points SET rogue_verdict = 'CONFIRMED' WHERE mission_id = '${b}'`);
  await cleared(b, 'raw SQL');
  await assertListedHighRiskIsFresh('raw SQL');
});

test('a later sighting that changes nothing a count reads leaves every stored count in place', async () => {
  /*
    Every sighting rewrites the shared row's `last_seen`. Clearing on that
    would clear every earlier survey of the same streets each time the area
    was driven again, and the list would recount them all.
  */
  const { a, b } = await twoStoredSurveys();
  const c = await createMission('C');
  await logAccessPoint(c, ap({ bssid: 'AA:00:00:00:00:02' }), 13.7, 100.5);
  await saveApLocation('AA:00:00:00:00:02', 13.71, 100.51, 'centroid', 50);
  const stored = await storedHighRisk();
  assert.equal(stored[a].key, highRiskCacheKey());
  assert.equal(stored[b].key, highRiskCacheKey());
  assert.deepEqual(stored[c], { count: null, key: null });
  await assertListedHighRiskIsFresh('after an unchanged sighting');
});

test('a count that raced a sighting is returned but not stored', async () => {
  /*
    The drawer can open during a survey. A sighting that lands after the
    missions to count were read, but before or while their rows are, would
    otherwise leave a count stored that the database never cleared.
  */
  for (const when of ['before the rows are read', 'after the rows are read']) {
    const a = await createMission(`A ${when}`);
    await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:01', encryption: 'OPEN' }), 13.7, 100.5);
    const realSelect = db.select;
    db.select = async (sql, values) => {
      const sighting = () => db.raw.prepare(
        `INSERT INTO mission_access_points (mission_id, bssid, encryption) VALUES ('${a}', 'AA:00:00:00:00:09', 'OPEN')`).run();
      if (sql !== HIGH_RISK_ROWS_SQL) return realSelect.call(db, sql, values);
      if (when === 'before the rows are read') sighting();
      const out = await realSelect.call(db, sql, values);
      if (when === 'after the rows are read') sighting();
      return out;
    };
    try { await getMissions(); } finally { db.select = realSelect; }
    assert.deepEqual((await storedHighRisk())[a], { count: null, key: null }, `${when}: a count was stored that the sighting outdated`);
    await raw().execute("INSERT INTO access_points (bssid, encryption) VALUES ('AA:00:00:00:00:09', 'OPEN') ON CONFLICT DO NOTHING");
    await assertListedHighRiskIsFresh(when);
    raw().raw.exec('DELETE FROM mission_access_points; DELETE FROM scan_logs; DELETE FROM access_points; DELETE FROM missions');
  }
});

test('the shared-row trigger watches every column the count reads from the shared row', async () => {
  /*
    The trigger on `access_points` clears a count only when a column it lists
    changes, so that a sighting that changes nothing keeps the earlier
    surveys' counts. A column the query reads and the trigger does not list
    would leave a count stored after the value it was counted from changed.
  */
  const read = new Set([...HIGH_RISK_ROWS_SQL.matchAll(/\ba\.(\w+)/g)].map(m => m[1]));
  const [{ sql }] = await raw().select("SELECT sql FROM sqlite_master WHERE name = 'trg_risk_cache_ap_update'");
  const watched = new Set(/UPDATE OF ([\w\s,]+?)\s+ON access_points/.exec(sql)[1].split(',').map(s => s.trim()));
  const compared = new Set([...sql.matchAll(/OLD\.(\w+) IS NOT NEW\.\1/g)].map(m => m[1]));
  for (const col of read) {
    assert.ok(watched.has(col), `the trigger does not fire on ${col}`);
    assert.ok(compared.has(col), `the trigger does not compare ${col}`);
  }
});

/*
  The networks of one device, read back together (v2.0.8). A router's named
  2.4 GHz network heard from a stop west of it and its hidden 5 GHz network
  from a stop east: neither alone has a baseline, and each was "no position".
  Replayed, they are one device, placed once, and the hidden one is named by
  its sibling.
*/
test('a replay groups the networks of one device and places them together', async () => {
  const id = await createMission('M');
  const M = 111320, mLon = M * Math.cos(13.7563 * Math.PI / 180);
  const box = { lat: 13.7563 + 25 / M, lon: 100.5018 };
  const rssiAt = (lat, lon, mhz) => {
    const d = Math.max(1, Math.hypot((lat - box.lat) * M, (lon - box.lon) * mLon));
    return Math.round(-40 - 20 * Math.log10(mhz / 2437) - 25 * Math.log10(d));
  };
  for (let i = 0; i < 6; i++) {
    const west = { lat: 13.7563 + Math.floor(i / 3) * 3 / M, lon: 100.5018 + (-30 + (i % 3) * 3) / mLon };
    const east = { lat: 13.7563 + Math.floor(i / 3) * 3 / M, lon: 100.5018 + (30 + (i % 3) * 3) / mLon };
    await logAccessPoint(id, ap({ bssid: '00:11:22:33:44:55', ssid: 'Office', frequency: 2437, rssi: rssiAt(west.lat, west.lon, 2437) }), west.lat, west.lon);
    await logAccessPoint(id, ap({ bssid: '00:11:22:33:44:56', ssid: '', frequency: 5180, band: '5G', rssi: rssiAt(east.lat, east.lon, 5180) }), east.lat, east.lon);
  }
  // An unrelated network at the west stop: a device of its own.
  await logAccessPoint(id, ap({ bssid: 'AA:BB:CC:DD:EE:77', ssid: 'Other' }), 13.7563, 100.5018 - 30 / mLon);

  const { aps } = await getMissionData(id);
  const by = Object.fromEntries(aps.map(a => [a.bssid, a]));
  const named = by['00:11:22:33:44:55'];
  const hidden = by['00:11:22:33:44:56'];
  for (const a of [named, hidden]) {
    assert.equal(a.device_id, '00:11:22:33:44:55');
    assert.equal(a.device_networks, 2);
    assert.equal(a.location_resolved, true, `${a.bssid} was left unplaced`);
    assert.equal(a.location_pooled, true);
    assert.match(JSON.parse(a.location_notes)[0], /^Placed with its device/);
  }
  assert.deepEqual([named.device_index, hidden.device_index], [1, 2]);
  assert.equal(hidden.device_named_ssid, 'Office');
  assert.equal(named.device_named_ssid, null);
  assert.equal(by['AA:BB:CC:DD:EE:77'].device_networks, 1);
  assert.equal(by['AA:BB:CC:DD:EE:77'].location_pooled, false);
});

test('a replay keeps the two-groups mark of a network placed with its device', async () => {
  // Review of v2.1.4, positions finding 1: the same drive as the store's test,
  // read back from the database. Port Kestrel, a copy 500 m away.
  const id = await createMission('M');
  const lat0 = 19.8421, lon0 = -141.2367, M = 111320, mLon = M * Math.cos(lat0 * Math.PI / 180);
  const cloned = '00:00:5E:00:53:10', guest = '00:00:5E:00:53:11';
  let k = 0;
  for (const east of [-30, 530]) {
    for (let north = -250; north <= 250; north += 25) {
      const lat = lat0 + north / M, lon = lon0 + east / mLon;
      const wobble = [2, -3, 1, 3, -2, -1][k++ % 6];
      const rssi = radio => Math.round(20 - 20 * Math.log10(Math.hypot(east - radio, north)) - 20 * Math.log10(2437) + 27.55) + wobble;
      await logAccessPoint(id, ap({ bssid: cloned, ssid: 'Office', frequency: 2437, rssi: Math.max(rssi(0), rssi(500)) }), lat, lon);
      if (rssi(0) >= -91) await logAccessPoint(id, ap({ bssid: guest, ssid: 'Guest', frequency: 2437, rssi: rssi(0) }), lat, lon);
    }
  }
  const { aps } = await getMissionData(id);
  const by = Object.fromEntries(aps.map(a => [a.bssid, a]));
  assert.equal(by[cloned].device_networks, 2);
  assert.equal(by[cloned].location_pooled, true);
  assert.equal(by[cloned].location_two_groups, true, 'the device pass dropped the mark');
  assert.match(JSON.parse(by[cloned].location_notes)[0], /^Heard at two groups of places /);
  assert.ok(!by[guest].location_two_groups);
  assert.deepEqual([by[cloned].latitude, by[cloned].longitude], [by[guest].latitude, by[guest].longitude]);
});

// ── Deleting a mission ──────────────────────────────────────────────────────

test('deleting a mission leaves nothing of it behind', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  await logGps(id, 13.7, 100.5, 90, 5);
  await computeAndStoreCoverage(id);
  await upsertFindings([finding()], { mission_id: id });
  await createBaseline('before', { mission_id: id, findings: [finding()] });

  await deleteMission(id);

  for (const table of ['gps_logs', 'scan_logs', 'mission_coverage', 'findings', 'assessment_baselines',
                       'mission_access_points']) {
    const [row] = await raw().select(`SELECT count(*) n FROM ${table} WHERE mission_id = $1`, [id]);
    // `findings` and `assessment_baselines` have no foreign key, so nothing
    // cascaded to them: rows describing a deleted mission went on being counted
    // by every query that does not filter by mission.
    assert.equal(row.n, 0, `${table} still holds rows for the deleted mission`);
  }
  const [aps] = await raw().select('SELECT count(*) n FROM access_points');
  assert.equal(aps.n, 0, 'a network no other mission saw goes with the mission');
  const [kept] = await raw().select('SELECT count(*) n FROM baseline_findings');
  assert.equal(kept.n, 0, 'a deleted baseline takes its recorded findings with it');
});

test('deleting a mission takes the networks only it saw, and keeps those another mission saw', async () => {
  /*
    `access_points` is shared between missions and was never touched by the
    delete, so a network seen only in a deleted survey kept its name, security
    and position in the file with no mission left that saw it.
  */
  const a = await createMission('A');
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:01' }), 13.7, 100.5);              // A only
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:02' }), 13.7, 100.5);              // A and B
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:03', rssi: null }), 13.7, 100.5);  // A only, no reading
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:04' }), 13.7, 100.5);              // A, and B without a reading
  const b = await createMission('B');
  await logAccessPoint(b, ap({ bssid: 'AA:00:00:00:00:02' }), 13.7, 100.5);
  await logAccessPoint(b, ap({ bssid: 'AA:00:00:00:00:04', rssi: null }), 13.7, 100.5);

  await deleteMission(a);

  const left = (await raw().select('SELECT bssid FROM access_points ORDER BY bssid')).map(r => r.bssid);
  assert.deepEqual(left, ['AA:00:00:00:00:02', 'AA:00:00:00:00:04']);
  assert.deepEqual((await getMissionData(b)).aps.map(x => x.bssid), ['AA:00:00:00:00:02'],
    'the mission that is kept replays as it did');
  const [kept] = await getMissions();
  assert.equal(kept.total_aps, 2);
});

test('a network still referenced elsewhere stays, and does not make the delete fail', async () => {
  // A reading with no `mission_access_points` row beside it (not something the
  // app writes, but the foreign key would abort the whole delete if it were
  // missed), and a v1 `vulnerability_results` row, which v2 never writes.
  const a = await createMission('A');
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:01' }), 13.7, 100.5);
  await logAccessPoint(a, ap({ bssid: 'AA:00:00:00:00:02' }), 13.7, 100.5);
  const b = await createMission('B');
  await raw().execute(`INSERT INTO scan_logs (mission_id, bssid, rssi) VALUES ($1, 'AA:00:00:00:00:01', -60)`, [b]);
  await raw().execute(`INSERT INTO vulnerability_results (bssid) VALUES ('AA:00:00:00:00:02')`);

  await deleteMission(a);

  const left = (await raw().select('SELECT bssid FROM access_points ORDER BY bssid')).map(r => r.bssid);
  assert.deepEqual(left, ['AA:00:00:00:00:01', 'AA:00:00:00:00:02']);
  assert.equal((await getMissions()).length, 1, 'the mission was deleted');
});

test('networks left behind by deletes before v2.0.13 are removed once, and nothing any mission saw goes (migration 033)', async () => {
  /*
    `deleteMission` never touched `access_points` before v2.0.13, so a network
    seen only in a deleted survey kept its row with nothing left that saw it:
    163 of 5,801 rows on one real database. 033 removes those, by the test
    `deleteMission` now uses.
  */
  const { DatabaseSync } = await import('node:sqlite');
  const { readFileSync } = await import('node:fs');
  const dir = new URL('../src-tauri/migrations/', import.meta.url);
  const files = migrationFiles();
  const old = new DatabaseSync(':memory:');
  old.exec('PRAGMA foreign_keys = ON');
  for (const f of files.filter(f => f < '033')) old.exec(readFileSync(new URL(f, dir), 'utf8'));
  old.exec(`
    INSERT INTO missions (id, name, status, start_time) VALUES ('A', 'A', 'COMPLETED', '2026-12-10 09:00:00');
    INSERT INTO access_points (bssid, encryption) VALUES
      ('AA:00:00:00:00:01', 'WPA2'),  -- A saw it, with a reading
      ('AA:00:00:00:00:02', 'OPEN'),  -- A saw it, without a reading
      ('AA:00:00:00:00:03', 'OPEN'),  -- a reading names it, no mission row (not written by v2)
      ('AA:00:00:00:00:04', 'WPA2'),  -- a v1 vulnerability_results row names it
      ('AA:00:00:00:00:05', 'OPEN'),  -- left behind by a delete
      ('AA:00:00:00:00:06', 'WPA2');  -- left behind by a delete
    INSERT INTO mission_access_points (mission_id, bssid, encryption) VALUES
      ('A', 'AA:00:00:00:00:01', 'WPA2'), ('A', 'AA:00:00:00:00:02', 'OPEN');
    INSERT INTO scan_logs (mission_id, bssid, rssi) VALUES ('A', 'AA:00:00:00:00:01', -60), ('A', 'AA:00:00:00:00:03', -70);
    INSERT INTO vulnerability_results (bssid) VALUES ('AA:00:00:00:00:04');
    UPDATE missions SET high_risk_cache = 1, high_risk_cache_key = 'k';
  `);
  for (const f of files.filter(f => f >= '033' && f < '034')) old.exec(readFileSync(new URL(f, dir), 'utf8'));
  const left = old.prepare('SELECT bssid FROM access_points ORDER BY bssid').all().map(r => r.bssid);
  const stored = { ...old.prepare("SELECT high_risk_cache c, high_risk_cache_key k FROM missions WHERE id = 'A'").get() };
  const fkProblems = old.prepare('PRAGMA foreign_key_check').all();
  old.close();
  assert.deepEqual(left, ['AA:00:00:00:00:01', 'AA:00:00:00:00:02', 'AA:00:00:00:00:03', 'AA:00:00:00:00:04']);
  assert.deepEqual(stored, { c: 1, k: 'k' }, "removing networks no mission saw changed a mission's stored count");
  assert.deepEqual(fkProblems, []);
});

test('a replayed mission shows what that mission saw, not a later one', async () => {
  // access_points is one row per BSSID, and the upsert never touched the
  // encryption, so the first sighting ever recorded won for every mission.
  const a = await createMission('A');
  await logAccessPoint(a, ap({ encryption: 'OPEN', is_vulnerable: true }), 13.7, 100.5);
  await completeMission(a);
  const b = await createMission('B');
  await logAccessPoint(b, ap({ encryption: 'WPA2', is_vulnerable: false }), 13.7, 100.5);

  const replayA = await getMissionData(a);
  const replayB = await getMissionData(b);
  assert.equal(replayA.aps[0].encryption, 'OPEN');
  assert.equal(replayB.aps[0].encryption, 'WPA2', 'the retest saw WPA2 and must replay as WPA2');
  assert.equal(Number(replayB.aps[0].is_vulnerable), 0);

  const byId = Object.fromEntries((await getMissions()).map(m => [m.id, m.high_risk_aps]));
  assert.equal(byId[a], 1);
  assert.equal(byId[b], 0, 'the retest is not high-risk because an earlier survey was');
});

test('a later reading within a mission corrects an earlier one', async () => {
  const m = await createMission('M');
  await logAccessPoint(m, ap({ encryption: 'WPA2', cipher: null, auth_type: null }), 13.7, 100.5);
  await logAccessPoint(m, ap({ encryption: 'WPA3', cipher: 'CCMP', auth_type: 'SAE' }), 13.7, 100.5);
  const [row] = (await getMissionData(m)).aps;
  assert.equal(row.encryption, 'WPA3');
  assert.equal(row.cipher, 'CCMP');
  const [shared] = await raw().select('SELECT encryption, cipher FROM access_points');
  assert.equal(shared.encryption, 'WPA3', 'the shared row takes the freshest reading too');
});

test('the OWE transition pairing is stored with the open half, and the replay and the tile rate it (migration 025)', async () => {
  const m = await createMission('M');
  const pair = { owe_transition_bssid: 'AA:BB:CC:DD:EE:02', owe_transition_ssid: 'owe-hidden' };
  await logAccessPoint(m, ap({ encryption: 'OPEN', auth_type: 'Open', cipher: 'None', ...pair }), 13.7, 100.5);
  // A later sighting that read no element (the netsh fallback) does not erase it.
  await logAccessPoint(m, ap({ encryption: 'OPEN', auth_type: 'Open', cipher: 'None' }), 13.7, 100.5);
  const [row] = (await getMissionData(m)).aps;
  assert.equal(row.owe_transition_bssid, pair.owe_transition_bssid);
  assert.equal(row.owe_transition_ssid, pair.owe_transition_ssid);
  assert.equal(isHighRiskAp(row), false, 'the open half of an OWE pair is MEDIUM, not CRITICAL');
  const [mission] = await getMissions();
  assert.equal(mission.high_risk_aps, 0, 'the tile reads the pairing too');
  const [shared] = await raw().select('SELECT owe_transition_bssid FROM access_points');
  assert.equal(shared.owe_transition_bssid, pair.owe_transition_bssid);
});

test('a replayed mission shows the WPS that mission measured, not a later one (migration 029)', async () => {
  // WPS was read from the shared row, which holds the latest reading from any
  // mission: A's unlocked WPS 1.0 (HIGH) was gone once B read WPS off, and C,
  // which never measured WPS, gained B's reading as its own.
  const a = await createMission('A');
  await logAccessPoint(a, ap({ wps_measured: true, wps_enabled: true, wps_locked: false, wps_version: '1.0' }), 13.7, 100.5);
  await completeMission(a);
  const c = await createMission('C');
  await logAccessPoint(c, ap({ bssid: 'AA:BB:CC:DD:EE:02' }), 13.7, 100.5);
  await completeMission(c);
  const b = await createMission('B');
  await logAccessPoint(b, ap({ wps_measured: true, wps_enabled: false, wps_locked: false }), 13.7, 100.5);
  await logAccessPoint(b, ap({ bssid: 'AA:BB:CC:DD:EE:02', wps_measured: true, wps_enabled: true, wps_locked: false, wps_version: '1.0' }), 13.7, 100.5);

  const [replayA] = (await getMissionData(a)).aps;
  assert.equal(Number(replayA.wps_enabled), 1, "A's finding is A's to keep");
  assert.equal(replayA.wps_version, '1.0');
  assert.ok(replayA.wps_scanned_at);
  assert.equal(isHighRiskAp(replayA), true);

  const [replayC] = (await getMissionData(c)).aps;
  assert.equal(replayC.wps_scanned_at, null, 'C never measured WPS');
  assert.equal(Number(replayC.wps_enabled), 0);
  assert.equal(isHighRiskAp(replayC), false);

  const byBssid = Object.fromEntries((await getMissionData(b)).aps.map(r => [r.bssid, r]));
  assert.equal(Number(byBssid['AA:BB:CC:DD:EE:01'].wps_enabled), 0);
  assert.ok(byBssid['AA:BB:CC:DD:EE:01'].wps_scanned_at, 'B measured it: off is a reading');
  assert.equal(Number(byBssid['AA:BB:CC:DD:EE:02'].wps_enabled), 1);

  const byId = Object.fromEntries((await getMissions()).map(m => [m.id, m.high_risk_aps]));
  assert.equal(byId[a], 1, 'the archive list keeps A high risk');
  assert.equal(byId[c], 0, 'and does not make C high risk for what B found');
  assert.equal(byId[b], 1);
});

test('a sighting without a WPS reading leaves the mission’s measurement as it was', async () => {
  const m = await createMission('M');
  await logAccessPoint(m, ap({ wps_measured: true, wps_enabled: true, wps_locked: true, wps_version: '2.0' }), 13.7, 100.5);
  await logAccessPoint(m, ap({ wps_enabled: false }), 13.7, 100.5);
  const [row] = await raw().select('SELECT wps_enabled, wps_locked, wps_version, wps_scanned_at FROM mission_access_points');
  assert.equal(row.wps_enabled, 1);
  assert.equal(row.wps_locked, 1);
  assert.equal(row.wps_version, '2.0');
  assert.ok(row.wps_scanned_at);
});

test('a measured sighting with WPS off clears the version an earlier one recorded', async () => {
  // It sends no version, and COALESCE kept the earlier one: "WPS 1.0" beside
  // wps_enabled = 0, in the mission's row and in the shared one.
  const m = await createMission('M');
  await logAccessPoint(m, ap({ wps_measured: true, wps_enabled: true, wps_locked: false, wps_version: '1.0' }), 13.7, 100.5);
  await logAccessPoint(m, ap({ wps_measured: true, wps_enabled: false, wps_locked: false }), 13.7, 100.5);
  const [mine] = await raw().select('SELECT wps_enabled, wps_version FROM mission_access_points');
  assert.equal(mine.wps_enabled, 0);
  assert.equal(mine.wps_version, null);
  const [shared] = await raw().select('SELECT wps_enabled, wps_version FROM access_points');
  assert.equal(shared.wps_enabled, 0);
  assert.equal(shared.wps_version, null);
});

test('a sighting without a WPS reading leaves the shared row’s measured version as it was', async () => {
  const m = await createMission('M');
  await logAccessPoint(m, ap({ wps_measured: true, wps_enabled: true, wps_locked: false, wps_version: '2.0' }), 13.7, 100.5);
  await logAccessPoint(m, ap({ wps_enabled: false, wps_version: '1.0' }), 13.7, 100.5);
  const [shared] = await raw().select('SELECT wps_enabled, wps_version FROM access_points');
  assert.equal(shared.wps_enabled, 1);
  assert.equal(shared.wps_version, '2.0');
});

test('migration 029 gives an older mission the shared WPS reading only if it was taken during that mission', async () => {
  /*
    A database as it stood at 028: the shared row's reading was taken during
    mission B, so it is B's. A, earlier, gets "not measured" rather than B's
    reading; the pre-013 positive with no time stays with every mission, as it
    replayed until now.
  */
  const { DatabaseSync } = await import('node:sqlite');
  const { readFileSync } = await import('node:fs');
  const dir = new URL('../src-tauri/migrations/', import.meta.url);
  const files = migrationFiles();
  const old = new DatabaseSync(':memory:');
  for (const f of files.filter(f => f < '029')) old.exec(readFileSync(new URL(f, dir), 'utf8'));
  old.exec(`
    INSERT INTO missions (id, name, status, start_time, end_time) VALUES
      ('A', 'A', 'COMPLETED', '2026-11-01 09:00:00', '2026-11-01 10:00:00'),
      ('B', 'B', 'COMPLETED', '2026-11-02 09:00:00', '2026-11-02 10:00:00');
    INSERT INTO access_points (bssid, encryption, wps_enabled, wps_locked, wps_version, wps_scanned_at) VALUES
      ('AA:01', 'WPA2', 1, 0, '1.0', '2026-11-02T09:30:00Z'),
      ('AA:02', 'WPA2', 1, 0, NULL, NULL);
    INSERT INTO mission_access_points (mission_id, bssid, first_seen, last_seen) VALUES
      ('A', 'AA:01', '2026-11-01 09:10:00', '2026-11-01 09:50:00'),
      ('B', 'AA:01', '2026-11-02 09:10:00', '2026-11-02 09:50:00'),
      ('A', 'AA:02', '2026-11-01 09:10:00', '2026-11-01 09:50:00');
  `);
  for (const f of files.filter(f => f >= '029' && f < '030')) old.exec(readFileSync(new URL(f, dir), 'utf8'));
  const rows = Object.fromEntries(old.prepare(
    'SELECT mission_id, bssid, wps_enabled, wps_version, wps_scanned_at FROM mission_access_points').all()
    .map(r => [`${r.mission_id}/${r.bssid}`, { ...r }]));
  old.close();
  assert.equal(rows['B/AA:01'].wps_enabled, 1, "B's own reading");
  assert.equal(rows['B/AA:01'].wps_version, '1.0');
  assert.ok(rows['B/AA:01'].wps_scanned_at);
  assert.equal(rows['A/AA:01'].wps_scanned_at, null, "B's reading is not A's");
  assert.equal(rows['A/AA:01'].wps_enabled, null);
  assert.equal(rows['A/AA:02'].wps_enabled, 1, 'an untimed positive stays');
});

// ── Coverage ────────────────────────────────────────────────────────────────

const gpsAt = async (missionId, lat, lon, timestamp) => {
  await raw().execute(
    'INSERT INTO gps_logs (mission_id, latitude, longitude, timestamp) VALUES ($1,$2,$3,$4)',
    [missionId, lat, lon, timestamp]
  );
};

test('distance is not counted across a GPS dropout', async () => {
  const id = await createMission('M');
  // Two points 5 seconds apart, then a jump after a 10-minute outage.
  await gpsAt(id, 13.700, 100.500, '2026-09-29 10:00:00');
  await gpsAt(id, 13.701, 100.500, '2026-09-29 10:00:05');
  await gpsAt(id, 13.900, 100.500, '2026-09-29 10:10:05');

  const coverage = await computeAndStoreCoverage(id);
  assert.equal(coverage.gap_count, 1);
  assert.equal(coverage.max_gap_seconds, 600);
  // ~111 m for 0.001 degrees of latitude. The straight line over the outage
  // would be ~22 km, and calling that surveyed distance overstates coverage.
  assert.ok(coverage.distance_metres > 90 && coverage.distance_metres < 130,
    `distance was ${coverage.distance_metres}`);
});

test('distance is not counted across a pause, however short', async () => {
  const id = await createMission('M');
  await gpsAt(id, 13.700, 100.500, '2026-09-29 10:00:00');
  await gpsAt(id, 13.701, 100.500, '2026-09-29 10:00:05');
  await raw().execute("INSERT INTO mission_events (mission_id, at, kind) VALUES ($1, '2026-09-29 10:00:06', 'PAUSED')", [id]);
  await raw().execute("INSERT INTO mission_events (mission_id, at, kind) VALUES ($1, '2026-09-29 10:00:15', 'RESUMED')", [id]);
  // Twenty seconds later, a kilometre on: not a dropout, but nobody recorded it.
  await gpsAt(id, 13.710, 100.500, '2026-09-29 10:00:25');
  await gpsAt(id, 13.711, 100.500, '2026-09-29 10:00:30');
  const coverage = await computeAndStoreCoverage(id);
  assert.equal(coverage.gap_count, 0);
  assert.ok(coverage.distance_metres > 200 && coverage.distance_metres < 250,
    `two 111 m legs, not the kilometre across the pause: ${coverage.distance_metres}`);
});

test('the share of the route recorded on a fix with HDOP over 2 is stated (migration 026)', async () => {
  const id = await createMission('M');
  const at = (lat, ts, hdop) => raw().execute(
    'INSERT INTO gps_logs (mission_id, latitude, longitude, timestamp, hdop) VALUES ($1,$2,$3,$4,$5)',
    [id, lat, 100.5, ts, hdop]);
  await at(13.700, '2026-09-29 10:00:00', 0.9);
  await at(13.701, '2026-09-29 10:00:05', 0.9);
  await at(13.702, '2026-09-29 10:00:10', 3.1);
  await at(13.703, '2026-09-29 10:00:15', 0.8);
  const coverage = await computeAndStoreCoverage(id);
  assert.match(coverage.notes, /33% of the route \(111 m of 334 m with a stated HDOP\) was recorded on a fix with HDOP over 2/);

  const clean = await createMission('C');
  await gpsAt(clean, 13.700, 100.500, '2026-09-29 10:00:00');
  await gpsAt(clean, 13.701, 100.500, '2026-09-29 10:00:05');
  assert.doesNotMatch((await computeAndStoreCoverage(clean)).notes ?? '', /HDOP over 2/,
    'a route with no stated HDOP claims nothing about it');
});

test('a clean track records a longest gap of zero, not "not computed"', async () => {
  const id = await createMission('M');
  await gpsAt(id, 13.700, 100.500, '2026-09-29 10:00:00');
  await gpsAt(id, 13.701, 100.500, '2026-09-29 10:00:05');
  const coverage = await computeAndStoreCoverage(id);
  // `maxGap || null` stored 0 as NULL, so a clean track and an uncomputed one
  // read identically in the report's coverage table.
  assert.equal(coverage.gap_count, 0);
  assert.equal(coverage.max_gap_seconds, 0);
  assert.equal(coverage.gap_threshold_seconds, GAP_THRESHOLD_SECONDS);
});

test('a mission with no track says so instead of reporting zero coverage', async () => {
  const id = await createMission('M');
  const coverage = await computeAndStoreCoverage(id);
  assert.equal(coverage.point_count, 0);
  assert.match(coverage.notes, /No GPS track was recorded/);
  assert.equal(coverage.bbox_min_lat, null);
});

test('missing HDOP is named rather than left to look like precision', async () => {
  const id = await createMission('M');
  await gpsAt(id, 13.700, 100.500, '2026-09-29 10:00:00');
  await logAccessPoint(id, ap(), 13.7, 100.5); // no fix quality passed
  const coverage = await computeAndStoreCoverage(id);
  assert.equal(coverage.avg_hdop, null);
  assert.match(coverage.notes, /No HDOP was recorded/);
});

test('the band breakdown adds up to the access points it describes', async () => {
  const id = await createMission('M');
  await logAccessPoint(id, ap({ bssid: 'AA:00:00:00:00:01', band: '2.4G', frequency: 2437 }), 13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:00:00:00:00:02', band: '5G', frequency: 5180 }), 13.7, 100.5);
  await logAccessPoint(id, ap({ bssid: 'AA:00:00:00:00:03', band: null, frequency: null }), 13.7, 100.5);
  // A value outside the vocabulary, as an older build or a different enrichment
  // path could have written. It used to land in none of the four counters.
  await raw().execute("UPDATE access_points SET band = '5 GHz' WHERE bssid = 'AA:00:00:00:00:02'");

  const coverage = await computeAndStoreCoverage(id);
  const total = coverage.aps_2g + coverage.aps_5g + coverage.aps_6g + coverage.aps_unknown_band;
  assert.equal(total, 3, `the four counters must reconcile; got ${JSON.stringify(coverage).slice(0, 200)}`);
  assert.equal(coverage.aps_2g, 1);
  assert.equal(coverage.aps_unknown_band, 2, 'one NULL and one unrecognised string');
});

test('coverage is recomputed in place rather than duplicated', async () => {
  const id = await createMission('M');
  await gpsAt(id, 13.700, 100.500, '2026-09-29 10:00:00');
  await computeAndStoreCoverage(id);
  await gpsAt(id, 13.701, 100.500, '2026-09-29 10:00:05');
  const second = await computeAndStoreCoverage(id);
  const [row] = await raw().select('SELECT count(*) n FROM mission_coverage WHERE mission_id = $1', [id]);
  assert.equal(row.n, 1);
  assert.equal(second.point_count, 2);
  assert.deepEqual(await getCoverage(id), second);
});

test('coverage for a mission that has none is null, not an empty row', async () => {
  assert.equal(await getCoverage('no-such-mission'), null);
});

// ── Time that recorded nothing (migration 024) ──────────────────────────────

/** A mission with a set start and end, and a fix every 10 s over `[fromS, toS]` after its start. */
const missionWithTrack = async (fromS, toS, { start = '2026-12-12 11:00:00', durationS = 3600 } = {}) => {
  const id = await createMission('M');
  const startMs = Date.parse(start.replace(' ', 'T') + 'Z');
  const stamp = (s) => new Date(startMs + s * 1000).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, '');
  await raw().execute("UPDATE missions SET start_time = $1, end_time = $2, status = 'COMPLETED', end_reason = 'OPERATOR' WHERE id = $3",
    [start, stamp(durationS), id]);
  for (let s = fromS; s <= toS; s += 10) await gpsAt(id, 13.7 + s * 1e-6, 100.5, stamp(s));
  return { id, stamp };
};

test('time before the first fix is a gap, by the same rule as the middle', async () => {
  const { id } = await missionWithTrack(300, 3600);
  const c = await computeAndStoreCoverage(id);
  assert.equal(c.gap_count, 1);
  assert.equal(c.max_gap_seconds, 300);
  assert.equal(c.unrecorded_seconds, 300);
  assert.equal(c.recorded_seconds, 3300);
  const [span] = JSON.parse(c.unrecorded_spans);
  assert.equal(span.where, 'start');
  assert.equal(span.cause, 'UNEXPLAINED');
});

test('time after the last fix is a gap: the drive that stopped recording 36 minutes early', async () => {
  // The defect, as found: rows end at 11:47:17, END MISSION at 12:23:28, and the
  // stored coverage said 3812 s with no gaps.
  const { id } = await missionWithTrack(0, 1597, { start: '2026-12-12 11:20:00', durationS: 3808 });
  const c = await computeAndStoreCoverage(id);
  assert.equal(c.duration_seconds, 3808);
  assert.equal(c.gap_count, 1);
  assert.equal(c.max_gap_seconds, 3808 - 1590);
  assert.equal(c.unrecorded_seconds, 3808 - 1590);
  assert.ok(c.unrecorded_seconds / c.duration_seconds > 0.5);
  assert.match(c.notes, /recorded neither a fix nor a reading/);
});

test('both ends unrecorded are two gaps; a mission recorded throughout has none', async () => {
  const both = await missionWithTrack(120, 3000);
  const c = await computeAndStoreCoverage(both.id);
  assert.equal(c.gap_count, 2);
  assert.equal(c.max_gap_seconds, 600);
  assert.equal(c.unrecorded_seconds, 720);
  assert.deepEqual(spansOf(c).map(s => s.where), ['start', 'end']);

  const none = await missionWithTrack(0, 3600);
  const n = await computeAndStoreCoverage(none.id);
  assert.equal(n.gap_count, 0);
  assert.equal(n.unrecorded_seconds, 0);
  assert.equal(n.recorded_seconds, 3600);
  assert.deepEqual(spansOf(n), []);
});

test('an end within the threshold is not a gap', async () => {
  const { id } = await missionWithTrack(GAP_THRESHOLD_SECONDS, 3600 - GAP_THRESHOLD_SECONDS);
  const c = await computeAndStoreCoverage(id);
  assert.equal(c.gap_count, 0);
  assert.equal(c.unrecorded_seconds, 0);
});

test('readings count as recorded time even where the GPS track has a gap', async () => {
  const { id, stamp } = await missionWithTrack(0, 3600);
  await raw().execute("DELETE FROM gps_logs WHERE mission_id = $1 AND timestamp > $2 AND timestamp < $3", [id, stamp(1000), stamp(1200)]);
  await raw().execute("INSERT INTO access_points (bssid, ssid, encryption) VALUES ('AA:00:00:00:00:07', 'X', 'WPA2')");
  for (let s = 1010; s < 1200; s += 20) {
    await raw().execute('INSERT INTO scan_logs (mission_id, bssid, rssi, timestamp) VALUES ($1, $2, -60, $3)', [id, 'AA:00:00:00:00:07', stamp(s)]);
  }
  const c = await computeAndStoreCoverage(id);
  assert.equal(c.gap_count, 1, 'still a GPS gap');
  assert.equal(c.unrecorded_seconds, 0, 'but not unrecorded: the scanner was recording');
});

test('a pause is persisted, and explains the stretch it caused', async () => {
  const { id, stamp } = await missionWithTrack(0, 1590, { start: '2026-12-12 11:20:00', durationS: 3808 });
  await raw().execute("INSERT INTO mission_events (mission_id, at, kind, detail) VALUES ($1, $2, 'PAUSED', 'Paused by the operator.')", [id, stamp(1585)]);
  const c = await computeAndStoreCoverage(id);
  const [span] = JSON.parse(c.unrecorded_spans);
  assert.equal(span.cause, 'PAUSED');
  assert.equal(span.where, 'end');
  assert.equal(span.resumed, false);
  assert.equal(span.causeAt, stamp(1585));

  const lines = formatCoverage(c);
  const stretch = lines.find(l => l.startsWith('Unrecorded stretch:'));
  assert.ok(stretch, lines.join('\n'));
  assert.match(stretch, /paused by the operator at \d\d:\d\d and not resumed before the mission ended/);
  // The label is split from the value at the first colon: none before the times.
  assert.equal(stretch.indexOf(':'), 'Unrecorded stretch'.length);
  assert.ok(lines.some(l => /^Time recorded: 26m of 1h 3m; 36m \(58%\)/.test(l)), lines.join('\n'));
});

test('a pause that was resumed explains a stretch in the middle, and says nothing about the end', async () => {
  const { id, stamp } = await missionWithTrack(0, 3600);
  await raw().execute('DELETE FROM gps_logs WHERE mission_id = $1 AND timestamp > $2 AND timestamp < $3', [id, stamp(1200), stamp(1800)]);
  await recordMissionEvent(id, 'PAUSED', 'Paused by the operator.');
  await recordMissionEvent(id, 'RESUMED', 'Resumed by the operator.');
  await raw().execute('UPDATE mission_events SET at = $1 WHERE kind = $2', [stamp(1195), 'PAUSED']);
  await raw().execute('UPDATE mission_events SET at = $1 WHERE kind = $2', [stamp(1795), 'RESUMED']);
  const events = await getMissionEvents(id);
  assert.deepEqual(events.map(e => e.kind), ['PAUSED', 'RESUMED']);

  const [span] = JSON.parse((await computeAndStoreCoverage(id)).unrecorded_spans);
  assert.equal(span.where, 'middle');
  assert.equal(span.cause, 'PAUSED');
  assert.equal(span.resumed, true);
  const line = formatCoverage(await getCoverage(id)).find(l => l.startsWith('Unrecorded stretch:'));
  assert.doesNotMatch(line, /not resumed/);
});

test('an event\'s detail is cut at 500 characters, never through a surrogate pair', async () => {
  // The detail can be the engine's own message. Cut at 500 UTF-16 units, an
  // emoji across the 500th left half a pair, and the Tauri IPC refused the
  // write (serde_json rejects a lone surrogate): the event that explains a
  // stretch with no data was lost.
  const { id } = await missionWithTrack(0, 600);
  await recordMissionEvent(id, 'SCAN_ERROR', `${'x'.repeat(499)}\u{1F69A} and more`);
  const [event] = await getMissionEvents(id);
  assert.ok(event, 'the event was not written');
  assert.equal(event.detail, `${'x'.repeat(499)}\u{1F69A}`);
});

test('an event recorded too long before a stretch does not explain it', () => {
  // Recording carried on for 50 s after the fault was logged: it does not
  // explain the stretch that began after that.
  const spans = unrecordedSpans(0, 1_000_000, [0, 20_000, 40_000, 60_000, 1_000_000],
    [{ at: '1970-01-01 00:00:10', kind: 'SCAN_ERROR' }]);
  assert.equal(spans.length, 1);
  assert.equal(spans[0].cause, 'UNEXPLAINED');
  const explained = unrecordedSpans(0, 3_600_000, [0, 1_000_000, 3_600_000],
    [{ at: '1970-01-01 00:16:30', kind: 'NO_ADAPTER' }, { at: '1970-01-01 00:40:00', kind: 'SCAN_RECOVERED' }]);
  assert.equal(explained[1].cause, 'NO_ADAPTER');
  assert.equal(explained[1].resumed, true);
});

test('a sleep is said plainly in the notes and explains its stretch (migration 027)', async () => {
  const { id, stamp } = await missionWithTrack(0, 3600);
  await raw().execute('DELETE FROM gps_logs WHERE mission_id = $1 AND timestamp > $2 AND timestamp < $3', [id, stamp(300), stamp(1640)]);
  // As the router writes them: at the last moment the engine ran, and on wake.
  await recordMissionEvent(id, 'SUSPENDED', null, stamp(302));
  await recordMissionEvent(id, 'WOKE', null, stamp(1635));
  const c = await computeAndStoreCoverage(id);
  const [span] = JSON.parse(c.unrecorded_spans);
  assert.equal(span.cause, 'ASLEEP');
  assert.equal(span.resumedAt, stamp(1635));
  assert.match(c.notes, /The computer was asleep from \d\d:\d\d to \d\d:\d\d \(22 min\); nothing was recorded\./);
  const line = formatCoverage(c).find(l => l.startsWith('Unrecorded stretch:'));
  assert.match(line, /the computer was asleep from \d\d:\d\d to \d\d:\d\d \(22 min\); nothing was recorded$/);
  assert.equal(line.indexOf(':'), 'Unrecorded stretch'.length);
  // And the route is broken there, as by a pause.
  assert.deepEqual((await getMissionPauses(id)).length, 2);
});

test('a sleep explains only the stretch it lies in, not the silence that ended just before it', () => {
  // The field case: 127 s of nothing, one fix, then the lid in the same second.
  const t = (hms) => Date.parse(`2026-12-13T${hms}Z`);
  const spans = unrecordedSpans(t('11:40:00'), t('12:20:00'),
    [t('11:40:00'), t('11:49:47'), t('11:51:54'), t('12:14:07'), t('12:20:00')],
    [{ at: '2026-12-13 11:51:54', kind: 'SUSPENDED' }, { at: '2026-12-13 12:14:06', kind: 'WOKE' }]);
  const byFrom = Object.fromEntries(spans.map(s => [s.from.slice(11, 19), s.cause]));
  assert.equal(byFrom['11:49:47'], 'UNEXPLAINED', 'the two minutes before the lid closed were not sleep');
  assert.equal(byFrom['11:51:54'], 'ASLEEP');
});

test('an old mission\'s long total silence is said to look like sleep, not claimed as it', () => {
  const describe = (seconds) => describeSpan({
    from: '2026-12-13 11:51:54', to: '2026-12-13 12:14:07', seconds, where: 'middle',
    cause: 'UNEXPLAINED', causeAt: null, resumed: false,
  });
  assert.match(describe(1333), /no pause or fault was logged; neither a fix nor a reading was recorded, as when the computer is asleep or the app is not running$/);
  assert.match(describe(SILENCE_HINT_SECONDS - 1), /no pause or fault was logged$/);
});

test('an isolated impossible position adds no distance and is named in the notes', async () => {
  const { id, stamp } = await missionWithTrack(0, 600);
  // One fix 700 m off, ten seconds from its neighbours, which agree.
  await raw().execute('UPDATE gps_logs SET latitude = 13.7063 WHERE mission_id = $1 AND timestamp = $2', [id, stamp(300)]);
  const c = await computeAndStoreCoverage(id);
  assert.ok(c.distance_metres < 100, `distance ${c.distance_metres} m counts the spike`);
  assert.equal(c.point_count, 61, 'the row is still counted as recorded');
  assert.match(c.notes, /1 isolated GPS position\(s\) implying over 200 km\/h/);
});

test('a coverage row from before migration 024 prints as it did', () => {
  const old = {
    mission_id: 'm', computed_at: '2026-01-01 00:00:00', duration_seconds: 600, distance_metres: 1000,
    point_count: 50, bbox_min_lat: null, bbox_min_lon: null, bbox_max_lat: null, bbox_max_lon: null,
    avg_hdop: 1, worst_hdop: 2, avg_satellites: 8, gap_count: 0, max_gap_seconds: 0, gap_threshold_seconds: 30,
    aps_2g: 1, aps_5g: 0, aps_6g: 0, aps_unknown_band: 0, channels_seen: '[]', notes: null,
  };
  const lines = formatCoverage(old);
  assert.ok(!lines.some(l => /Time recorded|Unrecorded/.test(l)));
  assert.ok(lines.includes('GPS dropouts: none'));
});

// ── The Wi-Fi not scanning while the GPS recorded (v2.1.5) ──────────────────

const AP_X = 'AA:00:00:00:00:07';

/**
 * A mission of an hour with a fix every 10 s and a reading every 10 s except
 * within `silences`, and the events given as `[seconds, kind, detail]`.
 */
const outageMission = async (silences, events, over = {}) => {
  const { id, stamp } = await missionWithTrack(0, over.trackTo ?? 3600, over);
  await raw().execute("INSERT OR IGNORE INTO access_points (bssid, ssid, encryption) VALUES ($1, 'X', 'WPA2')", [AP_X]);
  for (let s = 5; s < (over.durationS ?? 3600); s += 10) {
    if (silences.some(([a, b]) => s > a && s < b)) continue;
    await raw().execute('INSERT INTO scan_logs (mission_id, bssid, rssi, timestamp) VALUES ($1, $2, -60, $3)', [id, AP_X, stamp(s)]);
  }
  for (const [s, kind, detail] of events) await recordMissionEvent(id, kind, detail ?? null, stamp(s));
  // Recorded by this version unless the test says otherwise.
  await raw().execute("INSERT OR REPLACE INTO maintenance_flags (key, value) VALUES ('wifi_faults_logged_from', $1)",
    [over.loggedFrom ?? '2026-12-01 00:00:00']);
  return { id, stamp };
};
const PULLED = 'The wireless interface returned no scan results: the adapter this survey runs on is no longer connected. This is a fault.';
const lineOf = (c, label) => formatCoverage(c).find(l => l.startsWith(`${label}:`));

test('a Wi-Fi outage while the GPS worked is route driven, not surveyed', async () => {
  /*
    Finding 1 of the review of v2.1.4: the adapter was gone for 20 minutes of
    the drive, a fix every second filled the hole, and the report said "Time
    recorded: all of it" and counted the kilometres.
  */
  const whole = await computeAndStoreCoverage((await outageMission([], [])).id);
  const { id } = await outageMission([[600, 1800]],
    [[600, 'SCAN_ERROR', PULLED], [1800, 'SCAN_RECOVERED', 'back']]);
  const c = await computeAndStoreCoverage(id);
  const down = outageTotals(c);
  assert.equal(c.unrecorded_seconds, 0, 'the GPS recorded throughout');
  assert.equal(down.seconds, 1200);
  assert.ok(Math.abs(down.metres - whole.distance_metres / 3) < 3, `${down.metres} of ${whole.distance_metres}`);
  assert.ok(Math.abs(c.distance_metres + down.metres - whole.distance_metres) < 3, 'surveyed and driven add up to the route');
  assert.match(lineOf(c, 'Time recorded'), /^Time recorded: 40m of 1h 0m; 20m \(33%\) recorded the route only, with the Wi-Fi not scanning$/);
  assert.match(lineOf(c, 'Distance surveyed'), /another \d+ m was driven while the Wi-Fi was not scanning$/);
  const outage = lineOf(c, 'Wi-Fi outage');
  assert.match(outage, /\d\d:\d\d to \d\d:\d\d UTC[+-]\d\d:\d\d \(20m\), the Wi-Fi adapter was disconnected; the \d+ m of route recorded then was driven but not surveyed$/);
  assert.equal(outage.indexOf(':'), 'Wi-Fi outage'.length);
  assert.ok(!formatCoverage(c).some(l => /all of it/.test(l)));
});

test('an empty road is not an outage: silence with no fault logged stays surveyed', async () => {
  const { id } = await outageMission([[600, 1800]], []);
  const c = await computeAndStoreCoverage(id);
  assert.equal(outageTotals(c).seconds, 0);
  assert.match(lineOf(c, 'Time recorded'), /all of it/);
});

test('the area surveyed leaves out what was passed with nothing listening', async () => {
  // North all the way: the last 20 minutes are the outage, and the northern edge stops before it.
  const { id } = await outageMission([[2400, 3600]], [[2400, 'NO_ADAPTER', 'No Wi-Fi interface found.']]);
  const c = await computeAndStoreCoverage(id);
  assert.ok(Math.abs(c.bbox_max_lat - (13.7 + 2400e-6)) < 1e-9, String(c.bbox_max_lat));
  const [o] = outageTotals(c).outages;
  assert.equal(o.toEnd, true, 'still open when the mission ended');
  assert.match(lineOf(c, 'Wi-Fi outage'), /no Wi-Fi adapter was found, and the mission ended before it was back;/);
});

test('time a second adapter heard networks is surveyed, fault or no fault', async () => {
  const { id } = await outageMission([[600, 900]],
    [[600, 'SCAN_ERROR', PULLED], [1800, 'SCAN_RECOVERED', 'back']]);
  const down = outageTotals(await computeAndStoreCoverage(id));
  assert.deepEqual(down.outages.map(o => o.seconds), [305], 'only until readings came in again');
});

test('a pause, a sleep and an engine stop during an outage are each counted once', async () => {
  // Fault at 600; paused 900-1200 (nothing recorded); still wrong on resume, logged again; back at 1500.
  const { id, stamp } = await outageMission([[600, 1500]], [
    [600, 'SCAN_ERROR', PULLED], [900, 'PAUSED'], [1200, 'RESUMED'], [1203, 'SCAN_ERROR', PULLED], [1500, 'SCAN_RECOVERED'],
  ]);
  await raw().execute('DELETE FROM gps_logs WHERE mission_id = $1 AND timestamp > $2 AND timestamp < $3', [id, stamp(900), stamp(1200)]);
  const c = await computeAndStoreCoverage(id);
  assert.equal(c.unrecorded_seconds, 300);
  assert.equal(spansOf(c)[0].cause, 'PAUSED');
  assert.deepEqual(outageTotals(c).outages.map(o => o.seconds), [300, 297]);

  // Asleep 900-1200 in the middle of it: the same fault goes on after waking.
  const slept = await outageMission([[600, 1500]], [
    [600, 'SCAN_ERROR', PULLED], [900, 'SUSPENDED'], [1200, 'WOKE'], [1500, 'SCAN_RECOVERED'],
  ]);
  await raw().execute('DELETE FROM gps_logs WHERE mission_id = $1 AND timestamp > $2 AND timestamp < $3', [slept.id, slept.stamp(900), slept.stamp(1200)]);
  const s = await computeAndStoreCoverage(slept.id);
  assert.equal(spansOf(s)[0].cause, 'ASLEEP');
  assert.deepEqual(outageTotals(s).outages.map(o => o.seconds), [300, 300]);

  // The engine died during it and the survey resumed with the adapter back: over at the stop.
  const died = await outageMission([[600, 900]], [
    [600, 'SCAN_ERROR', PULLED], [900, 'SCAN_ABORTED'], [906, 'RESUMED'],
  ]);
  const d = await computeAndStoreCoverage(died.id);
  assert.deepEqual(outageTotals(d).outages.map(o => o.seconds), [300]);
  assert.match(d.notes, /The scan stopped by itself at \d\d:\d\d and was resumed at \d\d:\d\d \(6 s\); nothing was recorded in between\./);
});

test('a fault from before a pause that only a later recovery ends was open since RESUME', () => {
  // As recorded before v2.1.5: a fault that outlasted a pause was not logged again.
  const at = (s) => new Date(s * 1000).toISOString().slice(0, 19).replace('T', ' ');
  const windows = (list) => wifiFaultWindows(list.map(([s, kind, detail]) => ({ at: at(s), kind, detail })), 4_000_000)
    .map(w => [w.from / 1000, w.to / 1000, w.until]);
  assert.deepEqual(windows([[100, 'SCAN_ERROR'], [200, 'PAUSED'], [300, 'RESUMED'], [500, 'SCAN_RECOVERED']]),
    [[100, 200, 'stopped'], [300, 500, 'recovered']]);
  // Repaired during the pause: nothing more is claimed.
  assert.deepEqual(windows([[100, 'SCAN_ERROR'], [200, 'PAUSED'], [300, 'RESUMED']]), [[100, 200, 'stopped']]);
  // Logged by the new run in the second before RESUMED was written.
  assert.deepEqual(windows([[200, 'PAUSED'], [299, 'NO_ADAPTER'], [300, 'RESUMED'], [500, 'SCAN_RECOVERED']]),
    [[300, 500, 'recovered']]);
});

test('a fallback adapter that worked is no outage and explains no gap, in missions already saved', async () => {
  const FALLBACK = 'The adapter chosen in Settings (USB) was not found, so this survey is scanning with Built-in instead.';
  const { id, stamp } = await outageMission([[600, 1800]], [[595, 'SCAN_ERROR', FALLBACK]]);
  await raw().execute('DELETE FROM gps_logs WHERE mission_id = $1 AND timestamp > $2 AND timestamp < $3', [id, stamp(610), stamp(900)]);
  const c = await computeAndStoreCoverage(id);
  assert.equal(outageTotals(c).seconds, 0);
  assert.equal(spansOf(c)[0].cause, 'UNEXPLAINED');
});

test('the GPS lost partway through an outage is explained by the fault still open', async () => {
  const { id, stamp } = await outageMission([[600, 1800]],
    [[600, 'SCAN_ERROR', PULLED], [1800, 'SCAN_RECOVERED']]);
  await raw().execute('DELETE FROM gps_logs WHERE mission_id = $1 AND timestamp > $2 AND timestamp < $3', [id, stamp(1000), stamp(1200)]);
  const c = await computeAndStoreCoverage(id);
  assert.equal(c.unrecorded_seconds, 200);
  assert.equal(spansOf(c)[0].cause, 'SCAN_ERROR');
  assert.deepEqual(outageTotals(c).outages.map(o => o.seconds), [400, 600], 'and is not counted twice');
});

// ── A clock set back mid-survey, and time nobody can tell (v2.1.5 candidate) ──

const CLOCK = (s) => `The computer's clock was set back by ${s} s.`;
const UNSURE = "It is not known whether the Wi-Fi adapter was scanning: nothing has been heard, and this adapter's driver does not say when a scan has finished.";
const secondsOf = (c, unsure) => outageTotals(c, unsure).outages.map(o => o.seconds);

test('a RESUMED stamped before its PAUSED does not hide the outage after it', async () => {
  const { id } = await outageMission([[1500, 2700]], [
    [600, 'PAUSED'], [540, 'RESUMED'], [1500, 'SCAN_ERROR', PULLED], [2700, 'SCAN_RECOVERED'],
  ]);
  const c = await computeAndStoreCoverage(id);
  assert.deepEqual(secondsOf(c), [1200]);
  // Far enough back that everything after it is stamped before the pause.
  const far = await outageMission([[500, 1700]], [
    [3000, 'PAUSED'], [100, 'RESUMED'], [500, 'SCAN_ERROR', PULLED], [1700, 'SCAN_RECOVERED'],
  ]);
  assert.deepEqual(secondsOf(await computeAndStoreCoverage(far.id)), [1200]);
});

test('a recovery stamped before its fault ends it, and is said without a length', async () => {
  const { id } = await outageMission([[600, 640], [2000, 2600]], [[640, 'SCAN_ERROR', PULLED], [600, 'SCAN_RECOVERED']]);
  const c = await computeAndStoreCoverage(id);
  assert.deepEqual(secondsOf(c), [], 'the quiet road half an hour later is no outage');
  assert.match(c.notes, /the Wi-Fi was not scanning \(the Wi-Fi adapter was disconnected\), and the computer's clock was set back before that was over, so how long it lasted is not known/);
  // Stamps a second out of order are not a clock set back.
  const close = await outageMission([], [[640, 'SCAN_ERROR', PULLED], [639, 'SCAN_RECOVERED']]);
  assert.doesNotMatch((await computeAndStoreCoverage(close.id)).notes ?? '', /clock was set back/);
});

test('an outage the clock was set back in keeps its real length', async () => {
  // 20 minutes; the clock went back 19:30 before it was over, so its stamps are 30 s apart.
  const { id } = await outageMission([], [
    [1500, 'SCAN_ERROR', PULLED], [1530, 'SCAN_RECOVERED', CLOCK(1170)], [1530, 'SCAN_RECOVERED', 'back'],
  ]);
  const c = await computeAndStoreCoverage(id);
  assert.deepEqual(secondsOf(c), [1200]);
  assert.equal(c.duration_seconds, 3600 + 1170, 'and so does the mission');
  assert.match(lineOf(c, 'Wi-Fi outage'), /\(20m\).*clock was set back during it, so the times do not show how long it was/);
  assert.match(c.notes, /clock was set back during this mission, by 20 min in all/);
  // Set back past the mission's own start: still measured, still listed.
  const far = await outageMission([], [
    [600, 'SCAN_ERROR', PULLED], [-6000, 'SCAN_RECOVERED', CLOCK(7200)], [-5400, 'SCAN_RECOVERED', 'back'],
  ]);
  await raw().execute('UPDATE missions SET end_time = $1 WHERE id = $2', [far.stamp(-3600), far.id]);
  const f = await computeAndStoreCoverage(far.id);
  assert.equal(f.duration_seconds, 3600);
  assert.deepEqual(secondsOf(f), [1200]);
});

test('readings from the other time round do not fill an outage beside a clock set back', async () => {
  // Out from 1200 to 1500, then the clock goes back 400 s: the readings of the next minutes carry the outage's own times.
  const events = [[1200, 'SCAN_ERROR', PULLED], [1500, 'SCAN_RECOVERED', 'back'], [1110, 'SCAN_RECOVERED', CLOCK(400)]];
  const { id } = await outageMission([], events);
  assert.deepEqual(secondsOf(await computeAndStoreCoverage(id)), [300]);
  // No fault logged: the step alone is no outage, and "all of it" is not claimed either.
  const none = await computeAndStoreCoverage((await outageMission([], events.slice(2))).id);
  assert.deepEqual(secondsOf(none), []);
  assert.doesNotMatch(lineOf(none, 'Time recorded'), /all of it/);
});

test('a scan stop and its resume are paired as recorded, whatever the clock did', async () => {
  const { id } = await outageMission([], [[900, 'SCAN_ABORTED'], [500, 'SCAN_RECOVERED', CLOCK(406)], [500, 'RESUMED']]);
  assert.match((await computeAndStoreCoverage(id)).notes, /was resumed at \d\d:\d\d \(6 s\)/);
  const old = await outageMission([], [[900, 'SCAN_ABORTED'], [500, 'RESUMED']]);
  const { notes } = await computeAndStoreCoverage(old.id);
  assert.match(notes, /was resumed at .*how long that was is not known/);
  assert.doesNotMatch(notes, /was not resumed/);
});

test('a clock set back is written down before the event that follows it, and only then', async () => {
  const id = await createMission('CLOCK');
  await recordMissionEvent(id, 'PAUSED', 'p');
  const now = Date.now;
  try {
    Date.now = () => now() - 90_000;
    await recordMissionEvent(id, 'RESUMED', 'r');
    await recordMissionEvent(id, 'PAUSED', 'p');
    Date.now = () => now() + 60_000;               // forward
    await recordMissionEvent(id, 'RESUMED', 'r');
    Date.now = now;                                // and back a minute, found at the end
    await completeMission(id);
  } finally {
    Date.now = now;
  }
  const rows = await getMissionEvents(id);
  assert.deepEqual(rows.map(r => r.detail), ['p', CLOCK(90), 'r', 'p', 'r', CLOCK(60)]);
  // Not carried into the next mission.
  Date.now = () => now() - 90_000;
  try {
    const next = await createMission('CLOCK-2');
    await recordMissionEvent(next, 'PAUSED', 'p');
    assert.equal((await getMissionEvents(next)).length, 1);
  } finally {
    Date.now = now;
  }
});

test('time in which nobody can tell whether the Wi-Fi scanned is neither surveyed nor an outage', async () => {
  const whole = await computeAndStoreCoverage((await outageMission([], [])).id);
  const { id } = await outageMission([[600, 1800]], [[600, 'SCAN_ERROR', UNSURE], [1800, 'SCAN_RECOVERED', 'back']]);
  const c = await computeAndStoreCoverage(id);
  assert.deepEqual([secondsOf(c), secondsOf(c, true)], [[], [1200]]);
  const { metres } = outageTotals(c, true);
  assert.ok(Math.abs(metres - whole.distance_metres / 3) < 3 && Math.abs(c.distance_metres + metres - whole.distance_metres) < 3);
  assert.match(lineOf(c, 'Distance surveyed'), /another \d+ m was driven while it is not known whether the Wi-Fi was scanning$/);
  assert.match(lineOf(c, 'Time recorded'), /^Time recorded: 40m of 1h 0m; 20m \(33%\) recorded the route only, and it is not known whether the Wi-Fi was scanning$/);
  assert.match(lineOf(c, 'Wi-Fi scanning'), /not known for 20m, .*does not say when a scan has finished\. Either there were no networks in range or the adapter had stopped\. The \d+ m of route recorded then is not counted as surveyed$/);
  assert.equal(lineOf(c, 'Wi-Fi outage'), undefined);
});

test('a stretch not known to be an outage gives way to one that is, and the other way round', async () => {
  const { id, stamp } = await outageMission([[600, 2400]], [
    [600, 'SCAN_ERROR', UNSURE], [1200, 'SCAN_ERROR', PULLED], [1800, 'SCAN_ERROR', UNSURE], [2400, 'SCAN_RECOVERED', 'back'],
  ]);
  const c = await computeAndStoreCoverage(id);
  assert.deepEqual([secondsOf(c), secondsOf(c, true)], [[600], [600, 600]]);
  // The GPS lost in it as well: "the adapter returned no scan results" is not known, so not given as the reason.
  await raw().execute('DELETE FROM gps_logs WHERE mission_id = $1 AND timestamp > $2 AND timestamp < $3', [id, stamp(700), stamp(900)]);
  const s = await computeAndStoreCoverage(id);
  assert.equal(spansOf(s)[0].cause, 'UNEXPLAINED');
  assert.deepEqual(secondsOf(s, true), [100, 300, 600], 'and is not counted twice');
});

test('a survey from before v2.1.5 is not said to be recorded throughout', async () => {
  const { id } = await outageMission([], [], { loggedFrom: '2026-12-31 00:00:00' });
  const c = await computeAndStoreCoverage(id);
  assert.equal(lineOf(c, 'Time recorded'), 'Time recorded: no stretch longer than 30s without a fix or a reading');
  assert.match(lineOf(c, 'Wi-Fi scanning'), /not known throughout.*before v2\.1\.5/);
  // As an archive froze it before: the list with nothing said of the Wi-Fi.
  assert.match(lineOf({ ...c, unrecorded_spans: '[]' }, 'Wi-Fi scanning'), /not known throughout/);
  // What an older survey did log is still used.
  const logged = await outageMission([[600, 1800]],
    [[600, 'SCAN_ERROR', PULLED], [1800, 'SCAN_RECOVERED']], { loggedFrom: '2026-12-31 00:00:00' });
  assert.equal(outageTotals(await computeAndStoreCoverage(logged.id)).seconds, 1200);
  // The simulator has no adapter to stop.
  const sim = await outageMission([], [], { loggedFrom: '2026-12-31 00:00:00' });
  await raw().execute('UPDATE missions SET is_simulated = 1 WHERE id = $1', [sim.id]);
  assert.match(lineOf(await computeAndStoreCoverage(sim.id), 'Time recorded'), /all of it/);
  assert.ok(!formatCoverage({ ...c, unrecorded_spans: '[]' }, null, true).some(l => /not known throughout/.test(l)));
});

test('the first open by this version is noted once, so its own surveys count as logged', async () => {
  const flag = async () => (await raw().select("SELECT value FROM maintenance_flags WHERE key = 'wifi_faults_logged_from'"))[0]?.value;
  await noteWifiFaultsLogged(raw());
  assert.match(await flag(), /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
  await raw().execute("UPDATE maintenance_flags SET value = '2026-12-31 08:00:00' WHERE key = 'wifi_faults_logged_from'");
  await noteWifiFaultsLogged(raw());
  assert.equal(await flag(), '2026-12-31 08:00:00', 'a later open does not move it');
});

test('a hand-edited or damaged Wi-Fi record is read as none', () => {
  for (const spans of [null, 'x', '{}', '[{"wifi":1}]', '[null]']) assert.equal(wifiOf({ unrecorded_spans: spans }), null);
  const kept = wifiOf({ unrecorded_spans: JSON.stringify([{ wifi: { logged: 'yes', outages: [{ from: 1 }, null, { from: 'a', to: 'b', seconds: 60, metres: 'x' }] } }]) });
  assert.equal(kept.logged, false);
  assert.deepEqual(kept.outages.map(o => [o.seconds, o.metres, o.reason]), [[60, 0, 'the reason was not recorded']]);
});

// ── Findings and the retest delta ───────────────────────────────────────────

test('the same finding seen twice is one row, not two', async () => {
  await upsertFindings([finding()], {});
  await upsertFindings([finding({ risk_score: 90, severity: 'CRITICAL' })], {});
  const rows = await getFindings({});
  assert.equal(rows.length, 1);
  assert.equal(rows[0].severity, 'CRITICAL', 'the latest assessment wins');
});

test('a finding seen again after being closed is a regression', async () => {
  await upsertFindings([finding()], {});
  const [row] = await getFindings({});
  await setFindingStatus(row.id, 'FIXED');
  await upsertFindings([finding()], {});
  const [after] = await getFindings({});
  assert.equal(after.status, 'REGRESSED', 'more useful to a manager than a fresh OPEN row');
  assert.equal(after.resolved_at, null);
});

test('a risk score is clamped to the scale the report prints', async () => {
  await upsertFindings([finding({ risk_score: 999, fingerprint: 'hi' }),
                        finding({ risk_score: -5, fingerprint: 'lo' })], {});
  const rows = await getFindings({});
  const scores = rows.map(r => r.risk_score).sort((a, b) => a - b);
  assert.deepEqual(scores, [0, 100]);
});

// ── Retest baselines ────────────────────────────────────────────────────────
//
// A baseline keeps the findings of the archive it was recorded from, and the
// delta compares those with the findings of the archives being exported. It
// queried `findings` by the baseline's mission instead, and a later sighting
// moved each finding to the newer mission -- so STILL OPEN listed what had
// *not* been seen again.

const apFinding = (bssid, over = {}) => finding({
  subject_type: 'AP', subject_id: bssid, category: 'encryption',
  fingerprint: `AP|${bssid}|encryption`, ...over,
});

test('a baseline records the findings it is a baseline of', async () => {
  const id = await createBaseline('engagement A', {
    mission_id: 'A', findings: [apFinding('AA:01'), apFinding('AA:02'), apFinding('AA:02')],
  });
  const [row] = await raw().select('SELECT finding_count FROM assessment_baselines WHERE id = $1', [id]);
  assert.equal(row.finding_count, 2, 'one per fingerprint');
  const kept = await raw().select('SELECT fingerprint FROM baseline_findings WHERE baseline_id = $1 ORDER BY fingerprint', [id]);
  assert.deepEqual(kept.map(r => r.fingerprint), ['AP|AA:01|encryption', 'AP|AA:02|encryption']);
});

test('an issue still present at the retest is STILL OPEN, even after a later mission saw it', async () => {
  const a = await createMission('A');
  await upsertFindings([apFinding('AA:01')], { mission_id: a });
  const baseline = await createBaseline('A', { mission_id: a, findings: [apFinding('AA:01')] });
  // The retest drive sees it again; the shared findings row moves to mission B.
  const b = await createMission('B');
  await upsertFindings([apFinding('AA:01')], { mission_id: b });

  const delta = await compareToBaseline(baseline, { findings: [apFinding('AA:01')], observedSubjects: ['AA:01'] });
  assert.deepEqual(delta.still_open.map(f => f.fingerprint), ['AP|AA:01|encryption']);
  assert.deepEqual(delta.no_longer_seen, []);
  assert.deepEqual(delta.not_rechecked, []);
});

test('a finding reworded since the baseline is the same issue, not a new one', async () => {
  // v2.1.5 words the WPA1 and TKIP findings by the ciphers read; the baseline
  // keeps the title it was recorded under.
  const recorded = apFinding('AA:01', { title: 'Legacy TKIP / WPA still accepted — X (AA:01)', fingerprint: 'AP|AA:01|encryption|WPA2TKIP' });
  const baseline = await createBaseline('A', { findings: [recorded] });
  const now = { ...recorded, title: 'WPA1 still accepted, with AES — X (AA:01)' };
  const delta = await compareToBaseline(baseline, { findings: [now], observedSubjects: ['AA:01'] });
  assert.deepEqual(delta.still_open.map(f => f.title), [now.title]);
  assert.deepEqual([delta.newly_found, delta.no_longer_seen, delta.not_rechecked], [[], [], []]);
});

test('a new issue is NEWLY FOUND', async () => {
  const baseline = await createBaseline('A', { findings: [apFinding('AA:01')] });
  const delta = await compareToBaseline(baseline, {
    findings: [apFinding('AA:01'), apFinding('AA:09')], observedSubjects: ['AA:01', 'AA:09'],
  });
  assert.deepEqual(delta.newly_found.map(f => f.subject_id), ['AA:09']);
  assert.deepEqual(delta.still_open.map(f => f.subject_id), ['AA:01']);
});

test('an issue gone from a subject that was surveyed again is NO LONGER SEEN', async () => {
  const baseline = await createBaseline('A', { findings: [apFinding('AA:01')] });
  const delta = await compareToBaseline(baseline, {
    findings: [], observedSubjects: ['aa:01'], surveys: [apReads({ accessPoints: [{ bssid: 'aa:01', encryption: 'WPA2' }] })],
  });
  assert.deepEqual(delta.no_longer_seen.map(f => f.subject_id), ['AA:01']);
  // Seen, with nothing saying what was read of it.
  const unread = await compareToBaseline(baseline, { findings: [], observedSubjects: ['aa:01'] });
  assert.deepEqual(unread.not_rechecked.map(f => f.subject_id), ['AA:01']);
});

test('an issue whose subject was not surveyed again is NOT RE-CHECKED, never fixed', async () => {
  const baseline = await createBaseline('A', { findings: [apFinding('AA:01')] });
  const delta = await compareToBaseline(baseline, { findings: [], observedSubjects: [] });
  assert.deepEqual(delta.no_longer_seen, [], 'an access point out of range is not remediation');
  assert.deepEqual(delta.not_rechecked.map(f => f.subject_id), ['AA:01']);
});

test('an issue from a check that did not run again is NOT RE-CHECKED even on a surveyed subject', async () => {
  // A WPS finding needs the beacon read again; an inspection finding needs the inspection.
  const wps = apFinding('AA:01', { category: 'wps', fingerprint: 'AP|AA:01|wps' });
  const baseline = await createBaseline('A', { findings: [wps] });
  const delta = await compareToBaseline(baseline, { findings: [], observedSubjects: ['AA:01'] });
  assert.deepEqual(delta.not_rechecked.map(f => f.fingerprint), ['AP|AA:01|wps']);
});

test('a WPS finding whose radio\'s beacon was read again is NO LONGER SEEN when it is gone', async () => {
  // From v2.0.7 every scan reads WPS from the beacon, so a radio surveyed again
  // was re-checked for WPS too: the finding gone means WPS is off now.
  const wps = apFinding('AA:01', { category: 'wps', fingerprint: 'AP|AA:01|wps' });
  const baseline = await createBaseline('A', { findings: [wps] });
  const delta = await compareToBaseline(baseline, {
    findings: [], observedSubjects: ['AA:01'], wpsMeasuredSubjects: ['aa:01'],
  });
  assert.deepEqual(delta.no_longer_seen.map(f => f.fingerprint), ['AP|AA:01|wps']);
  assert.deepEqual(delta.not_rechecked, []);
});

// A DEEP baseline retested with a QUICK sweep printed Redis, UPnP and
// EternalBlue as NO LONGER SEEN: QUICK probes nine TCP ports, no UDP, and never
// reads the SMB version the OS-inferred advisories rest on.
const hostFinding = (category, key) => finding({
  subject_id: '10.0.0.5', category, fingerprint: `HOST|10.0.0.5|${category}|${key}`, title: key,
});
const deepBaseline = () => [
  hostFinding('exposed_service', '445'),
  hostFinding('exposed_service', '6379'),
  hostFinding('exposed_service', 'udp/1900'),
  hostFinding('service_cve', '445:CVE-2017-0144'),
  hostFinding('service_cve', '22:CVE-2023-38408'),
];

test('a QUICK retest re-checks only the ports a QUICK sweep probes', async () => {
  const baseline = await createBaseline('deep', { findings: deepBaseline() });
  const delta = await compareToBaseline(baseline, {
    findings: [], observedSubjects: ['10.0.0.5'], sweeps: new Map([['10.0.0.5', [{ mode: 'QUICK' }]]]),
  });
  assert.deepEqual(delta.no_longer_seen.map(f => f.title).sort(), ['445']);
  assert.deepEqual(delta.not_rechecked.map(f => f.title).sort(),
    ['22:CVE-2023-38408', '445:CVE-2017-0144', '6379', 'udp/1900'], 'never probed, or with nothing saying what was read, is not gone');
});

test('a DEEP retest re-checks the DEEP ports and UDP', async () => {
  const baseline = await createBaseline('deep', { findings: deepBaseline() });
  const delta = await compareToBaseline(baseline, {
    findings: [], observedSubjects: ['10.0.0.5'], sweeps: new Map([['10.0.0.5', [{ mode: 'QUICK' }, { mode: 'DEEP' }]]]),
  });
  assert.deepEqual(delta.no_longer_seen.map(f => f.title).sort(), ['445', '6379', 'udp/1900']);
  // The two CVE matches also need what the sweep read there (v2.1.5).
  assert.deepEqual(delta.not_rechecked.map(f => f.title).sort(), ['22:CVE-2023-38408', '445:CVE-2017-0144']);
});

test('a host seen by a sweep whose mode is not recorded re-checks nothing', async () => {
  const baseline = await createBaseline('deep', { findings: deepBaseline() });
  const delta = await compareToBaseline(baseline, { findings: [], observedSubjects: ['10.0.0.5'] });
  assert.deepEqual(delta.no_longer_seen, []);
  assert.equal(delta.not_rechecked.length, 5);
});

test("the retest's port lists match what the engine probes", async () => {
  // A sweep records the ports its mode probes and the retest reads that record
  // back, so the record has to mirror the engine; this fails when the engine
  // changes. (A copy of the lists in findingsDB.ts was read by mode until the
  // retest read each sweep's own record.)
  const { readFileSync } = await import('node:fs');
  const { probedPortsRecord, OS_INFERRED_CVE_IDS, OS_INFERRED_PORTS } = await import('../.test-build/db.mjs');
  const read = p => readFileSync(new URL(`../engine/scanner/${p}`, import.meta.url), 'utf8');
  const keys = block => [...block.matchAll(/(\d+)\s*:/g)].map(m => Number(m[1])).sort((a, b) => a - b);
  const sorted = xs => [...xs].sort((a, b) => a - b);
  const recorded = mode => JSON.parse(probedPortsRecord(mode));

  const base = keys(/TARGET_PORTS = \{([^}]*)\}/.exec(read('lan_probe.py'))[1]);
  const lan = read('lan.py');
  const deepTcp = keys(/target_ports\.update\(\{([^}]*)\}\)/.exec(lan)[1]);
  const deepUdp = sorted(/for uport in \[([^\]]*)\]/.exec(lan)[1].split(',').map(Number));
  for (const mode of ['QUICK', 'STEALTH']) assert.deepEqual(recorded(mode), { tcp: base, udp: [] }, mode);
  assert.deepEqual(recorded('DEEP'), { tcp: sorted([...base, ...deepTcp]), udp: deepUdp });
  const inferred = read('cve_db.py').replace(/\r\n/g, '\n').split('OS_INFERRED_CVES = {')[1].split('\n}\n')[0];
  const cves = [...inferred.matchAll(/"cve":\s*"([^"]+)"/g)].map(m => m[1]);
  assert.deepEqual([...OS_INFERRED_CVE_IDS].sort(), cves.sort());
  const ports = [...inferred.matchAll(/^ {4}(\d+):/gm)].map(m => Number(m[1]));
  assert.ok(ports.length > 0, 'no ports read from OS_INFERRED_CVES');
  assert.deepEqual(sorted(OS_INFERRED_PORTS), sorted(ports));
});

// ── What each sweep looked for ──────────────────────────────────────────────
//
// A finding the baseline lacks was NEWLY FOUND even on a port the baseline's
// sweep never probed: a DEEP retest from v2.0.17 that found a service on port
// 3000, against a DEEP baseline from v2.0.16, which never asked about 3000.
// The other way round, a DEEP retest from before v2.0.17 was taken to have
// re-checked 3000. Both sides are read from the sweep's row now: the ports it
// records (migration 034), or for a row from before that, what every version
// probed in its mode, in which DEEP's 3000 is only "maybe".

const LAN_HOST = '192.0.2.10';
const portFinding = (category, key) => finding({
  subject_id: LAN_HOST, category, fingerprint: `HOST|${LAN_HOST}|${category}|${key}`, title: key,
});
/** A sweep's row as a version before migration 034 left it: a mode, and no list of ports. */
const sweepBefore034 = (id, mode) => raw().execute(
  'INSERT INTO scan_sessions (id, subnet, scan_mode) VALUES ($1, $2, $3)', [id, '192.0.2.0/24', mode]);
/** This export's findings, by fingerprint key, against a baseline recorded from that sweep's archive. */
async function newSince(sessionId, ...keys) {
  const baseline = await createBaseline('baseline', {
    session_id: sessionId, findings: [portFinding('exposed_service', '22')],
  });
  return compareToBaseline(baseline, {
    findings: keys.map(([category, key]) => portFinding(category, key)), observedSubjects: [LAN_HOST],
  });
}
const titles = group => group.map(f => f.title).sort();

test('a finding on a port a DEEP baseline from before 034 may not have probed is not called new', async () => {
  // Every version probed 3306 in DEEP; only v2.0.17 on probed 3000.
  await sweepBefore034('SCAN-OLD', 'DEEP');
  const delta = await newSince('SCAN-OLD', ['service_cve', '3000'], ['exposed_service', '3306']);
  assert.deepEqual(titles(delta.not_checked_then), ['3000']);
  assert.deepEqual(titles(delta.newly_found), ['3306']);
  assert.equal(delta.baseline_sweep_mode, 'DEEP');
});

test("a finding on a port the baseline's sweep records probing is NEWLY FOUND", async () => {
  await createSession('SCAN-NEW', '192.0.2.0/24', 'DEEP');
  const delta = await newSince('SCAN-NEW', ['service_cve', '3000']);
  assert.deepEqual(titles(delta.newly_found), ['3000']);
  assert.deepEqual(delta.not_checked_then, []);
  // The record is read, not the mode: a list without 3000 did not probe it.
  await raw().execute(`INSERT INTO scan_sessions (id, subnet, scan_mode, probed_ports)
                       VALUES ('SCAN-LIST', '192.0.2.0/24', 'DEEP', '{"tcp": [22, 3306], "udp": []}')`);
  const listed = await newSince('SCAN-LIST', ['service_cve', '3000'], ['exposed_service', '3306']);
  assert.deepEqual(titles(listed.not_checked_then), ['3000']);
  assert.deepEqual(titles(listed.newly_found), ['3306']);
});

test('a DEEP-only port against a QUICK baseline is not called new, and a port QUICK probes is', async () => {
  await createSession('SCAN-QUICK', '192.0.2.0/24', 'QUICK');
  const delta = await newSince('SCAN-QUICK', ['exposed_service', '3306'], ['exposed_service', '445']);
  assert.deepEqual(titles(delta.not_checked_then), ['3306']);
  assert.deepEqual(titles(delta.newly_found), ['445']);
  assert.equal(delta.baseline_sweep_mode, 'QUICK');
});

test('a UDP finding against a QUICK baseline is not called new, and a port is read with its protocol', async () => {
  await createSession('SCAN-QUICK', '192.0.2.0/24', 'QUICK');
  const quick = await newSince('SCAN-QUICK', ['exposed_service', 'udp/161'], ['exposed_service', 'udp/1900']);
  assert.deepEqual(titles(quick.not_checked_then), ['udp/161', 'udp/1900']);
  assert.deepEqual(quick.newly_found, []);
  // A DEEP sweep from before 034 probed UDP 161, and TCP 80 but never UDP 80.
  await sweepBefore034('SCAN-OLD', 'DEEP');
  const deep = await newSince('SCAN-OLD', ['exposed_service', 'udp/161'], ['exposed_service', 'udp/80']);
  assert.deepEqual(titles(deep.newly_found), ['udp/161']);
  assert.deepEqual(titles(deep.not_checked_then), ['udp/80']);
});

test('an OS-inferred advisory against a baseline sweep that was not DEEP is not called new', async () => {
  // Only DEEP reads the Windows version these rest on; every mode probes 445.
  await sweepBefore034('SCAN-STEALTH', 'STEALTH');
  const stealth = await newSince('SCAN-STEALTH',
    ['service_cve', '445:inferred'], ['service_cve', '445:CVE-2017-0144'], ['service_cve', '445']);
  assert.deepEqual(titles(stealth.not_checked_then), ['445:CVE-2017-0144', '445:inferred']);
  assert.deepEqual(titles(stealth.newly_found), ['445'], 'a banner match needs only the port');
  await createSession('SCAN-DEEP', '192.0.2.0/24', 'DEEP');
  const deep = await newSince('SCAN-DEEP', ['service_cve', '445:inferred']);
  assert.deepEqual(titles(deep.newly_found), ['445:inferred']);
});

test('an advisory inferred from a banner needs only its port probed, in any mode', async () => {
  // vsftpd 2.3.4 on 21 and an OpenSSL named over plain HTTP on 80 are `:inferred`
  // and rest on a banner, which every mode reads. Every `:inferred` needed DEEP.
  await createSession('SCAN-QUICK', '192.0.2.0/24', 'QUICK');
  const quick = await newSince('SCAN-QUICK',
    ['service_cve', '21:inferred'], ['service_cve', '80:inferred'], ['service_cve', '3389:inferred']);
  assert.deepEqual(titles(quick.newly_found), ['21:inferred', '80:inferred']);
  assert.deepEqual(titles(quick.not_checked_then), ['3389:inferred'], 'BlueKeep still needs DEEP');
});

test("when the baseline's sweep cannot be told, every finding it lacks is NEWLY FOUND, as before", async () => {
  // No session (a wireless survey, a single host), a row deleted or never on
  // this computer, and a mode this version does not know with no list.
  await raw().execute("INSERT INTO scan_sessions (id, subnet, scan_mode) VALUES ('SCAN-ODD', '192.0.2.0/24', 'NORMAL')");
  const keys = [['service_cve', '3000'], ['exposed_service', '3306'], ['exposed_service', 'udp/161'], ['service_cve', '445:inferred']];
  for (const session of [null, 'SCAN-GONE', 'SCAN-ODD']) {
    const delta = await newSince(session, ...keys);
    assert.deepEqual(titles(delta.newly_found), ['3000', '3306', '445:inferred', 'udp/161'], String(session));
    assert.deepEqual(delta.not_checked_then, [], String(session));
    assert.equal(delta.baseline_sweep_mode, null, String(session));
  }
});

test('a DEEP retest from before 034 does not call a baseline finding on 3000 NO LONGER SEEN', async () => {
  // It was taken to have probed what DEEP probes today, 3000 included.
  await createSession('SCAN-BASE', '192.0.2.0/24', 'DEEP');
  const baselineId = await createBaseline('baseline', {
    session_id: 'SCAN-BASE', findings: [portFinding('service_cve', '3000'), portFinding('exposed_service', '3306')],
  });
  const archive = (sessionId, over = {}) => ({
    id: `INT-${sessionId}`, type: 'INTRUSION', targetName: '192.0.2.0/24', timestamp: Date.now(),
    rawData: {
      sessionId, hosts: [{ ip: LAN_HOST, open_ports: [{ port: 22 }] }],
      sweepScopes: [{ subnet: '192.0.2.0/24', scanMode: 'DEEP' }],
    },
    ...over,
  });
  const retest = async report => (await assembleReportData([report], { baselineId, baselineDelta: null })).retest;

  await sweepBefore034('SCAN-RETEST', 'DEEP');
  const old = await retest(archive('SCAN-RETEST'));
  assert.deepEqual(titles(old.not_rechecked), ['3000']);
  assert.deepEqual(titles(old.no_longer_seen), ['3306']);

  // A sweep that records probing 3000 did re-check it.
  await createSession('SCAN-NOW', '192.0.2.0/24', 'DEEP');
  const now = await retest(archive('SCAN-NOW'));
  assert.deepEqual(titles(now.no_longer_seen), ['3000', '3306']);
  assert.deepEqual(now.not_rechecked, []);

  // Its row gone, or the archive imported (its id names a sweep on the computer
  // that recorded it): what every version probed in the mode the archive records.
  for (const report of [archive('SCAN-GONE'), archive('SCAN-NOW', { origin: 'IMPORTED' })]) {
    const delta = await retest(report);
    assert.deepEqual(titles(delta.not_rechecked), ['3000'], report.rawData.sessionId);
    assert.deepEqual(titles(delta.no_longer_seen), ['3306'], report.rawData.sessionId);
  }
});

// ── What the SMB and TLS checks recorded (v2.1.1) ───────────────────────────
//
// From the review of v2.1.0. The first DEEP retest against a baseline from
// before v2.1.0 listed SMB signing and SMBv1, which no sweep read before
// v2.1.0, and weak cipher families v2.0.18 could not offer, as NEWLY FOUND,
// though the baseline never asked. And no DEEP retest could call a fixed SMB
// or TLS finding NO LONGER SEEN: `sweepCovers` is false for every
// service_config finding, so it was NOT RE-CHECKED whatever the sweep read.
// Both sides are read from the archives now, the baseline's out of
// `intel_reports` by its session id.

const SMB_HOST = '192.0.2.20';
const TLS_HOST = '192.0.2.30';
const FAMILIES = ['RC4', '3DES', 'DES', 'EXPORT', 'NULL', 'anonymous'];
const DES3 = { name: 'DES-CBC3-SHA', bits: 112, family: '3DES' };

/** A sweep's archive, saved as SAVE TO ARCHIVE saves it, with its row unless `row` is false. */
async function sweptArchive(sessionId, hosts, { mode = 'DEEP', row = true, ...over } = {}) {
  if (row) await createSession(sessionId, '192.0.2.0/24', mode);
  const report = {
    id: `INT-${sessionId}`, type: 'INTRUSION', targetName: '192.0.2.0/24', timestamp: Date.now(),
    summary: { totalNodes: hosts.length, criticalNodes: 0 },
    rawData: { sessionId, hosts, sweepScopes: [{ subnet: '192.0.2.0/24', scanMode: mode }], credentialFree: true, ...over },
  };
  await saveReport(report);
  return report;
}
/** A baseline recorded from an archive, as BASELINE on the Archive page records one. */
const baselineFrom = report => createBaseline('baseline', { session_id: report.rawData.sessionId, findings: assessReport(report) });
/** The delta the PDF prints for these archives against that baseline. */
const retestOf = async (baselineId, ...reports) => (await assembleReportData(reports, { baselineId, baselineDelta: null })).retest;
/** A group's SMB and TLS findings, as `<host>|<port>:<code>`. */
const config = group => group.filter(f => f.category === 'service_config')
  .map(f => `${f.subject_id}|${f.fingerprint.split('|')[3]}`).sort();

/** The DEEP sweep's SMB record (`host.smb`); null is a reading that did not complete. */
const smbRead = (signing_required, smbv1_enabled) => ({
  port: 445, signing_required, smbv1_enabled, smbv1_note: null, computer_name: null, os_version: null,
});
const smbHost = (smb, ports = [445]) => ({ ip: SMB_HOST, open_ports: ports.map(port => ({ port })), ...(smb ? { smb } : {}) });
/** The DEEP sweep's TLS record (`host.ssl_cert`) on 443: a valid certificate, TLS 1.0/1.1 refused, HSTS sent. */
const tlsRecord = (audit, over = {}) => ({
  port: 443, cn: 'gw.kestrel.example', issuer: 'Port Kestrel CA', expires: '2027-06-01', days_until_expiry: 160,
  expired: false, not_yet_valid: false, self_signed: false, signature_algorithm: '1.2.840.113549.1.1.11',
  deprecated_tls: { accepted: [], refused: [{ version: 'TLSv1.0' }, { version: 'TLSv1.1' }], untested: [] },
  hsts: { enabled: true, value: 'max-age=31536000', error: null },
  findings: [{ severity: 'OK', finding: 'Certificate appears valid' }],
  cipher_audit: { weak: [], strong: [{ name: 'TLS_AES_256_GCM_SHA384', bits: 256 }], error: null, ...audit },
  ...over,
});
const tlsHost = ssl_cert => ({ ip: TLS_HOST, open_ports: [{ port: 443 }], ssl_cert });
/** v2.0.18's audit: this client's OpenSSL could not offer RC4, 3DES, DES or EXPORT. */
const AUDIT_V2018 = {
  families_accepted: [], families_refused: ['NULL', 'anonymous'],
  families_not_tested: ['RC4', '3DES', 'DES', 'EXPORT'].map(family => ({ family, reason: "this client's OpenSSL build cannot offer them" })),
};
/** An audit that tested every family; `accepted` were accepted, with the weak suites seen. */
const auditAll = (accepted = [], weak = []) => ({
  families_accepted: accepted, families_refused: FAMILIES.filter(f => !accepted.includes(f)), families_not_tested: [], weak,
});

test('SMB findings a DEEP baseline from before v2.1.0 never read are NOT CHECKED IN THE BASELINE', async () => {
  // v2.0.18: the sweep read the Windows version on 445, and neither signing nor SMBv1.
  const baselineId = await baselineFrom(await sweptArchive('SCAN-V2018', [smbHost(null)]));
  const delta = await retestOf(baselineId, await sweptArchive('SCAN-V211', [smbHost(smbRead(false, true))]));
  assert.deepEqual(config(delta.not_checked_then), [`${SMB_HOST}|445:smb_signing`, `${SMB_HOST}|445:smb_v1_enabled`]);
  assert.deepEqual(config(delta.newly_found), []);
  assert.equal(delta.baseline_sweep_mode, 'DEEP');
});

test('an SMB finding stays NEWLY FOUND where the baseline read it, had 445 closed, or cannot be told', async () => {
  const retest = async (baselineId, n) => retestOf(baselineId, await sweptArchive(`SCAN-RETEST-${n}`, [smbHost(smbRead(false, true))]));
  const both = [`${SMB_HOST}|445:smb_signing`, `${SMB_HOST}|445:smb_v1_enabled`];

  // The baseline's sweep read both (v2.1.0), and they have changed since.
  const read = await retest(await baselineFrom(await sweptArchive('SCAN-READ', [smbHost(smbRead(true, false))])), 1);
  assert.deepEqual(config(read.newly_found), both);
  assert.deepEqual(config(read.not_checked_then), []);

  // The drawer's SMB check read signing at the baseline, and not SMBv1: only SMBv1 was not checked.
  const drawer = await retest(await baselineFrom(await sweptArchive('SCAN-DRAWER', [smbHost(null)], {
    smbEnums: [{ target: SMB_HOST, signing_required: true, smbv1_enabled: null, shares: null }],
  })), 2);
  assert.deepEqual(config(drawer.newly_found), [`${SMB_HOST}|445:smb_signing`]);
  assert.deepEqual(config(drawer.not_checked_then), [`${SMB_HOST}|445:smb_v1_enabled`]);

  // 445 was closed at the baseline: the port is what is new, and so is what it serves.
  const closed = await retest(await baselineFrom(await sweptArchive('SCAN-CLOSED', [smbHost(null, [22])])), 3);
  assert.deepEqual(config(closed.newly_found), both);

  // The baseline's sweep row is gone (what it probed cannot be told), or its archive is.
  const noRow = await retest(await baselineFrom(await sweptArchive('SCAN-NOROW', [smbHost(null)], { row: false })), 4);
  assert.equal(noRow.baseline_sweep_mode, null);
  assert.deepEqual(config(noRow.newly_found), both);
  const gone = await sweptArchive('SCAN-GONE', [smbHost(null)]);
  const goneId = await baselineFrom(gone);
  await removeReport(gone.id);
  const noArchive = await retest(goneId, 5);
  assert.deepEqual(config(noArchive.newly_found), both);
  assert.deepEqual(config(noArchive.not_checked_then), []);
});

test('a weak cipher only in families the baseline could not test is NOT CHECKED IN THE BASELINE', async () => {
  // The review's case: a printer that accepts only 3DES, which v2.0.18 listed as not tested.
  const baselineId = await baselineFrom(await sweptArchive('SCAN-V2018', [tlsHost(tlsRecord(AUDIT_V2018))]));
  const delta = await retestOf(baselineId, await sweptArchive('SCAN-V211', [tlsHost(tlsRecord(auditAll(['3DES'], [DES3])))]));
  assert.deepEqual(config(delta.not_checked_then), [`${TLS_HOST}|443:tls_weak_cipher`]);
  assert.deepEqual(config(delta.newly_found), []);
});

test('a weak cipher the baseline could have seen stays NEWLY FOUND', async () => {
  const v2018 = await baselineFrom(await sweptArchive('SCAN-V2018', [tlsHost(tlsRecord(AUDIT_V2018))]));
  const weakNow = async (n, accepted, weak) => (await retestOf(v2018,
    await sweptArchive(`SCAN-RETEST-${n}`, [tlsHost(tlsRecord(auditAll(accepted, weak)))]))).newly_found;
  // NULL was offered in v2.0.18 too, and refused then.
  assert.deepEqual(config(await weakNow(1, ['NULL'], [{ name: 'NULL-SHA256', bits: 0, family: 'NULL' }])), [`${TLS_HOST}|443:tls_weak_cipher`]);
  // A weak suite the server negotiated has no family: the baseline's own handshake could have met it.
  assert.deepEqual(config(await weakNow(2, ['3DES'], [{ name: 'IDEA-CBC-MD5', bits: 128 }, DES3])), [`${TLS_HOST}|443:tls_weak_cipher`]);

  // A baseline that tested 3DES (v2.1.0) and found it refused.
  const v210 = await baselineFrom(await sweptArchive('SCAN-V210', [tlsHost(tlsRecord(auditAll()))]));
  const delta = await retestOf(v210, await sweptArchive('SCAN-RETEST-3', [tlsHost(tlsRecord(auditAll(['3DES'], [DES3])))]));
  assert.deepEqual(config(delta.newly_found), [`${TLS_HOST}|443:tls_weak_cipher`]);
  assert.deepEqual(config(delta.not_checked_then), []);
});

/** A DEEP baseline (v2.1.0) whose sweep raised SMB signing, SMBv1, 3DES and no HSTS. */
const sweepFindings = async () => baselineFrom(await sweptArchive('SCAN-BASE', [
  smbHost(smbRead(false, true)),
  tlsHost(tlsRecord(auditAll(['3DES'], [DES3]), { hsts: { enabled: false, value: null, error: null } })),
]));
const FOUR = [`${SMB_HOST}|445:smb_signing`, `${SMB_HOST}|445:smb_v1_enabled`, `${TLS_HOST}|443:tls_no_hsts`, `${TLS_HOST}|443:tls_weak_cipher`];

test("a DEEP retest whose own checks completed calls the sweep's fixed SMB and TLS findings NO LONGER SEEN", async () => {
  const baselineId = await sweepFindings();
  const fixed = await sweptArchive('SCAN-FIXED', [smbHost(smbRead(true, false)), tlsHost(tlsRecord(auditAll()))]);
  const delta = await retestOf(baselineId, fixed);
  assert.deepEqual(config(delta.no_longer_seen), FOUR);
  assert.deepEqual(config(delta.not_rechecked), []);
  // Seen again where they were not fixed.
  const half = await sweptArchive('SCAN-HALF', [smbHost(smbRead(false, false)),
    tlsHost(tlsRecord(auditAll(['3DES'], [DES3])))]);
  const again = await retestOf(baselineId, half);
  assert.deepEqual(config(again.still_open), [`${SMB_HOST}|445:smb_signing`, `${TLS_HOST}|443:tls_weak_cipher`]);
  assert.deepEqual(config(again.no_longer_seen), [`${SMB_HOST}|445:smb_v1_enabled`, `${TLS_HOST}|443:tls_no_hsts`]);
});

test('a retest check that did not complete, or did not run, leaves the finding NOT RE-CHECKED', async () => {
  const baselineId = await sweepFindings();
  // Signing not read, RC4 not tested, HSTS unanswered; SMBv1 refused.
  const partial = await sweptArchive('SCAN-PARTIAL', [
    smbHost(smbRead(null, false)),
    tlsHost(tlsRecord({
      ...auditAll(), families_refused: FAMILIES.filter(f => f !== 'RC4'),
      families_not_tested: [{ family: 'RC4', reason: 'the server reset the connection' }],
    }, { hsts: { enabled: null, value: null, error: 'URLError: timed out' } })),
  ]);
  const delta = await retestOf(baselineId, partial);
  assert.deepEqual(config(delta.no_longer_seen), [`${SMB_HOST}|445:smb_v1_enabled`]);
  assert.deepEqual(config(delta.not_rechecked), [`${SMB_HOST}|445:smb_signing`, `${TLS_HOST}|443:tls_no_hsts`, `${TLS_HOST}|443:tls_weak_cipher`]);

  // A DEEP retest whose SMB read failed (no record), and a QUICK one, which runs neither check.
  const none = await sweptArchive('SCAN-NONE', [smbHost(null), tlsHost(undefined)]);
  assert.deepEqual(config((await retestOf(baselineId, none)).not_rechecked), FOUR);
  const quick = await sweptArchive('SCAN-QUICK', [smbHost(null), tlsHost(undefined)], { mode: 'QUICK' });
  assert.deepEqual(config((await retestOf(baselineId, quick)).not_rechecked), FOUR);
});

test("only the sweep's own check, at both, settles a finding", async () => {
  // The baseline's SMB finding came from the drawer, not the sweep (v2.0.18): a DEEP retest's reading settles nothing.
  const drawer = await baselineFrom(await sweptArchive('SCAN-DRAWER', [smbHost(null)], {
    smbEnums: [{ target: SMB_HOST, signing_required: false, smbv1_enabled: null, shares: null }],
  }));
  const fixed = await sweptArchive('SCAN-FIXED', [smbHost(smbRead(true, false))]);
  const fromDrawer = await retestOf(drawer, fixed);
  assert.deepEqual(config(fromDrawer.not_rechecked), [`${SMB_HOST}|445:smb_signing`]);
  assert.deepEqual(config(fromDrawer.no_longer_seen), []);

  // The baseline's sweep raised 3DES while RC4 went untested: its check ran there, and a complete retest settles it.
  const raised = await baselineFrom(await sweptArchive('SCAN-RAISED', [tlsHost(tlsRecord({
    ...auditAll(['3DES'], [DES3]), families_refused: ['DES', 'EXPORT', 'NULL', 'anonymous'],
    families_not_tested: [{ family: 'RC4', reason: 'the server reset the connection' }],
  }))]));
  const clean = await sweptArchive('SCAN-CLEAN', [tlsHost(tlsRecord(auditAll()))]);
  assert.deepEqual(config((await retestOf(raised, clean)).no_longer_seen), [`${TLS_HOST}|443:tls_weak_cipher`]);

  // The baseline's archive was deleted: nothing says what its sweep read.
  const base = await sweptArchive('SCAN-DELETED', [smbHost(smbRead(false, true))]);
  const deleted = await baselineFrom(base);
  await removeReport(base.id);
  assert.deepEqual(config((await retestOf(deleted, fixed)).not_rechecked), [`${SMB_HOST}|445:smb_signing`, `${SMB_HOST}|445:smb_v1_enabled`]);
});

// ── A service check's proof and the port it was found on (v2.1.3) ───────────
//
// From the review of v2.1.2 (deliverables M1). A service check that proves the
// problem on a port (Telnet in cleartext, Redis without a password, MySQL
// reachable) replaces the port-only finding (`dedupeFindings`), and the two
// have different fingerprints. The check runs only on the hosts the operator
// inspects, so a retest that inspected a host the baseline had not called the
// exposure NO LONGER SEEN and the proof NEWLY FOUND; the reverse called the
// exposure NEWLY FOUND and the proof NOT RE-CHECKED. Nothing had changed.

const TELNET_HOST = '192.0.2.31';
const REDIS_HOST = '192.0.2.41';
const MYSQL_HOST = '192.0.2.42';
/** Three hosts, each with the one port a service check can prove a problem on. */
const exposedHosts = () => [
  { ip: TELNET_HOST, open_ports: [{ port: 23 }] },
  { ip: REDIS_HOST, open_ports: [{ port: 6379 }] },
  { ip: MYSQL_HOST, open_ports: [{ port: 3306 }] },
];
/** The service check run on each of them (INSPECT), as an archive keeps it. */
const inspected = {
  serviceObservations: [
    { target: TELNET_HOST, findings: [{ code: 'telnet_cleartext', port: 23 }], ports_examined: [23] },
    { target: REDIS_HOST, findings: [{ code: 'redis_no_auth', port: 6379, description: 'INFO answered without AUTH.' }], ports_examined: [6379] },
    { target: MYSQL_HOST, findings: [{ code: 'mysql_exposed', port: 3306 }], ports_examined: [3306] },
  ],
};
const PROVED = [`${TELNET_HOST}|service_config|23:telnet_cleartext`, `${REDIS_HOST}|service_config|6379:redis_no_auth`,
  `${MYSQL_HOST}|service_config|3306:mysql_exposed`];
const PORT_ONLY = [`${TELNET_HOST}|exposed_service|23`, `${REDIS_HOST}|exposed_service|6379`, `${MYSQL_HOST}|exposed_service|3306`];
/** A group's findings, as `<host>|<category>|<key>`. */
const keys = group => group.map(f => f.fingerprint.split('|').slice(1).join('|')).sort();
const OTHER_GROUPS = ['newly_found', 'not_checked_then', 'no_longer_seen', 'not_rechecked'];

test('an exposure only the retest proved with a service check is STILL OPEN, not gone and new', async () => {
  const baselineId = await baselineFrom(await sweptArchive('SCAN-PORTS', exposedHosts()));
  const delta = await retestOf(baselineId, await sweptArchive('SCAN-INSPECTED', exposedHosts(), inspected));
  assert.deepEqual(keys(delta.still_open), PROVED, 'listed as the retest holds it');
  for (const group of OTHER_GROUPS) assert.deepEqual(keys(delta[group]), [], group);
});

test('an exposure only the baseline proved with a service check is STILL OPEN, not new and unchecked', async () => {
  const baselineId = await baselineFrom(await sweptArchive('SCAN-INSPECTED', exposedHosts(), inspected));
  const delta = await retestOf(baselineId, await sweptArchive('SCAN-PORTS', exposedHosts()));
  assert.deepEqual(keys(delta.still_open), PORT_ONLY);
  for (const group of OTHER_GROUPS) assert.deepEqual(keys(delta[group]), [], group);
});

test('a proof is one issue only with the exposure on its own host and port', async () => {
  // The baseline's Redis host closed 6379; another host's Redis was proved at the retest.
  const OTHER = '192.0.2.43';
  const baselineId = await baselineFrom(await sweptArchive('SCAN-BASE', [{ ip: REDIS_HOST, open_ports: [{ port: 6379 }] }]));
  const delta = await retestOf(baselineId, await sweptArchive('SCAN-RETEST', [
    { ip: REDIS_HOST, open_ports: [{ port: 22 }] }, { ip: OTHER, open_ports: [{ port: 6379 }] },
  ], { serviceObservations: [{ target: OTHER, findings: [{ code: 'redis_no_auth', port: 6379 }], ports_examined: [6379] }] }));
  assert.deepEqual(keys(delta.no_longer_seen), [`${REDIS_HOST}|exposed_service|6379`]);
  assert.deepEqual(keys(delta.newly_found), [`${OTHER}|service_config|6379:redis_no_auth`]);
  assert.deepEqual(delta.still_open, []);

  // A check stands in only for the port it demonstrates, as `dedupeFindings` reads it.
  const pairs = await createBaseline('baseline', {
    findings: [portFinding('exposed_service', '6379'), portFinding('exposed_service', '3306')],
  });
  const odd = await compareToBaseline(pairs, {
    findings: [portFinding('service_config', '6379:redis_no_auth'), portFinding('service_config', '3306:redis_no_auth')],
    observedSubjects: [LAN_HOST],
  });
  assert.deepEqual(titles(odd.still_open), ['6379:redis_no_auth']);
  assert.deepEqual(titles(odd.newly_found), ['3306:redis_no_auth']);
  assert.deepEqual(titles(odd.not_rechecked), ['3306']);
});

test("a proof on a port the baseline's sweep never probed is NOT CHECKED IN THE BASELINE, as the port would be", async () => {
  // QUICK probes 23, and neither 3306 nor 6379.
  const baselineId = await baselineFrom(await sweptArchive('SCAN-QUICK', [
    { ip: TELNET_HOST, open_ports: [{ port: 23 }] },
    { ip: REDIS_HOST, open_ports: [{ port: 22 }] },
    { ip: MYSQL_HOST, open_ports: [{ port: 22 }] },
  ], { mode: 'QUICK' }));
  const delta = await retestOf(baselineId, await sweptArchive('SCAN-DEEP', exposedHosts(), inspected));
  assert.deepEqual(keys(delta.still_open), PROVED.slice(0, 1));
  assert.deepEqual(keys(delta.not_checked_then), PROVED.slice(1));
  assert.deepEqual(keys(delta.newly_found), []);
  assert.deepEqual(keys(delta.no_longer_seen), []);
});

// ── TLS after a sweep that inspected none, and a port found closed (v2.1.3) ──
//
// From the review of v2.1.2 (host-ui-diff findings 5 and 6). QUICK and STEALTH
// probe 443 and inspect no TLS, so after a QUICK or STEALTH baseline a DEEP
// retest listed every TLS finding as NEWLY FOUND, there all along or not. And
// when the fix was closing the port, the port's exposure read NO LONGER SEEN
// while the SMB or TLS finding on it stayed NOT RE-CHECKED, "nothing looked
// again", though the retest's sweep had probed the port.

/** A certificate the DEEP sweep found self-signed, on a server that sends no HSTS. */
const selfSigned = (over = {}) => tlsRecord(auditAll(), { self_signed: true, hsts: { enabled: false, value: null, error: null }, ...over });
const SIGNED_NO_HSTS = [`${TLS_HOST}|443:tls_certificate_self_signed`, `${TLS_HOST}|443:tls_no_hsts`];

test('TLS findings after a QUICK or STEALTH baseline, which inspected no TLS, are NOT CHECKED IN THE BASELINE', async () => {
  for (const mode of ['QUICK', 'STEALTH']) {
    const baselineId = await baselineFrom(await sweptArchive(`SCAN-${mode}`, [tlsHost(undefined)], { mode }));
    const delta = await retestOf(baselineId, await sweptArchive(`SCAN-DEEP-${mode}`, [tlsHost(selfSigned())]));
    assert.deepEqual(config(delta.not_checked_then), SIGNED_NO_HSTS, mode);
    assert.deepEqual(config(delta.newly_found), [], mode);
    assert.equal(delta.baseline_sweep_mode, mode);
  }
});

test('a TLS finding stays NEWLY FOUND where the baseline inspected that port, had it closed, or cannot be told', async () => {
  // The DEEP baseline's own check read a valid certificate and HSTS on 443.
  const deep = await baselineFrom(await sweptArchive('SCAN-DEEP', [tlsHost(tlsRecord(auditAll()))]));
  const read = await retestOf(deep, await sweptArchive('SCAN-RETEST-1', [tlsHost(selfSigned())]));
  assert.deepEqual(config(read.newly_found), SIGNED_NO_HSTS);
  assert.deepEqual(config(read.not_checked_then), []);

  // The QUICK baseline probed 443 and found it closed: the HTTPS service is what is new.
  const closed = await baselineFrom(await sweptArchive('SCAN-CLOSED', [{ ip: TLS_HOST, open_ports: [{ port: 22 }] }], { mode: 'QUICK' }));
  const opened = await retestOf(closed, await sweptArchive('SCAN-RETEST-2', [tlsHost(selfSigned())]));
  assert.deepEqual(config(opened.newly_found), SIGNED_NO_HSTS);
  assert.deepEqual(config(opened.not_checked_then), []);

  // The baseline's archive is gone: nothing says what its sweep inspected.
  const gone = await sweptArchive('SCAN-GONE', [tlsHost(undefined)], { mode: 'QUICK' });
  const goneId = await baselineFrom(gone);
  await removeReport(gone.id);
  const unknown = await retestOf(goneId, await sweptArchive('SCAN-RETEST-3', [tlsHost(selfSigned())]));
  assert.deepEqual(config(unknown.newly_found), SIGNED_NO_HSTS);
});

test("a TLS finding on a port the baseline did not inspect is NOT CHECKED IN THE BASELINE: DEEP inspects a host's first HTTPS port", async () => {
  // The DEEP baseline listed 443 and 8443 open and inspected 443; the operator inspects 8443 from the drawer at the retest.
  const twoPorts = { ip: TLS_HOST, open_ports: [{ port: 443 }, { port: 8443 }], ssl_cert: tlsRecord(auditAll()) };
  const on8443 = { tlsInspections: [selfSigned({ port: 8443, target: TLS_HOST })] };
  const SIGNED_8443 = [`${TLS_HOST}|8443:tls_certificate_self_signed`, `${TLS_HOST}|8443:tls_no_hsts`];
  const deep = await baselineFrom(await sweptArchive('SCAN-DEEP', [twoPorts]));
  const delta = await retestOf(deep, await sweptArchive('SCAN-RETEST-1', [twoPorts], on8443));
  assert.deepEqual(config(delta.not_checked_then), SIGNED_8443);
  assert.deepEqual(config(delta.newly_found), []);

  // A QUICK baseline never probed 8443: a service check's finding there is not new either.
  const quick = await baselineFrom(await sweptArchive('SCAN-QUICK', [tlsHost(undefined)], { mode: 'QUICK' }));
  const unprobed = await retestOf(quick, await sweptArchive('SCAN-RETEST-2', [twoPorts], on8443));
  assert.deepEqual(config(unprobed.not_checked_then), SIGNED_8443);
  assert.deepEqual(config(unprobed.newly_found), []);
});

test('a service finding on a port a retest sweep found closed is NO LONGER SEEN, as the port is', async () => {
  const baselineId = await sweepFindings();
  const shut = [smbHost(null, [22]), { ip: TLS_HOST, open_ports: [{ port: 22 }] }];
  const deep = await retestOf(baselineId, await sweptArchive('SCAN-SHUT', shut));
  assert.deepEqual(config(deep.no_longer_seen), FOUR);
  assert.deepEqual(config(deep.not_rechecked), []);
  assert.ok(deep.no_longer_seen.some(f => f.fingerprint === `HOST|${SMB_HOST}|exposed_service|445`), 'the port itself');
  // QUICK probes 445 and 443 too.
  const quick = await retestOf(baselineId, await sweptArchive('SCAN-SHUT-QUICK', shut, { mode: 'QUICK' }));
  assert.deepEqual(config(quick.no_longer_seen), FOUR);

  // A service check's proof from the drawer, the same: Redis closed 6379.
  const redis = await baselineFrom(await sweptArchive('SCAN-REDIS', [{ ip: REDIS_HOST, open_ports: [{ port: 6379 }] }],
    { serviceObservations: inspected.serviceObservations.filter(o => o.target === REDIS_HOST) }));
  const gone = await retestOf(redis, await sweptArchive('SCAN-NO-REDIS', [{ ip: REDIS_HOST, open_ports: [{ port: 22 }] }]));
  assert.deepEqual(keys(gone.no_longer_seen), [`${REDIS_HOST}|service_config|6379:redis_no_auth`]);
});

test('a service finding stays NOT RE-CHECKED where no retest sweep saw the host, probed the port, or found it closed', async () => {
  // A DEEP baseline: a self-signed certificate on 8443, which QUICK does not probe, and SMB signing and SMBv1.
  const on8443 = { ip: TLS_HOST, open_ports: [{ port: 8443 }], ssl_cert: selfSigned({ port: 8443 }) };
  const baselineId = await baselineFrom(await sweptArchive('SCAN-BASE', [on8443, smbHost(smbRead(false, true))]));
  const SIGNED = `${TLS_HOST}|8443:tls_certificate_self_signed`;
  const SMB = [`${SMB_HOST}|445:smb_signing`, `${SMB_HOST}|445:smb_v1_enabled`];

  const quick = await retestOf(baselineId, await sweptArchive('SCAN-QUICK',
    [{ ip: TLS_HOST, open_ports: [{ port: 22 }] }, smbHost(null)], { mode: 'QUICK' }));
  assert.ok(config(quick.not_rechecked).includes(SIGNED), 'a port QUICK does not probe');
  const absent = await retestOf(baselineId, await sweptArchive('SCAN-ABSENT', [smbHost(null)]));
  assert.ok(config(absent.not_rechecked).includes(SIGNED), 'a host no retest sweep saw');
  // 445 still open, and no SMB reading at the retest: nothing looked again.
  assert.deepEqual(config(absent.not_rechecked).filter(k => k.startsWith(SMB_HOST)), SMB);

  // Two archives in the export, one listing 445 open: not called closed.
  const both = await retestOf(baselineId,
    await sweptArchive('SCAN-OPEN', [smbHost(null)], { mode: 'QUICK' }),
    await sweptArchive('SCAN-SHUT', [smbHost(null, [22])]));
  assert.deepEqual(config(both.not_rechecked).filter(k => k.startsWith(SMB_HOST)), SMB);
  assert.deepEqual(config(both.no_longer_seen).filter(k => k.startsWith(SMB_HOST)), []);
});

// ── When the baseline's data was gathered (v2.1.3) ──────────────────────────
//
// From the review of v2.1.2 (deliverables L7). The section dated a baseline by
// when it was recorded, so a sweep four weeks old, recorded on the day of the
// retest, read as taken that day.

/** An archive saved at `at` (epoch ms) under its own id. */
const archiveAt = (id, type, at, rawData) => saveReport({ id, type, targetName: '192.0.2.0/24', timestamp: at, summary: {}, rawData });

test("a baseline's data is dated by when its sweep ended, or else by its earliest archive", async () => {
  const DEC_1 = Date.UTC(2026, 11, 1, 3, 5);
  await createSession('SCAN-OLD', '192.0.2.0/24', 'DEEP');
  await raw().execute("UPDATE scan_sessions SET completed_at = '2026-12-01 03:00:00' WHERE id = 'SCAN-OLD'");
  // SAVE wrote the sweep twice, the second time with an SMB check added.
  await archiveAt('INT-OLD-2', 'INTRUSION', Date.UTC(2026, 11, 3, 9), { sessionId: 'SCAN-OLD', hosts: [smbHost(null)],
    smbEnums: [{ target: SMB_HOST, signing_required: true, smbv1_enabled: false, shares: null }] });
  await archiveAt('INT-OLD-1', 'INTRUSION', DEC_1, { sessionId: 'SCAN-OLD', hosts: [smbHost(null)] });
  // An archive that names the session in its text, not as its own, is not one of them.
  await archiveAt('INT-OTHER', 'INTRUSION', Date.UTC(2026, 10, 1), { sessionId: 'SCAN-OTHER', note: 'compare with SCAN-OLD' });
  const baselineId = await createBaseline('baseline', { session_id: 'SCAN-OLD', findings: [portFinding('exposed_service', '22')] });
  const dated = async () => {
    const d = await compareToBaseline(baselineId, { findings: [], observedSubjects: [] });
    return [d.baseline_gathered_at, d.baseline_gathered_from];
  };

  assert.deepEqual(await dated(), ['2026-12-01 03:00:00', 'sweep']);
  // A sweep the app was closed during records no end, and is dated by its archive, as is one whose row is gone.
  await raw().execute("UPDATE scan_sessions SET completed_at = NULL WHERE id = 'SCAN-OLD'");
  assert.deepEqual(await dated(), [DEC_1, 'archive']);
  await raw().execute("DELETE FROM scan_sessions WHERE id = 'SCAN-OLD'");
  assert.deepEqual(await dated(), [DEC_1, 'archive']);
  // With neither, it cannot be told, and is not guessed.
  await removeReport('INT-OLD-1');
  await removeReport('INT-OLD-2');
  assert.deepEqual(await dated(), [null, null]);
});

test("a survey's baseline is dated by its archive", async () => {
  const at = Date.UTC(2026, 11, 2, 1);
  await archiveAt('WIFI-KESTREL', 'WIFI_WARDRIVE', at, { missionId: 'MISSION-KESTREL', accessPoints: [] });
  const baselineId = await createBaseline('survey', { mission_id: 'MISSION-KESTREL', findings: [apFinding('00:00:5E:00:53:01')] });
  const delta = await compareToBaseline(baselineId, { findings: [], observedSubjects: [] });
  assert.deepEqual([delta.baseline_gathered_at, delta.baseline_gathered_from], [at, 'archive']);
});

// ── From the review of v2.1.3 (v2.1.4) ──────────────────────────────────────
//
// A check the operator runs by hand (INSPECT, WEB EXPOSURE, the SMB drawer),
// run only at the retest, listed problems nothing had changed as NEWLY FOUND;
// a host DHCP had moved read NO LONGER SEEN at its old address; a baseline
// recorded from a host report, or from a sweep with no session id, could not
// be dated, and a survey's spoke of "its sweep"; a stopped baseline sweep was
// not said to be stopped; and the retest sweep saved before and after INSPECT
// counted one baseline issue twice under STILL OPEN.

/** A baseline recorded from an archive as BASELINE on the Archive page records one: with its source, and what a retest reads of it (v2.1.5). */
const recordFrom = (report, over = {}) => createBaseline('baseline', {
  mission_id: report.rawData.missionId ?? null, session_id: report.rawData.sessionId ?? null,
  source: baselineSourceOf(report), archive: report.rawData, findings: assessReport(report), ...over,
});
/** The same, as v2.1.4 recorded one: its source, and nothing kept of the archive. */
const recordV214From = report => recordFrom(report, { archive: undefined });
/** A group's service check findings, as `<host>|service_config|<key>`. */
const configKeys = group => keys(group).filter(k => k.includes('|service_config|'));

const BY_HAND = '192.0.2.50';
/** A host with FTP, HTTP and SMB open. */
const byHandHost = (ports = [21, 80, 445]) => ({ ip: BY_HAND, open_ports: ports.map(port => ({ port })) });
const gitConfig = port => ({
  code: 'web_exposure_high', severity: 'HIGH', port, path: '/.git/config', detail: '/.git/config',
  title: 'Git repository metadata', description: '/.git/config is readable.',
});
/** INSPECT, WEB EXPOSURE on 80 and the SMB drawer, run on that host, as an archive keeps them. */
const BY_HAND_CHECKS = {
  serviceObservations: [
    { target: BY_HAND, findings: [{ code: 'ftp_anonymous', port: 21 }], ports_examined: [21, 80, 445], ports_without_a_check: [], ports_incomplete: [] },
    { target: BY_HAND, source: 'web_exposure', port: 80, complete: true, caveat: null,
      findings: [gitConfig(80), { code: 'web_cleartext_login', port: 80 }] },
  ],
  smbEnums: [{ target: BY_HAND, port: 445, signing_required: false, smbv1_enabled: false,
    shares: [{ name: 'public', access: 'OPEN', type: 'DISK' }, { name: 'IPC$', access: 'OPEN', type: 'IPC' }] }],
};
const FTP = `${BY_HAND}|service_config|21:ftp_anonymous`;
const WEB = [`${BY_HAND}|service_config|80:web_cleartext_login`, `${BY_HAND}|service_config|80:web_exposure_high:/.git/config`];
const SHARES = [`${BY_HAND}|service_config|445:smb_null_session_ipc:IPC$`, `${BY_HAND}|service_config|445:smb_null_session_share:public`];
const SIGNING = `${BY_HAND}|service_config|445:smb_signing`;
const BY_HAND_FOUND = [FTP, ...SHARES, SIGNING, ...WEB].sort();
/** This export: the same host, with every check run by hand. */
const checkedByHand = n => sweptArchive(`SCAN-BY-HAND-${n}`, [byHandHost()], BY_HAND_CHECKS);

test('a finding of a check the operator ran by hand only at the retest is NOT CHECKED IN THE BASELINE', async () => {
  // The review's case: nothing changed on the host, and only the retest ran INSPECT, WEB EXPOSURE and the SMB drawer.
  const baselineId = await baselineFrom(await sweptArchive('SCAN-BASE', [byHandHost()]));
  const delta = await retestOf(baselineId, await checkedByHand(1));
  assert.deepEqual(configKeys(delta.not_checked_then), BY_HAND_FOUND);
  assert.deepEqual(keys(delta.newly_found), []);

  // The other way round, the checks run only at the baseline, their findings are NOT RE-CHECKED, as before.
  const checkedThen = await baselineFrom(await sweptArchive('SCAN-CHECKED', [byHandHost()], BY_HAND_CHECKS));
  const unchecked = await retestOf(checkedThen, await sweptArchive('SCAN-PLAIN', [byHandHost()]));
  assert.deepEqual(configKeys(unchecked.not_rechecked), BY_HAND_FOUND);
  assert.deepEqual(configKeys(unchecked.no_longer_seen), []);
});

test('a finding of a check run by hand stays NEWLY FOUND where the baseline ran that check there, the port was closed, or its sweep cannot be told', async () => {
  // The baseline ran every check there and found nothing: INSPECT examined 21, WEB EXPOSURE ran on 80, the share check answered.
  const ran = await baselineFrom(await sweptArchive('SCAN-RAN', [byHandHost()], {
    serviceObservations: [
      { target: BY_HAND, findings: [], ports_examined: [21, 80, 445] },
      { target: BY_HAND, source: 'web_exposure', port: 80, findings: [], complete: true, caveat: null },
    ],
    smbEnums: [{ target: BY_HAND, port: 445, signing_required: true, smbv1_enabled: false, shares: [] }],
  }));
  const found = await retestOf(ran, await checkedByHand(1));
  assert.deepEqual(configKeys(found.newly_found), BY_HAND_FOUND);
  assert.deepEqual(keys(found.not_checked_then), []);

  // 21 and 80 were closed at the baseline: the services are new, and so is what they serve.
  const closed = await baselineFrom(await sweptArchive('SCAN-CLOSED', [byHandHost([445])]));
  const opened = await retestOf(closed, await checkedByHand(2));
  assert.deepEqual(configKeys(opened.newly_found), [FTP, ...WEB].sort());
  assert.deepEqual(configKeys(opened.not_checked_then), [...SHARES, SIGNING].sort());

  // The baseline's sweep row is gone, or its archive: nothing says what it ran.
  const noRow = await retestOf(await baselineFrom(await sweptArchive('SCAN-NOROW', [byHandHost()], { row: false })), await checkedByHand(3));
  assert.deepEqual(configKeys(noRow.newly_found), BY_HAND_FOUND);
  const gone = await sweptArchive('SCAN-GONE', [byHandHost()]);
  const goneId = await baselineFrom(gone);
  await removeReport(gone.id);
  assert.deepEqual(configKeys((await retestOf(goneId, await checkedByHand(4))).newly_found), BY_HAND_FOUND);
});

test('what counts as a check run by hand having looked: INSPECT by port, the web exposure check by host, the share question answered', async () => {
  const retest = async (n, over, ports) => retestOf(
    await baselineFrom(await sweptArchive(`SCAN-B-${n}`, [byHandHost(ports)], over)), await checkedByHand(n));

  // INSPECT stopped before 80 (`reached: false`): it looked at 21, at no web port, and at no share.
  const halted = await retest(1, { serviceObservations: [{ target: BY_HAND, findings: [], ports_examined: [21], halted: true,
    ports_incomplete: [{ port: 80, reached: false, caveat: 'The scan was stopped before this port was checked.' }] }] });
  assert.deepEqual(configKeys(halted.newly_found), [FTP]);
  assert.deepEqual(configKeys(halted.not_checked_then), [...SHARES, SIGNING, ...WEB].sort());

  // One whose web check on 80 ran in part looked there; a scan from before `ports_examined` cannot say where it looked.
  const partial = await retest(2, { serviceObservations: [{ target: BY_HAND, findings: [], ports_examined: [21],
    ports_incomplete: [{ port: 80, caveat: 'Rate limited.' }] }] });
  assert.deepEqual(configKeys(partial.newly_found), [FTP, ...WEB].sort());
  const older = await retest(3, { serviceObservations: [{ target: BY_HAND, findings: [] }] });
  assert.deepEqual(configKeys(older.newly_found), [FTP, ...WEB].sort());

  // A WEB EXPOSURE run on another port of the host may have followed a redirect to 80; it says nothing of FTP.
  const on443 = await retest(4, { serviceObservations: [{ target: BY_HAND, source: 'web_exposure', port: 443, findings: [], complete: true, caveat: null }] },
    [21, 80, 443, 445]);
  assert.deepEqual(configKeys(on443.newly_found), WEB);
  assert.deepEqual(configKeys(on443.not_checked_then), [FTP, ...SHARES, SIGNING].sort());

  // The SMB drawer ran and the share question went unanswered (`shares: null`): no share was looked for.
  const unanswered = await retest(5, { smbEnums: [{ target: BY_HAND, port: 445, signing_required: true, smbv1_enabled: false, shares: null }] });
  assert.deepEqual(configKeys(unanswered.newly_found), [SIGNING]);
  assert.deepEqual(configKeys(unanswered.not_checked_then), [FTP, ...SHARES, ...WEB].sort());
});

const MOVED_FROM = '192.0.2.41';
const MOVED_TO = '192.0.2.42';
const RDP_MAC = '00:00:5e:00:53:41';
const OTHER_MAC = '00:00:5e:00:53:99';

test('a host finding at an address that answers with another MAC address now is NOT RE-CHECKED, not NO LONGER SEEN', async () => {
  // The review's case: DHCP moved the RDP workstation from .41 to .42, and another device took .41 with only 22 open.
  const baselineId = await baselineFrom(await sweptArchive('SCAN-BASE', [{ ip: MOVED_FROM, mac: RDP_MAC, open_ports: [{ port: 3389 }] }]));
  const delta = await retestOf(baselineId, await sweptArchive('SCAN-MOVED', [
    { ip: MOVED_FROM, mac: OTHER_MAC, open_ports: [{ port: 22 }] },
    { ip: MOVED_TO, mac: RDP_MAC, open_ports: [{ port: 3389 }] },
  ]));
  assert.deepEqual(keys(delta.not_rechecked), [`${MOVED_FROM}|exposed_service|3389`]);
  assert.deepEqual(delta.no_longer_seen, []);
  // Hosts are matched by address: at its new address the workstation is new.
  assert.deepEqual(keys(delta.newly_found), [`${MOVED_TO}|exposed_service|3389`]);

  // The SMB check the DEEP sweep runs itself, the same: a clean reading from another device settles nothing.
  const smb = await baselineFrom(await sweptArchive('SCAN-SMB', [{ ...smbHost(smbRead(false, false)), mac: RDP_MAC }]));
  const other = await retestOf(smb, await sweptArchive('SCAN-SMB-OTHER', [{ ...smbHost(smbRead(true, false)), mac: OTHER_MAC }]));
  assert.deepEqual(config(other.not_rechecked), [`${SMB_HOST}|445:smb_signing`]);
  assert.deepEqual(config(other.no_longer_seen), []);
});

test('a host finding stays NO LONGER SEEN where the MAC address is the same, or either visit recorded none', async () => {
  const gone = async (n, before, after) => {
    const baselineId = await baselineFrom(await sweptArchive(`SCAN-BASE-${n}`, [{ ip: MOVED_FROM, ...before, open_ports: [{ port: 3389 }] }]));
    return keys((await retestOf(baselineId, await sweptArchive(`SCAN-RETEST-${n}`, [{ ip: MOVED_FROM, ...after, open_ports: [{ port: 22 }] }]))).no_longer_seen);
  };
  const RDP = [`${MOVED_FROM}|exposed_service|3389`];
  // The same device, its MAC written in another case and with dashes; a gateway answering for a routed host both times.
  assert.deepEqual(await gone(1, { mac: '00-00-5E-00-53-41' }, { mac: RDP_MAC }), RDP);
  // An archive from before the sweep read MACs, a host the ARP table did not hold (`mac: null`), or no address to compare.
  assert.deepEqual(await gone(2, {}, { mac: OTHER_MAC }), RDP);
  assert.deepEqual(await gone(3, { mac: RDP_MAC }, { mac: null }), RDP);
  assert.deepEqual(await gone(4, { mac: '00:00:00:00:00:00' }, { mac: OTHER_MAC }), RDP);
});

test('one baseline issue is STILL OPEN once when the export holds the retest sweep saved before and after INSPECT', async () => {
  // The review's case: SAVE pressed before INSPECT proved the Redis and again after, both archives in one PDF.
  const redisHost = () => [{ ip: REDIS_HOST, open_ports: [{ port: 6379 }] }];
  const proof = { serviceObservations: inspected.serviceObservations.filter(o => o.target === REDIS_HOST) };
  const before = await sweptArchive('SCAN-RETEST', redisHost());
  const after = { ...before, id: 'INT-SCAN-RETEST-AFTER', timestamp: before.timestamp + 60_000, rawData: { ...before.rawData, ...proof } };
  await saveReport(after);
  const REDIS = `${REDIS_HOST}|service_config|6379:redis_no_auth`;

  const portOnly = await retestOf(await baselineFrom(await sweptArchive('SCAN-PORT', redisHost())), before, after);
  assert.deepEqual(keys(portOnly.still_open), [REDIS], 'listed once, as the export holds the proof');
  for (const group of OTHER_GROUPS) assert.deepEqual(keys(portOnly[group]), [], group);
  // A baseline that held the proof, the same.
  const proved = await retestOf(await baselineFrom(await sweptArchive('SCAN-PROVED', redisHost(), proof)), after, before);
  assert.deepEqual(keys(proved.still_open), [REDIS]);
  for (const group of OTHER_GROUPS) assert.deepEqual(keys(proved[group]), [], group);
});

test('a baseline keeps the archive it was recorded from, and is dated by it whatever kind of archive it is', async () => {
  const dated = async id => {
    const d = await compareToBaseline(id, { findings: [], observedSubjects: [] });
    return [d.baseline_gathered_at, d.baseline_gathered_from, d.baseline_kind];
  };
  // A sweep whose row records no end: dated by its archive, which the baseline names in `notes`.
  const sweep = await sweptArchive('SCAN-OPEN-ENDED', [smbHost(null)]);
  const sweepId = await recordFrom(sweep);
  const [{ notes }] = await raw().select('SELECT notes FROM assessment_baselines WHERE id = $1', [sweepId]);
  const written = JSON.parse(notes);
  assert.deepEqual([written.v, written.source], [1, { kind: 'sweep', archive_id: sweep.id, saved_at: sweep.timestamp }], 'as v2.1.4 reads it');
  assert.deepEqual(await dated(sweepId), [sweep.timestamp, 'archive', 'sweep']);
  assert.deepEqual((await compareToBaseline(sweepId, { findings: [], observedSubjects: [] })).baseline_source,
    { kind: 'sweep', archive_id: sweep.id, saved_at: sweep.timestamp });
  // Still dated once that archive is deleted.
  await removeReport(sweep.id);
  assert.deepEqual(await dated(sweepId), [sweep.timestamp, 'archive', 'sweep']);

  // EXPORT NODE REPORT: no session, no mission. Up to v2.1.3 it could not be dated, though its archive was here.
  const AT = Date.UTC(2026, 11, 2, 1);
  const node = nodeReport({ ip: '192.0.2.80', mac: '00:00:5e:00:53:80', open_ports: [{ port: 23, service: 'telnet' }] }, '192.0.2.0/24', AT);
  await saveReport(node);
  assert.deepEqual(await dated(await recordFrom(node)), [AT, 'archive', 'host']);
  const oldNode = await createBaseline('node', { findings: assessReport(node) });
  assert.deepEqual(await dated(oldNode), [null, null, null], 'a baseline that names nothing says so');

  // A sweep archive saved with no session id (a passive capture), and a survey whose archive was deleted.
  const sessionless = await sweptArchive(null, [], { row: false });
  assert.deepEqual(await dated(await recordFrom(sessionless)), [sessionless.timestamp, 'archive', 'sweep']);
  await archiveAt('WIFI-HARBOUR', 'WIFI_WARDRIVE', AT, { missionId: 'MISSION-HARBOUR', accessPoints: [] });
  const survey = { id: 'WIFI-HARBOUR', type: 'WIFI_WARDRIVE', timestamp: AT, rawData: { missionId: 'MISSION-HARBOUR', accessPoints: [] } };
  const surveyId = await recordFrom(survey);
  const oldSurvey = await createBaseline('survey', { mission_id: 'MISSION-HARBOUR', findings: [apFinding('00:00:5E:00:53:01')] });
  await removeReport('WIFI-HARBOUR');
  assert.deepEqual(await dated(surveyId), [AT, 'archive', 'survey']);
  assert.deepEqual(await dated(oldSurvey), [null, null, 'survey']);

  // Anything else in `notes` is no source.
  for (const text of ['free text', '{"v":2,"source":{"kind":"sweep","archive_id":"X","saved_at":1}}', '{"v":1,"source":{"kind":"lab","archive_id":"X"}}']) {
    await raw().execute("INSERT INTO assessment_baselines (label, finding_count, notes) VALUES ('odd', 0, $1)", [text]);
    const [{ id }] = await raw().select('SELECT MAX(id) id FROM assessment_baselines');
    const d = await compareToBaseline(id, { findings: [], observedSubjects: [] });
    assert.equal(d.baseline_source, null, text);
    assert.equal(d.baseline_kind, null, text);
  }
});

test("a baseline's checks are read from the archive it was recorded from, not every archive of its sweep", async () => {
  // SAVE wrote the sweep twice: before the SMB drawer read signing and the shares, and after.
  const first = await sweptArchive('SCAN-TWICE', [byHandHost()]);
  const second = { ...first, id: 'INT-SCAN-TWICE-AFTER', timestamp: first.timestamp + 60_000,
    rawData: { ...first.rawData, smbEnums: [{ target: BY_HAND, port: 445, signing_required: true, smbv1_enabled: false, shares: [] }] } };
  await saveReport(second);
  const smbFound = async (baselineId, n) => {
    const delta = await retestOf(baselineId, await sweptArchive(`SCAN-SHARES-${n}`, [byHandHost()], { smbEnums: BY_HAND_CHECKS.smbEnums }));
    return { unchecked: configKeys(delta.not_checked_then), found: configKeys(delta.newly_found) };
  };
  // Recorded from the first: the baseline it holds never asked.
  assert.deepEqual(await smbFound(await recordFrom(first), 1), { unchecked: [...SHARES, SIGNING].sort(), found: [] });
  // From the second, or before v2.1.4 (every archive of the sweep): asked, and new.
  assert.deepEqual(await smbFound(await recordFrom(second), 2), { unchecked: [], found: [...SHARES, SIGNING].sort() });
  assert.deepEqual(await smbFound(await baselineFrom(first), 3), { unchecked: [], found: [...SHARES, SIGNING].sort() });
  // The first deleted: read from what the baseline kept of it, or, recorded by v2.1.4, from the sweep's other archive.
  const firstId = await recordFrom(first);
  const v214 = await recordV214From(first);
  await removeReport(first.id);
  assert.deepEqual(await smbFound(firstId, 4), { unchecked: [...SHARES, SIGNING].sort(), found: [] });
  assert.deepEqual(await smbFound(v214, 5), { unchecked: [], found: [...SHARES, SIGNING].sort() });
});

test('a baseline from a stopped sweep says so, and a finding on a host it names as not probed is NOT CHECKED IN THE BASELINE', async () => {
  const FAILED = '192.0.2.77';
  const UNREACHED = '192.0.2.100';
  const REACHED = '192.0.2.101';
  // The review's case: HALT before .100 was reached; and a probe of .77 that failed, which the scope names.
  const stopped = {
    aborted: true,
    sweepScopes: [
      { subnet: '192.0.2.0/24', scanMode: 'DEEP', aborted: true, addressesInRange: 254, addressesProbed: 120, addressesPlanned: 200,
        addressesNotReached: 80, addressesFailed: 1, failedHosts: [{ ip: FAILED, error: 'timed out' }] },
      { subnet: '198.51.100.0/24', scanMode: 'DEEP', finished: true, addressesInRange: 254, addressesProbed: 30, addressesPlanned: 30 },
    ],
  };
  const retestHosts = [FAILED, UNREACHED, REACHED].map(ip => ({ ip, open_ports: [{ port: 23 }] }));
  const baselineId = await baselineFrom(await sweptArchive('SCAN-HALTED', [{ ip: REACHED, open_ports: [{ port: 23 }] }], stopped));
  const delta = await retestOf(baselineId, await sweptArchive('SCAN-AFTER', retestHosts));
  assert.deepEqual(delta.baseline_stopped, { reached: 150, planned: 230 });
  assert.deepEqual(keys(delta.not_checked_then), [`${FAILED}|exposed_service|23`]);
  assert.deepEqual(keys(delta.newly_found), [`${UNREACHED}|exposed_service|23`], 'only counted, so the section says so');
  assert.deepEqual(keys(delta.still_open), [`${REACHED}|exposed_service|23`]);

  // Stopped before any figure was restated: said, with the figures unknown. Not stopped: nothing to say.
  const unknown = await baselineFrom(await sweptArchive('SCAN-HALTED-EARLY', [], { aborted: true }));
  assert.deepEqual((await retestOf(unknown, await sweptArchive('SCAN-AFTER-2', retestHosts))).baseline_stopped, { reached: null, planned: null });
  const finished = await baselineFrom(await sweptArchive('SCAN-FINISHED', []));
  assert.equal((await retestOf(finished, await sweptArchive('SCAN-AFTER-3', retestHosts))).baseline_stopped, null);
  // With no row for the baseline's sweep, what it probed cannot be told: the failed host's finding stays NEWLY FOUND.
  const noRow = await baselineFrom(await sweptArchive('SCAN-HALTED-NOROW', [], { ...stopped, row: false }));
  const unread = await retestOf(noRow, await sweptArchive('SCAN-AFTER-4', retestHosts));
  assert.deepEqual(unread.baseline_stopped, { reached: 150, planned: 230 });
  assert.deepEqual(unread.not_checked_then, []);
});

// ── What a finding rests on has to be read again (v2.1.5) ───────────────────
//
// From the review of v2.1.4. NO LONGER SEEN claimed fixes nobody observed: a
// CVE match whose service hid its version, was slow to answer, or was matched
// against older CVE data; EternalBlue where the SMB service was not read; a
// rogue access point heard without the network it copies; an access point whose
// security the adapter could not read. One unchanged CVE was under NO LONGER
// SEEN and NEWLY FOUND because its key's kind changed. And the different-MAC
// rule stopped working once the baseline's archive was deleted, or two archives
// were exported together.

const CVE_HOST = '192.0.2.60';
const CVE_MAC = '00:00:5e:00:53:60';
const cveData = (generated_at = '2026-12-01T00:00:00Z', entry_count = 5000) =>
  ({ generated_at, entry_count, source: 'NVD', origin: 'bundled', age_at: 'saved' });
const cve = (id, over = {}) => ({ cve: id, severity: 'CRITICAL', version_match: 'exact', ...over });
/** A web port as the engine records it: its Server header, the product read from it, and what matched. */
const webPort = (server, cves = [], over = {}) => {
  const [, name, version] = /^([A-Za-z-]+)(?:\/([\w.]+))?/.exec(server ?? '') ?? [];
  return {
    port: 80, service: 'http', banner: server === null ? '' : 'HTTP/1.1 200 OK',
    ...(server ? { server_header: server } : {}), ...(name ? { service_name: name } : {}), ...(version ? { service_version: version } : {}),
    ...(cves.length ? { cves } : {}), ...over,
  };
};
const cveHost = (ports, over = {}) => ({ ip: CVE_HOST, open_ports: ports, ...over });
let sweepNo = 0;
/** A sweep of one host with these ports, matched against this CVE data. */
const cveSweep = (ports, { host = {}, data = cveData(), ...over } = {}) =>
  sweptArchive(`SCAN-CVE-${++sweepNo}`, [cveHost(ports, host)], { ...(data ? { cveData: data } : {}), ...over });
/** Which group each baseline or retest CVE finding is in, as `<group>:<key>`. */
const cveGroups = delta => ['still_open', ...OTHER_GROUPS].flatMap(group =>
  delta[group].filter(f => f.category === 'service_cve').map(f => `${group}:${f.fingerprint.split('|')[3]}`)).sort();
const APACHE = [cve('CVE-2021-41773')];

test('a CVE match is NO LONGER SEEN only where the retest read the product again, at another version', async () => {
  const baselineId = await recordFrom(await cveSweep([webPort('Apache/2.4.49', APACHE)]));
  const found = async (ports, over) => cveGroups(await retestOf(baselineId, await cveSweep(ports, over)));
  const gone = ['no_longer_seen:80'];
  const unread = ['not_rechecked:80'];
  // Fixed, and seen to be: updated, replaced by another product, or the port closed. In any mode.
  assert.deepEqual(await found([webPort('Apache/2.4.62')]), gone);
  assert.deepEqual(await found([webPort('Apache/2.4.62')], { mode: 'QUICK' }), gone);
  assert.deepEqual(await found([webPort('nginx/1.28.0')]), gone);
  assert.deepEqual(await found([{ port: 22 }]), gone);
  assert.deepEqual(await found([{ port: 22 }], { data: null }), gone, 'a closed port needs no CVE data');

  // The review's cases: `ServerTokens Prod`, no answer in time, a name with no version, and one that says less.
  assert.deepEqual(await found([webPort('Apache')]), unread);
  assert.deepEqual(await found([webPort(null)]), unread);
  assert.deepEqual(await found([webPort('nginx')]), unread);
  assert.deepEqual(await found([webPort('Apache/2.4')]), unread);
  // The same version, which this sweep's CVE data did not match.
  assert.deepEqual(await found([webPort('Apache/2.4.49')]), unread);
  // CVE data older than the baseline's, smaller, or not recorded.
  assert.deepEqual(await found([webPort('Apache/2.4.62')], { data: cveData('2026-11-01T00:00:00Z') }), unread);
  assert.deepEqual(await found([webPort('Apache/2.4.62')], { data: cveData('2026-12-20T00:00:00Z', 60) }), unread);
  assert.deepEqual(await found([webPort('Apache/2.4.62')], { data: null }), unread);
  // Newer data that counts a few entries fewer still holds what the baseline's did.
  assert.deepEqual(await found([webPort('Apache/2.4.62')], { data: cveData('2026-12-20T00:00:00Z', 4990) }), gone);
  assert.deepEqual(await found([webPort('Apache/2.4.62')], { data: cveData('2026-12-20T00:00:00Z', 4700) }), unread);
});

test('a CVE match is NOT RE-CHECKED where the baseline does not say which version it rests on', async () => {
  // Older archives: no product beside the match, or no CVE data recorded.
  const noProduct = await recordFrom(await cveSweep([{ port: 80, cves: APACHE }]));
  const noData = await recordFrom(await cveSweep([webPort('Apache/2.4.49', APACHE)], { data: null }));
  // An older baseline whose archive is gone.
  const base = await cveSweep([webPort('Apache/2.4.49', APACHE)]);
  const older = await recordV214From(base);
  await removeReport(base.id);
  const fixed = await cveSweep([webPort('Apache/2.4.62')]);
  const closed = await cveSweep([{ port: 22 }]);
  for (const id of [noProduct, noData, older]) {
    assert.deepEqual(cveGroups(await retestOf(id, fixed)), ['not_rechecked:80']);
    assert.deepEqual(cveGroups(await retestOf(id, closed)), ['no_longer_seen:80']);
  }
});

test('an advisory inferred from the Windows version is NO LONGER SEEN only where the sweep read that version again', async () => {
  const windows = (...cves) => [
    { port: 445, ...(cves[0] ? { cves: [cve('CVE-2017-0144', { inferred: true, inferred_from: 'Windows 6.1 build 7601' })] } : {}) },
    { port: 3389, ...(cves[1] ? { cves: [cve('CVE-2019-0708', { inferred: true, inferred_from: 'Windows 6.1 build 7601' })] } : {}) },
  ];
  const smb = os_version => ({ host: { smb: { ...smbRead(true, false), os_version } } });
  const baselineId = await recordFrom(await cveSweep(windows(true, true), smb('Windows 6.1 build 7601')));
  const found = async (ports, over) => cveGroups(await retestOf(baselineId, await cveSweep(ports, over)));
  const both = group => [`${group}:3389:inferred`, `${group}:445:inferred`];
  assert.deepEqual(await found(windows(), smb('Windows 10.0 build 20348')), both('no_longer_seen'));
  // The SMB service did not answer, gave no version, or answered with Samba's placeholder.
  assert.deepEqual(await found(windows()), both('not_rechecked'));
  assert.deepEqual(await found(windows(), smb(null)), both('not_rechecked'));
  assert.deepEqual(await found(windows(), smb('Windows 6.1 build 0')), both('not_rechecked'));
  // The drawer's SMB check reads a version too, and infers nothing from it.
  assert.deepEqual(await found(windows(), { smbEnums: [{ target: CVE_HOST, os_version: 'Windows 10.0 build 20348', signing_required: true, smbv1_enabled: false, shares: null }] }),
    both('not_rechecked'));
  // 445 closed: EternalBlue has nothing to reach, and nothing says what Windows version is behind 3389.
  assert.deepEqual(await found([{ port: 3389 }]), ['no_longer_seen:445:inferred', 'not_rechecked:3389:inferred']);
});

test('an OpenSSL a Server header names is NO LONGER SEEN only when no port still names that version', async () => {
  const heartbleed = [cve('CVE-2014-0160', { matched_product: 'OpenSSL 1.0.1e', matched_on_port: 80 })];
  const old = 'Apache/2.4.62 OpenSSL/1.0.1e';
  const baselineId = await recordFrom(await cveSweep([webPort(old), { port: 443, cves: heartbleed }]));
  const found = async (...ports) => cveGroups(await retestOf(baselineId, await cveSweep(ports)));
  assert.deepEqual(await found(webPort('Apache/2.4.62 OpenSSL/3.0.15'), { port: 443 }), ['no_longer_seen:443']);
  // Named no more: hidden is not updated.
  assert.deepEqual(await found(webPort('Apache/2.4.62'), { port: 443 }), ['not_rechecked:443']);
  // The TLS port closed, and the library still named on 80, where its advisories are filed now.
  assert.deepEqual(await found(webPort(old), { port: 22 }), ['not_rechecked:443']);
});

test('one unchanged CVE filed under another kind of evidence is STILL OPEN, once', async () => {
  const plain = [webPort('Apache/2.4.49', APACHE)];
  const backported = [webPort('Apache/2.4.49', [cve('CVE-2021-41773', { possibly_backported: true, inferred: true })])];
  const inferred = [webPort('Apache/2.4.49', [cve('CVE-2021-41773', { inferred: true, basis: 'x' })])];
  const between = async (before, after) => cveGroups(await retestOf(await recordFrom(await cveSweep(before)), await cveSweep(after)));
  // The review's case, both ways: another port of the host names a distribution at one visit.
  assert.deepEqual(await between(plain, backported), ['still_open:80:backport']);
  assert.deepEqual(await between(backported, plain), ['still_open:80']);
  assert.deepEqual(await between(plain, inferred), ['still_open:80:inferred']);
  // Two findings at the baseline, one of them filed with the other now.
  const two = [webPort('Apache/2.4.49', [...APACHE, cve('CVE-2099-0001', { inferred: true, basis: 'x' })])];
  assert.deepEqual(await between(two, [webPort('Apache/2.4.49', [...APACHE, cve('CVE-2099-0001')])]), ['still_open:80']);
  // Another CVE on the port is another issue, and another port another service.
  assert.deepEqual(await between(plain, [webPort('nginx/1.4.0', [cve('CVE-2099-0002', { inferred: true, basis: 'x' })])]),
    ['newly_found:80:inferred', 'no_longer_seen:80']);
  assert.deepEqual(await between(plain, [{ port: 22 }, { ...backported[0], port: 8080 }]),
    ['newly_found:8080:backport', 'no_longer_seen:80']);

  // A baseline from before rule set 7 kept one finding per CVE.
  const legacy = await createBaseline('legacy', { findings: ['80:CVE-2021-41773', '80:CVE-2099-0003'].map(key => finding({
    subject_id: CVE_HOST, category: 'service_cve', fingerprint: `HOST|${CVE_HOST}|service_cve|${key}`, title: key,
  })) });
  assert.deepEqual(cveGroups(await retestOf(legacy, await cveSweep(plain))), ['not_rechecked:80:CVE-2099-0003', 'still_open:80']);
});

const LEGIT = '00:00:5E:00:53:10';
const LEGIT_2 = '00:00:5E:00:53:11';
const COPY = '00:00:5E:00:53:66';
const heard = (bssid, over = {}) => ({
  bssid, ssid: 'KST-Admin', encryption: 'WPA2', auth_type: 'WPA2-Enterprise', cipher: 'CCMP', rogue_verdict: 'CLEAR', rogue_score: 0,
  rogue_indicators: [], first_seen: '2026-12-02T10:00:00', last_seen: '2026-12-02T10:05:00', ...over,
});
const indicator = (code, weight) => ({ code, weight, detail: code });
const rogue = (indicators = [indicator('vendor_mismatch', 25)], over = {}) =>
  heard(COPY, { rogue_verdict: 'SUSPECTED', rogue_score: 25, rogue_indicators: indicators, ...over });
let surveyNo = 0;
/** A survey's archive, saved. */
async function surveyed(...accessPoints) {
  const n = ++surveyNo;
  const report = { id: `WIFI-${n}`, type: 'WIFI_WARDRIVE', targetName: 'Port Kestrel', timestamp: Date.UTC(2026, 11, 2, 0, n), summary: {},
    rawData: { missionId: `MISSION-${n}`, accessPoints } };
  await saveReport(report);
  return report;
}
/** The group a baseline's one finding of this category is in at a retest. */
const groupOf = (delta, category) => ['still_open', 'no_longer_seen', 'not_rechecked']
  .filter(g => delta[g].some(f => f.category === category)).join();

test('a rogue access point is NO LONGER SEEN only when heard with the network it was compared with', async () => {
  const base = await surveyed(heard(LEGIT), heard(LEGIT_2), rogue());
  const baselineId = await recordFrom(base);
  const after = async (...aps) => groupOf(await retestOf(baselineId, await surveyed(...aps)), 'rogue_ap');
  // Compared again with an access point it was compared with then, and clear.
  assert.equal(await after(heard(LEGIT), heard(COPY)), 'no_longer_seen');
  assert.equal(await after(heard(LEGIT_2), heard(COPY)), 'no_longer_seen');
  // The review's case: heard alone, it is compared with nothing and scores CLEAR.
  assert.equal(await after(heard(COPY)), 'not_rechecked');
  // Nor is it with an access point the baseline did not hold, or one of another name.
  assert.equal(await after(heard('00:00:5E:00:53:67'), heard(COPY)), 'not_rechecked');
  assert.equal(await after(heard(LEGIT, { ssid: 'KST-Guest' }), heard(COPY)), 'not_rechecked');
  // The two heard, minutes apart: the engine compares those heard within 30 seconds.
  assert.equal(await after(heard(LEGIT, { first_seen: '2026-12-02T10:20:00', last_seen: '2026-12-02T10:25:00' }), heard(COPY)), 'not_rechecked');
  // Heard together, with the security of one not read, or no verdict given.
  assert.equal(await after(heard(LEGIT, { encryption: 'Unknown' }), heard(COPY)), 'not_rechecked');
  assert.equal(await after(heard(LEGIT), heard(COPY, { encryption: null })), 'not_rechecked');
  assert.equal(await after(heard(LEGIT), heard(COPY, { rogue_verdict: undefined })), 'not_rechecked');
  // In one document, the network from one survey and the copy from another were never compared.
  const apart = await retestOf(baselineId, await surveyed(heard(LEGIT)), await surveyed(heard(COPY)));
  assert.equal(groupOf(apart, 'rogue_ap'), 'not_rechecked');
});

test('what a rogue verdict rested on decides what has to be read again', async () => {
  const after = async (base, ...aps) => groupOf(await retestOf(await recordFrom(await surveyed(...base)), await surveyed(...aps)), 'rogue_ap');
  // A copy of an Enterprise network with a pre-shared key: the key management has to be read.
  const psk = [heard(LEGIT), rogue([indicator('key_management_mismatch', 45)], { auth_type: 'WPA2-Personal' })];
  assert.equal(await after(psk, heard(LEGIT), heard(COPY, { auth_type: null })), 'not_rechecked');
  assert.equal(await after(psk, heard(LEGIT), heard(COPY)), 'no_longer_seen');
  // A radio just started, in a strong signal: an hour later it scores less, and is the same radio.
  const fresh = [heard(LEGIT), rogue([indicator('fresh_boot', 15), indicator('signal_outlier', 10)])];
  assert.equal(await after(fresh, heard(LEGIT), heard(COPY)), 'not_rechecked');
  // Two copies marked beside the real network: hearing the other copy is not hearing the network.
  const OTHER_COPY = '00:00:5E:00:53:68';
  const marked = (bssid) => rogue(undefined, { bssid });
  const copies = await recordFrom(await surveyed(heard(LEGIT), marked(COPY), marked(OTHER_COPY)));
  assert.deepEqual((await retestOf(copies, await surveyed(heard(COPY), heard(OTHER_COPY)))).no_longer_seen, []);
  // Every one marked: none is known to be the network, so all have to be heard again.
  const all = await recordFrom(await surveyed(marked(LEGIT), marked(COPY), marked(OTHER_COPY)));
  assert.deepEqual((await retestOf(all, await surveyed(heard(LEGIT), heard(COPY)))).no_longer_seen, []);
  assert.equal((await retestOf(all, await surveyed(heard(LEGIT), heard(COPY), heard(OTHER_COPY)))).no_longer_seen.length, 3);
});

test("an access point's security is NO LONGER SEEN only where it was read again", async () => {
  const after = async (before, now) => groupOf(await retestOf(
    await recordFrom(await surveyed(heard(LEGIT, before))), await surveyed(heard(LEGIT, now))), 'encryption');
  const wep = { encryption: 'WEP', auth_type: null, cipher: null };
  assert.equal(await after(wep, {}), 'no_longer_seen');
  for (const encryption of ['Unknown', 'UNKNOWN', '', null]) assert.equal(await after(wep, { ...wep, encryption }), 'not_rechecked', String(encryption));
  // WEP needs only the mode. TKIP and WPA3 transition rest on the ciphers and the key management.
  assert.equal(await after(wep, { auth_type: null, cipher: null }), 'no_longer_seen');
  const tkip = { cipher: 'CCMP+TKIP' };
  assert.equal(await after(tkip, {}), 'no_longer_seen');
  assert.equal(await after(tkip, { cipher: null }), 'not_rechecked');
  assert.equal(await after(tkip, { auth_type: null, cipher: null }), 'not_rechecked');
});

test('an export of several archives settles a host finding only with a sweep that met the same device', async () => {
  // The review's case: the baseline's device in one archive, with its port open or not probed, another at its address in the next.
  const baselineId = await recordFrom(await sweptArchive('SCAN-MAC-BASE', [{ ip: MOVED_FROM, mac: RDP_MAC, open_ports: [{ port: 6379 }] }]));
  const same = (n, mode) => sweptArchive(`SCAN-MAC-SAME-${n}`, [{ ip: MOVED_FROM, mac: RDP_MAC, open_ports: [{ port: 22 }] }], { mode });
  const other = await sweptArchive('SCAN-MAC-OTHER', [{ ip: MOVED_FROM, mac: OTHER_MAC, open_ports: [{ port: 22 }] }]);
  const none = await sweptArchive('SCAN-MAC-NONE', [{ ip: MOVED_FROM, open_ports: [{ port: 22 }] }]);
  const REDIS = [`${MOVED_FROM}|exposed_service|6379`];
  // QUICK met the device and never probed 6379; the DEEP sweep that did met another one.
  const mixed = await retestOf(baselineId, await same(1, 'QUICK'), other);
  assert.deepEqual(keys(mixed.not_rechecked), REDIS);
  assert.deepEqual(mixed.no_longer_seen, []);
  // Nor does a sweep that recorded no MAC address settle it, where another shows the address changed hands.
  assert.deepEqual(keys((await retestOf(baselineId, none, other)).not_rechecked), REDIS);
  // The DEEP sweep that met the device settles it, whatever else is in the export.
  assert.deepEqual(keys((await retestOf(baselineId, await same(2, 'DEEP'), other)).no_longer_seen), REDIS);
  assert.deepEqual(keys((await retestOf(baselineId, await same(3, 'QUICK'), none)).no_longer_seen), REDIS);
});

test('INSPECT run again that found nothing leaves its finding NOT RE-CHECKED while the port is open', async () => {
  // Its record cannot tell a service that passed from one that did not answer (`ports_examined` lists both).
  const inspect = findings => ({ serviceObservations: [{ target: BY_HAND, findings, ports_examined: [21, 80, 445] }] });
  const baselineId = await recordFrom(await sweptArchive('SCAN-FTP', [byHandHost()], inspect([{ code: 'ftp_anonymous', port: 21 }])));
  const again = await retestOf(baselineId, await sweptArchive('SCAN-FTP-AGAIN', [byHandHost()], inspect([])));
  assert.deepEqual(configKeys(again.not_rechecked), [FTP]);
  assert.deepEqual(configKeys(again.no_longer_seen), []);
  const closed = await retestOf(baselineId, await sweptArchive('SCAN-FTP-CLOSED', [byHandHost([80, 445])], inspect([])));
  assert.deepEqual(configKeys(closed.no_longer_seen), [FTP]);
});

/** A delta's groups by fingerprint, and what it says of the baseline. */
const wholeDelta = d => ({ ...d, ...Object.fromEntries(['still_open', ...OTHER_GROUPS].map(g => [g, d[g].map(f => f.fingerprint).sort()])) });

test("deleting a baseline's archive changes nothing in its retest", async () => {
  // A sweep with something for every rule that reads the baseline's side, stopped part-way.
  const hosts = [
    cveHost([webPort('Apache/2.4.49', APACHE), { port: 22 }], { mac: CVE_MAC }),
    smbHost(smbRead(false, true)),
    tlsHost(tlsRecord({ ...auditAll(['3DES'], [DES3]), families_not_tested: [{ family: 'RC4', reason: 'x' }] })),
    { ip: MOVED_FROM, mac: RDP_MAC, open_ports: [{ port: 3389 }] },
    byHandHost(),
  ];
  const base = await sweptArchive('SCAN-KEPT', hosts, {
    aborted: true, cveData: cveData(),
    serviceObservations: [{ target: BY_HAND, findings: [], ports_examined: [21] }],
    sweepScopes: [{ subnet: '192.0.2.0/24', scanMode: 'DEEP', aborted: true, addressesProbed: 60, addressesPlanned: 254, failedHosts: [{ ip: '192.0.2.77' }] }],
  });
  const kept = await recordFrom(base);
  const v214 = await recordV214From(base);
  const retests = [
    await sweptArchive('SCAN-KEPT-1', [
      cveHost([webPort('Apache/2.4.62'), { port: 22 }], { mac: CVE_MAC }),
      smbHost(smbRead(true, false)), tlsHost(tlsRecord(auditAll())),
      { ip: MOVED_FROM, mac: OTHER_MAC, open_ports: [{ port: 22 }] },
      byHandHost(), { ip: '192.0.2.77', open_ports: [{ port: 23 }] },
    ], { cveData: cveData(), ...BY_HAND_CHECKS }),
    await sweptArchive('SCAN-KEPT-2', [
      cveHost([webPort('Apache')], { mac: CVE_MAC }), smbHost(null), tlsHost(tlsRecord(auditAll(['RC4'], [{ name: 'RC4-SHA', bits: 128, family: 'RC4' }]))),
      { ip: MOVED_FROM, open_ports: [{ port: 22 }] },
    ], { cveData: cveData() }),
  ];
  const read = async id => [wholeDelta(await retestOf(id, retests[0])), wholeDelta(await retestOf(id, retests[1])), wholeDelta(await retestOf(id, ...retests))];
  const before = await read(kept);
  assert.deepEqual(before, await read(v214), 'the archive itself is read while it is here');
  assert.deepEqual(before[0].no_longer_seen.filter(fp => /service_cve|3389/.test(fp)), [`HOST|${CVE_HOST}|service_cve|80`]);
  assert.ok(before[0].not_rechecked.includes(`HOST|${MOVED_FROM}|exposed_service|3389`), 'another device at the address');
  assert.deepEqual(before[0].baseline_stopped, { reached: 60, planned: 254 });
  assert.ok(before[0].not_checked_then.includes('HOST|192.0.2.77|exposed_service|23'));

  await removeReport(base.id);
  assert.deepEqual(await read(kept), before);
  // Recorded by v2.1.4, it lost what the archive said: as before, except that a CVE match claims nothing.
  const [lost] = await read(v214);
  assert.ok(lost.no_longer_seen.includes(`HOST|${MOVED_FROM}|exposed_service|3389`));
  assert.ok(lost.not_rechecked.includes(`HOST|${CVE_HOST}|service_cve|80`));

  // A survey, the same.
  const survey = await surveyed(heard(LEGIT), rogue());
  const surveyId = await recordFrom(survey);
  const together = await surveyed(heard(LEGIT), heard(COPY));
  const beside = await surveyed(heard('00:00:5E:00:53:67'), heard(COPY));
  const groups = async id => [groupOf(await retestOf(id, together), 'rogue_ap'), groupOf(await retestOf(id, beside), 'rogue_ap')];
  const older = await recordV214From(survey);
  assert.deepEqual(await groups(surveyId), ['no_longer_seen', 'not_rechecked']);
  await removeReport(survey.id);
  assert.deepEqual(await groups(surveyId), ['no_longer_seen', 'not_rechecked']);
  // Nothing says what it was compared with, so any access point of the name the baseline did not mark stands for the network.
  assert.deepEqual(await groups(older), ['no_longer_seen', 'no_longer_seen']);
});

test('what a baseline kept in another version, or a shape that cannot be read, is read as nothing kept', async () => {
  const base = await sweptArchive('SCAN-ODD-KEPT', [{ ip: MOVED_FROM, mac: RDP_MAC, open_ports: [{ port: 3389 }] }]);
  const id = await recordFrom(base);
  await removeReport(base.id);
  const retest = await sweptArchive('SCAN-ODD-RETEST', [{ ip: MOVED_FROM, mac: OTHER_MAC, open_ports: [{ port: 22 }] }]);
  const [{ notes }] = await raw().select('SELECT notes FROM assessment_baselines WHERE id = $1', [id]);
  const good = JSON.parse(notes);
  const withKept = async kept => {
    await raw().execute('UPDATE assessment_baselines SET notes = $1 WHERE id = $2', [JSON.stringify({ ...good, kept }), id]);
    const d = await retestOf(id, retest);
    assert.deepEqual(d.baseline_source, good.source, 'the source is read whatever is beside it');
    return d.no_longer_seen.length ? 'as an older baseline' : 'kept';
  };
  assert.equal(await withKept(good.kept), 'kept');
  for (const odd of [undefined, null, 'text', [], { ...good.kept, v: 2 }, { v: 1 }, { v: 1, checks: 'x' }, { v: 1, checks: { hosts: [], unprobed: [], cve: [] } }]) {
    assert.equal(await withKept(odd), 'as an older baseline', JSON.stringify(odd));
  }
  // One host's record of the wrong shape: that host is not known, which claims nothing.
  assert.equal(await withKept({ v: 1, checks: { hosts: { [MOVED_FROM]: 5 }, unprobed: [], cve: [] } }), 'kept');
  assert.equal(await withKept({ v: 1, checks: { hosts: { [MOVED_FROM]: { t: 'x', m: [5, RDP_MAC], f: [1], c: [[80, 'x']] } }, unprobed: [null], cve: ['x'] } }), 'kept');
});

test('what a baseline keeps is bounded, and a host it left out is NOT RE-CHECKED rather than taken as the same device', () => {
  const hosts = Array.from({ length: 1000 }, (_, i) => ({ ip: `198.51.${100 + (i >> 8)}.${i & 255}`, mac: CVE_MAC, open_ports: [{ port: 22 }, { port: 80 }] }));
  const checks = archiveChecks({ hosts });
  const LAST = hosts[999].ip;
  const packed = packChecks(checks, new Set([LAST]), 4000);
  assert.ok(JSON.stringify(packed.hosts).length <= 4100, `${JSON.stringify(packed.hosts).length} characters`);
  assert.equal(packed.truncated, true);
  // The host with a finding is kept, and it alone with its MAC address.
  assert.deepEqual(packed.hosts[LAST].m, [CVE_MAC]);
  assert.equal(Object.values(packed.hosts).filter(h => h.m).length, 1);
  assert.equal(unpackChecks(JSON.parse(JSON.stringify(packed))).truncated, true);
  // A whole /22 of ordinary hosts fits.
  assert.equal(packChecks(checks, new Set(hosts.map(h => h.ip))).truncated, undefined);
});

test('a finding on a host left out of what a baseline kept is NOT RE-CHECKED', async () => {
  const base = await sweptArchive('SCAN-LEFT-OUT', [{ ip: MOVED_FROM, mac: RDP_MAC, open_ports: [{ port: 3389 }] }]);
  const id = await recordFrom(base);
  await removeReport(base.id);
  const [{ notes }] = await raw().select('SELECT notes FROM assessment_baselines WHERE id = $1', [id]);
  const written = JSON.parse(notes);
  written.kept.checks = { ...written.kept.checks, hosts: {}, truncated: true };
  await raw().execute('UPDATE assessment_baselines SET notes = $1 WHERE id = $2', [JSON.stringify(written), id]);
  const delta = await retestOf(id, await sweptArchive('SCAN-LEFT-OUT-2', [{ ip: MOVED_FROM, mac: OTHER_MAC, open_ports: [{ port: 22 }] }]));
  assert.deepEqual(keys(delta.not_rechecked), [`${MOVED_FROM}|exposed_service|3389`]);
});

// ── And the same asked of the baseline (review of the v2.1.5 candidate) ─────
//
// A CVE only the retest matched was NEWLY FOUND on a server nothing had changed
// on: the baseline had read no version there, or its CVE data did not hold it.

/**
 * Which group a retest's CVE findings are in, against a baseline from this
 * archive read each way it can be: from what the baseline kept, the same with
 * the archive deleted, and from the archive for a baseline of v2.1.4.
 */
async function eachWayRead(base, retest, groups = cveGroups) {
  const [kept, v214] = [await recordFrom(base), await recordV214From(base)];
  const whole = async id => wholeDelta(await retestOf(id, retest));
  const before = await whole(kept);
  assert.deepEqual(await whole(v214), before, 'the archive itself says the same');
  await removeReport(base.id);
  assert.deepEqual(await whole(kept), before, 'and so does the baseline without it');
  return groups(await retestOf(kept, retest));
}

test('a CVE the baseline lacks is NEWLY FOUND only where the baseline read another version there', async () => {
  const VULNERABLE = [webPort('Apache/2.4.49', APACHE)];
  const since = async (ports, over) => eachWayRead(await cveSweep(ports, over), await cveSweep(VULNERABLE));
  const isNew = ['newly_found:80'];
  const unread = ['not_checked_then:80'];
  // Really new: another version then, or another product, read against data that covers this one.
  assert.deepEqual(await since([webPort('Apache/2.4.48')]), isNew);
  assert.deepEqual(await since([webPort('nginx/1.28.0')]), isNew);
  assert.deepEqual(await since([webPort('Apache/2.4.48')], { mode: 'QUICK' }), isNew);
  assert.deepEqual(await since([webPort('Apache/2.4.48')], { data: cveData('2026-12-20T00:00:00Z', 4990) }), isNew);
  // The port was closed, so the service itself is new, whatever the data.
  assert.deepEqual(await since([{ port: 22 }]), isNew);
  assert.deepEqual(await since([{ port: 22 }], { data: null }), isNew);

  // The review's cases: no version read there, or the same server against older data.
  assert.deepEqual(await since([webPort('Apache')]), unread);
  assert.deepEqual(await since([webPort(null)]), unread);
  assert.deepEqual(await since([webPort('Apache/2.4')]), unread);
  assert.deepEqual(await since([webPort('Apache/2.4.49')], { data: cveData('2026-11-01T00:00:00Z') }), unread);
  // The same version, so nothing was introduced since.
  assert.deepEqual(await since([webPort('Apache/2.4.49')]), unread);
  // Another version, against data that need not have held this CVE: older, another kind, or not recorded.
  for (const data of [cveData('2026-11-01T00:00:00Z'), cveData('2026-12-20T00:00:00Z', 60), null]) {
    assert.deepEqual(await since([webPort('Apache/2.4.48')], { data }), unread);
  }
  // A host the baseline did not see at all.
  const elsewhere = await sweptArchive('SCAN-ELSEWHERE', [{ ip: '192.0.2.61', open_ports: [{ port: 80 }] }], { cveData: cveData() });
  assert.deepEqual(await eachWayRead(elsewhere, await cveSweep(VULNERABLE)), isNew);
});

test('a baseline from a host report says what it read, though it names no sweep', async () => {
  const from = async server => {
    const node = nodeReport(cveHost([webPort(server)]), '192.0.2.0/24', Date.UTC(2026, 11, 2, 3, ++sweepNo), cveData());
    await saveReport(node);
    return cveGroups(await retestOf(await recordFrom(node), await cveSweep([webPort('Apache/2.4.49', APACHE)])));
  };
  assert.deepEqual(await from('Apache'), ['not_checked_then:80']);
  assert.deepEqual(await from('Apache/2.4.48'), ['newly_found:80']);
});

test('an advisory inferred from the Windows version is NEWLY FOUND only where the baseline read that version', async () => {
  const inferred = id => [cve(id, { inferred: true, inferred_from: 'Windows 6.1 build 7601' })];
  const smb = os_version => ({ host: { smb: { ...smbRead(true, false), os_version } } });
  const ports = [{ port: 445 }, { port: 3389 }];
  const retest = () => cveSweep([{ port: 445, cves: inferred('CVE-2017-0144') }, { port: 3389, cves: inferred('CVE-2019-0708') }],
    smb('Windows 6.1 build 7601'));
  const both = group => [`${group}:3389:inferred`, `${group}:445:inferred`];
  assert.deepEqual(await eachWayRead(await cveSweep(ports, smb('Windows 10.0 build 20348')), await retest()), both('newly_found'));
  for (const unread of [undefined, smb(null), smb('Windows 6.1 build 0')]) {
    assert.deepEqual(await eachWayRead(await cveSweep(ports, unread), await retest()), both('not_checked_then'));
  }
  // It rests on no CVE data, so older data at the baseline changes nothing.
  const older = await cveSweep(ports, { ...smb('Windows 10.0 build 20348'), data: cveData('2026-11-01T00:00:00Z') });
  assert.deepEqual(await eachWayRead(older, await retest()), both('newly_found'));
});

test('an OpenSSL advisory that only moved to another port is not NEWLY FOUND there', async () => {
  const old = 'Apache/2.4.62 OpenSSL/1.0.1e';
  const filedOn = port => ({ port, cves: [cve('CVE-2014-0160', { matched_product: 'OpenSSL 1.0.1e', matched_on_port: 80 })] });
  const retest = await cveSweep([webPort(old), { port: 443 }, filedOn(8443)]);
  assert.deepEqual(await eachWayRead(await cveSweep([webPort(old), filedOn(443), { port: 8443 }]), retest),
    ['not_checked_then:8443', 'not_rechecked:443']);
  assert.deepEqual(await eachWayRead(await cveSweep([webPort('Apache/2.4.62 OpenSSL/3.0.15'), { port: 443 }, { port: 8443 }]), retest),
    ['newly_found:8443'], 'the library really is another version now');
});

test('a baseline that kept less than this, or nothing, reads a new CVE from what it has', async () => {
  const VULNERABLE = await cveSweep([webPort('Apache/2.4.49', APACHE)]);
  const base = await cveSweep([webPort('Apache/2.4.48')]);
  const id = await recordFrom(base);
  await removeReport(base.id);
  const [{ notes }] = await raw().select('SELECT notes FROM assessment_baselines WHERE id = $1', [id]);
  const withHost = async change => {
    const written = JSON.parse(notes);
    change(written.kept.checks.hosts[CVE_HOST]);
    await raw().execute('UPDATE assessment_baselines SET notes = $1 WHERE id = $2', [JSON.stringify(written), id]);
    return cveGroups(await retestOf(id, VULNERABLE));
  };
  assert.deepEqual(await withHost(() => {}), ['newly_found:80']);
  // The port open and no version beside it, or versions in a shape that cannot be read.
  assert.deepEqual(await withHost(h => { delete h.v; }), ['not_checked_then:80']);
  for (const v of ['x', [5], [[80]], [[80, 1, 'Apache']], [[80, 1, 7, 8]], [['x', 1, 'Apache', '2.4.48']]]) {
    assert.deepEqual(await withHost(h => { h.v = v; }), ['not_checked_then:80'], JSON.stringify(v));
  }
  // Nothing kept and no archive: nothing says the port was open, and it is NEWLY FOUND as before.
  await raw().execute('UPDATE assessment_baselines SET notes = NULL WHERE id = $1', [id]);
  assert.deepEqual(cveGroups(await retestOf(id, VULNERABLE)), ['newly_found:80']);
});

test('a baseline too large to keep whole claims nothing new on a host it left out, its archive deleted or not', async () => {
  // The review's case: a TLS finding was NOT CHECKED IN THE BASELINE, and NEWLY FOUND once the archive was deleted.
  const ip = i => `198.51.${i >> 8}.${i & 255}`;
  const LAST = ip(2999);
  const ports = [webPort('Apache/2.4.62'), { port: 443 }, { port: 22, service_name: 'OpenSSH', service_version: '9.8p1' }];
  const hosts = Array.from({ length: 3000 }, (_, i) => ({ ip: ip(i), open_ports: ports }));
  const base = await sweptArchive('SCAN-LARGE', hosts, { mode: 'QUICK', cveData: cveData() });
  const id = await recordFrom(base);
  const [{ notes }] = await raw().select('SELECT notes FROM assessment_baselines WHERE id = $1', [id]);
  const kept = JSON.parse(notes).kept.checks;
  assert.equal(kept.truncated, true);
  assert.ok(!kept.hosts[LAST] && kept.hosts[ip(0)]);
  assert.ok(JSON.stringify(kept.hosts).length <= 256 * 1024 + 100);

  const telnet = { port: 23 };
  const retest = await sweptArchive('SCAN-LARGE-RETEST', [
    { ip: LAST, open_ports: [...ports, telnet], ssl_cert: { port: 443, expired: true } },
    { ip: ip(0), open_ports: [...ports, telnet], ssl_cert: { port: 443, expired: true } },
  ], { cveData: cveData() });
  const read = async () => wholeDelta(await retestOf(id, retest));
  const before = await read();
  const on = (group, host) => before[group].filter(fp => fp.includes(`|${host}|`)).map(fp => fp.split('|').slice(2).join('|'));
  assert.deepEqual(on('newly_found', LAST), []);
  assert.ok(on('not_checked_then', LAST).includes('exposed_service|23'));
  assert.ok(on('not_checked_then', LAST).includes('service_config|443:tls_certificate_expired'));
  // On a host it kept, a port that was closed is new, and the TLS it did not inspect is not.
  assert.ok(on('newly_found', ip(0)).includes('exposed_service|23'));
  assert.ok(on('not_checked_then', ip(0)).includes('service_config|443:tls_certificate_expired'));
  await removeReport(base.id);
  assert.deepEqual(await read(), before);
});

test('the delta carries the CVE data of each side', async () => {
  const id = await recordFrom(await cveSweep([webPort('Apache')]));
  const delta = await retestOf(id, await cveSweep([webPort('Apache')], { data: cveData('2026-12-20T00:00:00Z', 5100) }), await cveSweep([webPort('Apache')], { data: null }));
  assert.deepEqual(delta.baseline_cve_data, [{ at: Date.UTC(2026, 11, 1), entries: 5000 }]);
  assert.deepEqual(delta.retest_cve_data, [{ at: Date.UTC(2026, 11, 20), entries: 5100 }, { at: null, entries: null }]);
  const survey = await retestOf(await recordFrom(await surveyed(heard(LEGIT))), await surveyed(heard(LEGIT)));
  assert.deepEqual([survey.baseline_cve_data, survey.retest_cve_data], [[], []]);
});

/** Which group a retest's findings of one category are in, by BSSID, however the baseline is read. */
const apGroup = category => delta => ['still_open', ...OTHER_GROUPS].flatMap(group =>
  delta[group].filter(f => f.category === category).map(f => `${group}:${f.subject_id}`)).sort();

test('an access point finding is NOT CHECKED IN THE BASELINE where the survey heard it without reading that', async () => {
  const since = async (before, now, category = 'encryption') =>
    eachWayRead(await surveyed(...before), await surveyed(...now), apGroup(category));
  const tkip = [heard(LEGIT, { cipher: 'CCMP+TKIP' })];
  const isNew = [`newly_found:${LEGIT}`];
  const unread = [`not_checked_then:${LEGIT}`];
  assert.deepEqual(await since([heard(LEGIT)], tkip), isNew);
  // The review's case: a cipher the baseline did not read. Nor its key management, or its mode.
  assert.deepEqual(await since([heard(LEGIT, { cipher: null })], tkip), unread);
  assert.deepEqual(await since([heard(LEGIT, { auth_type: null })], tkip), unread);
  assert.deepEqual(await since([heard(LEGIT, { encryption: 'Unknown' })], tkip), unread);
  // WEP needs only the mode, which was read.
  const wep = [heard(LEGIT, { encryption: 'WEP', auth_type: null, cipher: null })];
  assert.deepEqual(await since([heard(LEGIT, { auth_type: null, cipher: null })], wep), isNew);
  assert.deepEqual(await since([heard(LEGIT, { encryption: null })], wep), unread);
  // Never heard: the baseline cannot say, and the section's key does.
  assert.deepEqual(await since([heard(LEGIT_2)], tkip), isNew);

  const wps = [heard(LEGIT, { wps_enabled: true, wps_scanned_at: '2026-12-02T10:01:00' })];
  assert.deepEqual(await since([heard(LEGIT, { wps_enabled: false, wps_scanned_at: '2026-12-02T10:01:00' })], wps, 'wps'), isNew);
  assert.deepEqual(await since([heard(LEGIT)], wps, 'wps'), unread);
});

test('a rogue access point is NEWLY FOUND unless the baseline heard it without the network it copies', async () => {
  // A name is compared as the scorer reads it: a control character shows as nothing, a tab or a Braille blank as a space.
  assert.deepEqual(
    apReads({ accessPoints: ['KESTREL\u0001', 'KESTREL\u007F', 'PORT\tKESTREL', 'PORT\u2800KESTREL'].map((ssid, i) => ({ bssid: `AA:0${i}`, ssid })) }).map(ap => ap.name),
    ['KESTREL', 'KESTREL', 'PORT KESTREL', 'PORT KESTREL'],
  );
  const since = async (before, ...now) =>
    eachWayRead(await surveyed(...before), await surveyed(...(now.length ? now : [heard(LEGIT), rogue()])), apGroup('rogue_ap'));
  const isNew = [`newly_found:${COPY}`];
  const unread = [`not_checked_then:${COPY}`];
  assert.deepEqual(await since([heard(LEGIT), heard(COPY)]), isNew, 'compared then, and clear');
  assert.deepEqual(await since([heard(LEGIT)]), isNew, 'not heard then');
  // The review's case.
  assert.deepEqual(await since([heard(COPY)]), unread);
  assert.deepEqual(await since([heard(LEGIT, { first_seen: '2026-12-02T10:20:00', last_seen: '2026-12-02T10:25:00' }), heard(COPY)]), unread);
  assert.deepEqual(await since([heard(LEGIT), heard(COPY, { encryption: null })]), unread);
  assert.deepEqual(await since([heard(LEGIT), heard(COPY, { rogue_verdict: undefined })]), unread);
  assert.deepEqual(await since([heard(LEGIT, { encryption: 'Unknown' }), heard(COPY)]), unread);
  // Heard alone under a name of its own then: taking the network's name since is new.
  assert.deepEqual(await since([heard(LEGIT), heard(COPY, { ssid: 'KST-Cafe' })]), isNew);
  // A verdict that rests on the key management, which was not read then.
  const psk = rogue([indicator('key_management_mismatch', 45)], { auth_type: 'WPA2-Personal' });
  assert.deepEqual(await since([heard(LEGIT), heard(COPY, { auth_type: null })], heard(LEGIT), psk), unread);
  assert.deepEqual(await since([heard(LEGIT), heard(COPY)], heard(LEGIT), psk), isNew);
});

test('what a baseline keeps of a survey names no network, is bounded, and claims nothing past the bound', async () => {
  const base = await surveyed(heard(LEGIT), heard(COPY, { ssid: 'KST-Cafe' }));
  const id = await recordFrom(base);
  await removeReport(base.id);
  const [{ notes }] = await raw().select('SELECT notes FROM assessment_baselines WHERE id = $1', [id]);
  assert.doesNotMatch(notes, /KST/);
  const gaps = new Map(Array.from({ length: 50 }, (_, i) => [`00:00:5E:00:53:${i.toString(16).padStart(2, '0').toUpperCase()}`, 'ckw']));
  const packed = packGaps(gaps, 500);
  assert.equal(packed.more, true);
  assert.ok(JSON.stringify(packed.aps).length <= 502);
  assert.equal(packGaps(gaps).more, undefined);

  const written = JSON.parse(notes);
  written.kept.unread = { aps: {}, more: true };
  await raw().execute('UPDATE assessment_baselines SET notes = $1 WHERE id = $2', [JSON.stringify(written), id]);
  const tkip = await surveyed(heard(LEGIT, { cipher: 'CCMP+TKIP' }));
  assert.deepEqual(apGroup('encryption')(await retestOf(id, tkip)), [`not_checked_then:${LEGIT}`]);
  // Kept before this was, or not readable: as before.
  for (const unread of [undefined, 'x', { aps: 5 }, { aps: { [LEGIT]: 7 } }]) {
    await raw().execute('UPDATE assessment_baselines SET notes = $1 WHERE id = $2',
      [JSON.stringify({ ...written, kept: { ...written.kept, unread } }), id]);
    assert.deepEqual(apGroup('encryption')(await retestOf(id, tkip)), [`newly_found:${LEGIT}`], JSON.stringify(unread));
  }
});

test("a baseline survey's Wi-Fi outages are told, its archive deleted or not", async () => {
  const outage = seconds => ({ from: '2026-12-02 10:01:00', to: '2026-12-02 10:21:00', seconds, metres: 900, reason: 'x', toEnd: false });
  const told = async coverage => {
    const report = await surveyed(heard(LEGIT));
    report.rawData.coverage = coverage;
    await saveReport({ ...report, id: `${report.id}-C` });
    const id = await recordFrom({ ...report, id: `${report.id}-C` });
    const now = await surveyed(heard(LEGIT));
    const before = (await retestOf(id, now)).baseline_wifi_outages;
    await removeReport(`${report.id}-C`);
    assert.deepEqual((await retestOf(id, now)).baseline_wifi_outages, before);
    return before;
  };
  const spans = wifi => ({ unrecorded_spans: JSON.stringify([{ from: '2026-12-02 10:30:00', to: '2026-12-02 10:40:00', seconds: 600, reason: 'x' }, { wifi }]) });
  assert.deepEqual(await told(spans({ logged: true, outages: [outage(1200), outage(300)] })), { count: 2, seconds: 1500 });
  // A stretch in which nobody could tell whether the radio scanned is not one in which it did not.
  const quiet = seconds => ({ ...outage(seconds), unsure: true });
  assert.deepEqual(await told(spans({ logged: true, outages: [outage(1200), quiet(90)] })), { count: 1, seconds: 1200, unsure: 90 });
  assert.deepEqual(await told(spans({ logged: true, outages: [quiet(90), quiet(60)] })), { count: 0, seconds: 0, unsure: 150 });
  // None, none logged, and a coverage record this cannot read.
  assert.equal(await told(spans({ logged: true, outages: [] })), null);
  assert.equal(await told(spans({ outages: [{ seconds: 'x' }, null, outage(-5)] })), null);
  for (const coverage of [undefined, null, 'x', {}, { unrecorded_spans: null }, { unrecorded_spans: '{' }, { unrecorded_spans: '[null, 5]' }, { unrecorded_spans: '{"wifi": 1}' }]) {
    assert.equal(await told(coverage), null, JSON.stringify(coverage));
  }
});

test('EXPORT NODE REPORT records the CVE data in use, so a baseline from one can show a CVE match gone', async () => {
  const AT = Date.UTC(2026, 11, 2, 2);
  const node = nodeReport(cveHost([webPort('Apache/2.4.49', APACHE)]), '192.0.2.0/24', AT, { ...cveData(), age_days: 1 });
  assert.equal(node.rawData.cveData.generated_at, '2026-12-01T00:00:00Z');
  assert.equal('cveData' in nodeReport(cveHost([]), '192.0.2.0/24', AT).rawData, false);
  await saveReport(node);
  assert.deepEqual(cveGroups(await retestOf(await recordFrom(node), await cveSweep([webPort('Apache/2.4.62')]))), ['no_longer_seen:80']);
});

test('a baseline recorded before its findings were kept says so rather than comparing', async () => {
  await raw().execute(
    "INSERT INTO assessment_baselines (label, finding_count) VALUES ('old', 4)");
  const [{ id }] = await raw().select('SELECT MAX(id) id FROM assessment_baselines');
  const delta = await compareToBaseline(id, { findings: [apFinding('AA:01')], observedSubjects: ['AA:01'] });
  assert.equal(delta.baseline_unrecorded, true);
  assert.deepEqual(delta.newly_found, [], 'no comparison, so nothing is called new');
});

test('comparing against a baseline that does not exist is an error, not an empty delta', async () => {
  await assert.rejects(() => compareToBaseline(9999, { findings: [], observedSubjects: [] }), /not found/);
});

test('findings can be filtered to one mission', async () => {
  const a = await createMission('A');
  const b = await createMission('B');
  await upsertFindings([finding({ fingerprint: 'a1' })], { mission_id: a });
  await upsertFindings([finding({ fingerprint: 'b1' })], { mission_id: b });
  const rows = await getFindings({ mission_id: a });
  assert.deepEqual(rows.map(r => r.fingerprint), ['a1']);
});

test('a simulated finding cannot be made to look real, but a real one wins', async () => {
  await upsertFindings([finding({ is_simulated: true })], {});
  let [row] = await getFindings({});
  assert.equal(row.is_simulated, 1);
  await upsertFindings([finding({ is_simulated: false })], {});
  [row] = await getFindings({});
  assert.equal(row.is_simulated, 0);
  await upsertFindings([finding({ is_simulated: true })], {});
  [row] = await getFindings({});
  assert.equal(row.is_simulated, 0, 'a simulated sighting must not re-flag a real finding');
});

// ── Intrusion sweeps ────────────────────────────────────────────────────────

const host = (over = {}) => ({
  ip: '10.0.0.5',
  hostname: 'srv1',
  os: 'Windows Server 2019',
  mac: 'AA:BB:CC:DD:EE:01',
  vendor: 'Dell',
  isGateway: false,
  open_ports: [{ port: 445, service: 'SMB', banner: 'Windows' }],
  ...over,
});

test('every database module reads the same database', async () => {
  // `intrusionDB` and `benchmarkDB` each opened their own connection with the
  // database name written out as a literal. A `DB_NAME` change would have left
  // them reading a different file, and the symptom would have been history that
  // had simply vanished — so this pins that a row written through one module is
  // visible through another.
  await createSession('s-shared', '10.0.0.0/24', 'NORMAL');
  const [row] = await raw().select('SELECT id FROM scan_sessions WHERE id = $1', ['s-shared']);
  assert.equal(row.id, 's-shared');
  const sessions = await getSessions();
  assert.equal(sessions.length, 1);
});

test('a sweep records whether it came from the simulator', async () => {
  await createSession('s-real', '10.0.0.0/24', 'NORMAL', false);
  await createSession('s-sim', '10.0.0.0/24', 'NORMAL', true);
  const rows = await raw().select('SELECT id, is_simulated FROM scan_sessions ORDER BY id');
  // This was the one provenance flag in migration 008 with no writer, so every
  // sweep recorded as field data.
  assert.deepEqual(rows.map(r => [r.id, r.is_simulated]), [['s-real', 0], ['s-sim', 1]]);
});

test('a sweep records the ports its mode probed', async () => {
  // COMPARE read them from the running version's lists, so a DEEP sweep from
  // before port 3000 was added and one from after were compared on 3000.
  await createSession('s-deep', '10.0.0.0/24', 'DEEP');
  await createSession('s-quick', '10.0.0.0/24', 'QUICK');
  await createSession('s-other', '10.0.0.0/24', 'NORMAL');
  await raw().execute("INSERT INTO scan_sessions (id, subnet, scan_mode) VALUES ('s-old', '10.0.0.0/24', 'DEEP')");
  const rows = Object.fromEntries((await getSessions()).map(s => [s.id, s.probed_ports]));
  const deep = JSON.parse(rows['s-deep']);
  assert.ok(deep.tcp.includes(3000) && deep.tcp.includes(27017), deep.tcp);
  assert.equal(deep.tcp.length, 37);
  assert.deepEqual(deep.udp, [53, 123, 137, 161, 500, 1900, 5353]);
  assert.deepEqual(JSON.parse(rows['s-quick']), { tcp: [21, 22, 23, 80, 139, 443, 445, 3389, 8080], udp: [] });
  assert.equal(rows['s-other'], null, 'a mode this version does not run records nothing');
  assert.equal(rows['s-old'], null, 'a row from before the column records nothing');
});

test('a host and its ports are stored together', async () => {
  await createSession('s1', '10.0.0.0/24', 'DEEP');
  const id = await saveHost('s1', host({
    open_ports: [
      { port: 445, service: 'SMB' },
      { port: 3389, service: 'RDP', banner: 'Terminal Services' },
    ],
  }));
  assert.ok(id > 0, 'the host id is what the ports hang off');
  const hosts = await getSessionHosts('s1');
  assert.equal(hosts.length, 1);
  assert.deepEqual(hosts[0].ports.map(p => p.port).sort((a, b) => a - b), [445, 3389]);
  assert.equal(hosts[0].ports.find(p => p.port === 445).banner, null);
});

test('the machine that ran the sweep is remembered as such in the history', async () => {
  // The live sweep labelled it THIS MACHINE and the history did not, so a past
  // sweep showed the auditor's laptop as a host on the network under audit.
  await createSession('s1', '10.0.0.0/24', 'DEEP');
  await saveHost('s1', host({ ip: '10.0.0.5', isSelf: true }));
  await saveHost('s1', host({ ip: '10.0.0.9' }));
  const hosts = await getSessionHosts('s1');
  assert.deepEqual(hosts.map(h => [h.ip, h.is_self]), [['10.0.0.5', 1], ['10.0.0.9', 0]]);
  // A row saved before the column existed is unknown, not "another host".
  await raw().execute("INSERT INTO intrusion_hosts (session_id, ip, hostname, os, is_gateway) VALUES ('s1', '10.0.0.7', '', '', 0)");
  const [old] = await raw().select("SELECT is_self FROM intrusion_hosts WHERE ip = '10.0.0.7'");
  assert.equal(old.is_self, null);
});

test('the superseded risk columns are unwritten, and risk_score reads as a confident zero', async () => {
  /*
    migration 009 declares risk_score / risk_level / last_status on
    intrusion_hosts. They are deliberately unwritten: `findings` holds the
    assessment, and a second risk number for the same host is exactly the
    problem the single rule set was written to end.

    Recorded here because "unwritten" does not look the same in all three.
    `risk_score` is `INTEGER NOT NULL DEFAULT 0`, so it comes back as 0 — the
    same shape as `wps_enabled NOT NULL DEFAULT 0`, which gave every access
    point a "no WPS" nobody had measured. Nothing reads this column today; if
    something starts to, this test is where it will learn that the 0 is a
    column default and not an assessment.
  */
  await createSession('s1', '10.0.0.0/24', 'NORMAL');
  await saveHost('s1', host());
  const [row] = await raw().select('SELECT risk_score, risk_level, last_status FROM intrusion_hosts');
  assert.equal(row.risk_score, 0, 'a default, not a measurement');
  assert.equal(row.risk_level, null);
  assert.equal(row.last_status, null);
});

test('a completed sweep records its host count and completion time', async () => {
  await createSession('s1', '10.0.0.0/24', 'NORMAL');
  await completeSession('s1', 6);
  const [row] = await raw().select('SELECT host_count, completed_at FROM scan_sessions WHERE id = $1', ['s1']);
  assert.equal(row.host_count, 6);
  assert.ok(row.completed_at);
});

test('a sweep that found nothing records zero, not an absent count', async () => {
  // Zero hosts on a subnet is a real result and the most reassuring one a
  // report can carry. It must not be stored the same way as "not recorded".
  await createSession('s1', '10.0.0.0/24', 'NORMAL');
  await completeSession('s1', 0);
  const [row] = await raw().select('SELECT host_count FROM scan_sessions WHERE id = $1', ['s1']);
  assert.equal(row.host_count, 0);
});

test('how a sweep ended is kept beside its ports, and the ports read back unchanged', async () => {
  const end = { stopped: true, finished: ['10.1.0.0/24'], unfinished: ['10.0.0.0/24'] };
  await createSession('s-deep', '10.0.0.0/24', 'DEEP');
  await createSession('s-plain', '10.0.0.0/24', 'DEEP');
  await createSession('s-noports', '10.0.0.0/24', 'NORMAL');
  await createSession('s-broken', '10.0.0.0/24', 'DEEP');
  await raw().execute("UPDATE scan_sessions SET probed_ports = '{not json' WHERE id = 's-broken'");
  for (const id of ['s-deep', 's-noports', 's-broken']) await completeSession(id, 3, end);
  await completeSession('s-plain', 3);

  const rows = Object.fromEntries((await getSessions()).map(s => [s.id, s]));
  assert.deepEqual(recordedEnd(rows['s-deep']), end);
  assert.deepEqual(recordedEnd(rows['s-noports']), end);
  assert.deepEqual(recordedEnd(rows['s-broken']), end);
  assert.equal(recordedEnd(rows['s-plain']), null);
  // The retest reads the ports through this, and must read them as it did.
  assert.deepEqual(portsProbedBy(rows['s-deep']), portsProbedBy(rows['s-plain']));
  assert.equal(portsProbedBy(rows['s-noports']), null);
  for (const probed_ports of ['{"end": 5}', '{"end": {"stopped": "yes"}}', '[]', 'null', '{']) {
    assert.equal(recordedEnd({ probed_ports }), null, probed_ports);
  }
});

test('how an older sweep ended is read from its archive, when one tells', async () => {
  /*
    A row from before v2.1.5 has an end time and nothing about how it ended. An
    archive of it may say; where none does, nothing is claimed.
  */
  const NET = '10.0.0.0/24';
  const sweep = (id, rawData, over = {}) => saveReport({
    id, type: 'INTRUSION', targetName: NET, timestamp: 1, summary: {}, rawData, ...over,
  });
  for (const id of ['stopped', 'finished', 'silent', 'none', 'imported']) {
    await createSession(id, NET, 'QUICK');
    await completeSession(id, 1);
  }
  await createSession('open', NET, 'QUICK');
  await sweep('A1', { sessionId: 'stopped', aborted: true, sweepScopes: [
    { subnet: NET, aborted: true }, { subnet: '10.1.0.0/24', finished: true }] });
  // Saved again, by a version that did not record it: the one that tells wins.
  await sweep('A2', { sessionId: 'stopped', sweepScopes: [{ subnet: NET, finished: true }] });
  await sweep('A3', { sessionId: 'finished', sweepScopes: [{ subnet: NET, finished: true }] });
  await sweep('A4', { sessionId: 'silent', sweepScopes: [{ subnet: NET, addressesProbed: 40 }] });
  await sweep('A5', { sessionId: 'imported', aborted: true });
  await markImported('A5');
  await raw().execute(`INSERT INTO intel_reports (id, type, target_name, timestamp, raw_data)
                       VALUES ('BAD', 'INTRUSION', 'x', 1, '{"sessionId": "none"')`);

  const ends = Object.fromEntries((await getSessions()).map(s => [s.id, sweepEnd(s)]));
  assert.deepEqual(ends.stopped, { stopped: true, finished: ['10.1.0.0/24'], unfinished: [NET] });
  assert.deepEqual(ends.finished, { stopped: false, finished: [NET], unfinished: [] });
  assert.equal(ends.silent, null);
  assert.equal(ends.none, null);
  assert.equal(ends.imported, null, 'another computer\'s archive says nothing about this one\'s sweep');
  assert.equal(ends.open, null);
});

test('a sweep that never completed has no completion time', async () => {
  await createSession('s1', '10.0.0.0/24', 'NORMAL');
  const [row] = await raw().select('SELECT completed_at FROM scan_sessions WHERE id = $1', ['s1']);
  assert.equal(row.completed_at, null, 'an abandoned sweep must not read as a finished one');
});

test('a sweep does not read back another sweep’s hosts', async () => {
  await createSession('a', '10.0.0.0/24', 'NORMAL');
  await createSession('b', '10.1.0.0/24', 'NORMAL');
  await saveHost('a', host({ ip: '10.0.0.5' }));
  await saveHost('b', host({ ip: '10.1.0.5', mac: 'AA:BB:CC:DD:EE:02' }));
  const hosts = await getSessionHosts('a');
  assert.deepEqual(hosts.map(h => h.ip), ['10.0.0.5']);
});

// ── Device history ──────────────────────────────────────────────────────────

test('a MAC is matched regardless of case and separator', async () => {
  // The ARP table and the scanner do not agree on either, so an exact match
  // would report a known device as new.
  await createSession('s1', '10.0.0.0/24', 'NORMAL');
  await saveHost('s1', host({ mac: 'aa-bb-cc-dd-ee-01' }));
  const history = await getDeviceHistory('AA:BB:CC:DD:EE:01');
  assert.equal(history.length, 1);
  assert.equal(history[0].ip, '10.0.0.5');
});

test('device history answers "has it moved?" with distinct addresses', async () => {
  await createSession('s1', '10.0.0.0/24', 'NORMAL');
  await createSession('s2', '10.0.0.0/24', 'NORMAL');
  await saveHost('s1', host({ ip: '10.0.0.5' }));
  await saveHost('s2', host({ ip: '10.0.0.9' }));
  await saveHost('s2', host({ ip: '10.0.0.9' }));
  const changes = await getDeviceAddressChanges('AA:BB:CC:DD:EE:01');
  const byIp = Object.fromEntries(changes.map(c => [c.ip, c.sightings]));
  assert.deepEqual(byIp, { '10.0.0.5': 1, '10.0.0.9': 2 });
});

test('a MAC nobody has seen has no history rather than an error', async () => {
  assert.deepEqual(await getDeviceHistory('FF:FF:FF:FF:FF:FF'), []);
  assert.deepEqual(await getDeviceAddressChanges('FF:FF:FF:FF:FF:FF'), []);
});

// ── Deleting a sweep ────────────────────────────────────────────────────────

test('deleting a sweep leaves nothing of it behind', async () => {
  await createSession('s1', '10.0.0.0/24', 'NORMAL');
  const hostId = await saveHost('s1', host());
  await upsertFindings([finding({ fingerprint: 'sweep-finding' })], { session_id: 's1' });
  await createBaseline('before', { session_id: 's1', findings: [finding({ fingerprint: 'sweep-finding' })] });

  await deleteSession('s1');

  for (const [table, column] of [['intrusion_hosts', 'session_id'],
                                 ['findings', 'session_id'],
                                 ['assessment_baselines', 'session_id'],
                                 ['scan_sessions', 'id']]) {
    const [row] = await raw().select(`SELECT count(*) n FROM ${table} WHERE ${column} = $1`, ['s1']);
    assert.equal(row.n, 0, `${table} still holds rows for the deleted sweep`);
  }
  const [ports] = await raw().select('SELECT count(*) n FROM intrusion_ports WHERE host_id = $1', [hostId]);
  assert.equal(ports.n, 0);
});

test('deleting every sweep does not delete a wardriving mission’s findings', async () => {
  // `findings` is shared between the two modules. A finding with a mission_id
  // and no session belongs to a survey, and clearing the intrusion history must
  // not take it.
  const mission = await createMission('M');
  await createSession('s1', '10.0.0.0/24', 'NORMAL');
  await upsertFindings([finding({ fingerprint: 'from-survey', subject_type: 'AP' })], { mission_id: mission });
  await upsertFindings([finding({ fingerprint: 'from-sweep' })], { session_id: 's1' });

  await deleteAllSessions();

  const remaining = await getFindings({});
  assert.deepEqual(remaining.map(f => f.fingerprint), ['from-survey']);
});

test('the same issue seen by two missions is a row each, so deleting one keeps the other (migration 030)', async () => {
  // Unique on the fingerprint alone, B's sighting took over A's row and moved
  // its mission_id to B, and deleting B deleted the finding that described A.
  const a = await createMission('A');
  await upsertFindings([apFinding('AA:01')], { mission_id: a });
  const b = await createMission('B');
  await upsertFindings([apFinding('AA:01')], { mission_id: b });
  await upsertFindings([apFinding('AA:01', { severity: 'CRITICAL', risk_score: 90 })], { mission_id: b });

  assert.equal((await getFindings({ mission_id: a })).length, 1, "A's row stays A's");
  const ofB = await getFindings({ mission_id: b });
  assert.equal(ofB.length, 1, 'seen again in the same mission is still one row');
  assert.equal(ofB[0].severity, 'CRITICAL');

  await deleteMission(b);
  const left = await getFindings({});
  assert.deepEqual(left.map(f => f.mission_id), [a]);
});

test('the same issue seen by two sweeps is a row each, so deleting one keeps the other (migration 030)', async () => {
  const hostFinding = finding({ fingerprint: 'HOST|192.168.1.10|exposed_service|445' });
  await createSession('s1', '192.168.1.0/24', 'QUICK');
  await upsertFindings([hostFinding], { session_id: 's1' });
  await createSession('s2', '192.168.1.0/24', 'QUICK');
  await upsertFindings([hostFinding], { session_id: 's2' });

  await deleteSession('s2');
  const left = await getFindings({});
  assert.deepEqual(left.map(f => f.session_id), ['s1']);
});

// ── Archived reports ────────────────────────────────────────────────────────

const report = (over = {}) => ({
  id: 'INT-1',
  type: 'INTRUSION',
  targetName: '10.0.0.0/24',
  timestamp: 1759000000000,
  summary: { totalNodes: 6, criticalNodes: 1 },
  rawData: { subnet: '10.0.0.0/24', hosts: [] },
  ...over,
});

test('a report round-trips through storage', async () => {
  await saveReport(report());
  const [loaded] = await listReports();
  assert.equal(loaded.id, 'INT-1');
  assert.equal(loaded.targetName, '10.0.0.0/24');
  assert.equal(loaded.simulated, false);
  assert.equal(loaded.origin, 'LOCAL');
  // Its data is read when it is opened, not when it is listed.
  assert.equal(loaded.rawData, undefined);
  assert.deepEqual(await getReportRawData('INT-1'), { subnet: '10.0.0.0/24', hosts: [] });
});

test('a zero in the summary survives storage', async () => {
  // `|| null` stored "we surveyed this area and found no vulnerable access
  // points" identically to "no count was recorded", erasing the single most
  // valuable number a remediation report can carry.
  await saveReport(report({
    id: 'WD-1', type: 'WARDRIVING',
    summary: { totalAPs: 0, vulnerableAPs: 0, totalNodes: 0, criticalNodes: 0 },
  }));
  const [row] = await raw().select(
    'SELECT total_aps, vulnerable_aps, total_nodes, critical_nodes FROM intel_reports WHERE id = $1', ['WD-1']);
  assert.deepEqual(row, { total_aps: 0, vulnerable_aps: 0, total_nodes: 0, critical_nodes: 0 });
});

test('a genuinely absent summary field is stored as absent', async () => {
  await saveReport(report({ id: 'INT-2', summary: { totalNodes: 3, criticalNodes: 0 } }));
  const [row] = await raw().select('SELECT total_aps, critical_nodes FROM intel_reports WHERE id = $1', ['INT-2']);
  assert.equal(row.total_aps, null);
  assert.equal(row.critical_nodes, 0, 'and a zero beside it is still a zero');
});

test('saving a report twice under one id throws instead of doing nothing', async () => {
  // An import that silently did nothing was indistinguishable from one that
  // worked.
  await saveReport(report());
  await assert.rejects(() => saveReport(report()));
});

test('an unreadable archive does not empty the whole list', async () => {
  /*
    `JSON.parse(r.raw_data)` was called inline while mapping every row, so one
    truncated blob — a half-written import, a row from a session that died
    mid-write — threw out of the function the Reports page uses to list
    everything. The archive list came back empty, with no indication that any
    reports existed or which one was at fault.
  */
  await saveReport(report({ id: 'GOOD-1' }));
  await saveReport(report({ id: 'BAD-1' }));
  raw().raw.exec(`UPDATE intel_reports SET raw_data = '{"hosts":[' WHERE id = 'BAD-1'`);

  const reports = await listReports();
  assert.equal(reports.length, 2, 'both rows must still be listed');
  const bad = await getReportRawData('BAD-1');
  assert.equal(bad.unreadable, true);
  assert.match(bad.reason, /could not be parsed/);
  const good = await getReportRawData('GOOD-1');
  assert.equal(good.unreadable, undefined);
});

test('stored data that parses to something other than an object is marked unreadable', async () => {
  // `JSON.parse('null')` and `JSON.parse('7')` both succeed, and everything
  // downstream reads properties off this value.
  await saveReport(report({ id: 'NULL-1' }));
  raw().raw.exec(`UPDATE intel_reports SET raw_data = 'null' WHERE id = 'NULL-1'`);
  assert.equal((await getReportRawData('NULL-1')).unreadable, true);
});

test('an existence check does not need the archive to be readable', async () => {
  await saveReport(report());
  assert.equal(await reportExists('INT-1'), true);
  assert.equal(await reportExists('nope'), false);
});

test('an imported archive is marked so the cover cannot claim live hardware', async () => {
  await saveReport(report());
  await markImported('INT-1');
  const [loaded] = await listReports();
  assert.equal(loaded.origin, 'IMPORTED');
  const provenance = await getExportProvenance('INT-1');
  assert.equal(provenance.origin, 'IMPORTED');
});

test('export provenance records the rule set that produced the document', async () => {
  await saveReport(report());
  await recordExport('INT-1', {
    sha256: 'a'.repeat(64), filename: 'report.pdf', exported_by: 'operator-a',
    app_version: '0.1.0', engine_version: '0.9.3', cve_data_date: '2026-09-01',
    methodology: { id: 'lockon', version: 4 },
  });
  const p = await getExportProvenance('INT-1');
  assert.equal(p.sha256, 'a'.repeat(64));
  assert.equal(p.export_filename, 'report.pdf');
  assert.ok(p.exported_at, 'a digest with no time beside it cannot be checked against anything');
  // Stored as JSON so the severities in a signed document can be traced to the
  // rules that produced them.
  assert.deepEqual(JSON.parse(p.methodology), { id: 'lockon', version: 4 });
});

test('recording an export for an archive that is gone fails instead of claiming success', async () => {
  // After a PURGE the toast still said "(recorded)" about an UPDATE that
  // matched no row.
  await assert.rejects(
    () => recordExport('GONE-1', { sha256: 'b'.repeat(64), filename: 'x.pdf' }),
    /not in the database/);
});

test('provenance for a report that was never exported is empty, not invented', async () => {
  await saveReport(report());
  const p = await getExportProvenance('INT-1');
  assert.equal(p.sha256, null);
  assert.equal(p.exported_at, null);
  assert.equal(p.origin, 'LOCAL');
});

test('provenance for a report that does not exist is null', async () => {
  assert.equal(await getExportProvenance('nope'), null);
});

test('reports come back newest first', async () => {
  await saveReport(report({ id: 'older', timestamp: 1 }));
  await saveReport(report({ id: 'newer', timestamp: 2 }));
  assert.deepEqual((await listReports()).map(r => r.id), ['newer', 'older']);
});

test('renaming and removing a report touch only that report', async () => {
  await saveReport(report({ id: 'a' }));
  await saveReport(report({ id: 'b' }));
  await updateReportName('a', 'RENAMED');
  await removeReport('b');
  const reports = await listReports();
  assert.deepEqual(reports.map(r => [r.id, r.targetName]), [['a', 'RENAMED']]);
});

test('clearing every report leaves the table empty', async () => {
  await saveReport(report({ id: 'a' }));
  await saveReport(report({ id: 'b' }));
  await clearAllReports();
  assert.deepEqual(await listReports(), []);
});

/*
  ── The archive list read every archive's data at every start ────────────────

  `getAllReports` was `SELECT *` with every row's `raw_data` parsed: 50 surveys
  were 37 MB of JSON sent to the window and about 270 ms of parsing at every
  start, held for the whole session, to show a list that prints none of it.
*/

const survey = (over = {}) => report({
  id: 'WIFI-1', type: 'WIFI_WARDRIVE', targetName: 'DRIVE',
  summary: { totalAPs: 2, vulnerableAPs: 0 },
  rawData: {
    missionId: 'M-1',
    accessPoints: [{ bssid: 'AA:AA:AA:AA:AA:01' }, { bssid: 'AA:AA:AA:AA:AA:02' }],
    pathCoords: [[100.5, 13.7], [100.51, 13.71], [100.52, 13.72]],
  },
  ...over,
});

/** Every row `select` returned while `fn` ran. */
async function rowsSelectedDuring(fn) {
  const db = await getDb();
  const realSelect = db.select;
  const rows = [];
  db.select = async (...args) => {
    const out = await realSelect.apply(db, args);
    rows.push(...out);
    return out;
  };
  try { await fn(); } finally { db.select = realSelect; }
  return rows;
}

test('listing the archives moves no archive data to the window', async () => {
  await saveReport(survey());
  await saveReport(report());
  const rows = await rowsSelectedDuring(() => listReports());
  assert.equal(rows.length, 2);
  for (const row of rows) assert.ok(!('raw_data' in row), 'the list must not read raw_data');
});

test('a listed archive still says how big it is and which mission it came from', async () => {
  await saveReport(survey());
  await saveReport(report({ rawData: { hosts: [{ ip: '10.0.0.1' }, { ip: '10.0.0.2' }, { ip: '10.0.0.3' }] } }));
  const listed = await listReports();
  const wifi = listed.find(r => r.id === 'WIFI-1');
  const lan = listed.find(r => r.id === 'INT-1');
  assert.equal(archivedMissionId(wifi), 'M-1');
  assert.equal(archivedApCount(wifi), 2);
  assert.equal(archivedPathLength(wifi), 3);
  assert.equal(lan.digest.hosts, 3);
  assert.equal(archivedApCount(lan), null, 'a list the archive does not have is not a zero');
});

test('archives written before the digest get one the first time they are listed', async () => {
  /*
    Migration 031 adds the column empty: the digest holds a hash SQLite cannot
    compute, so the app fills it in, a few rows at a time.
  */
  for (let i = 0; i < 23; i++) await saveReport(survey({ id: `OLD-${i}`, timestamp: i }));
  await saveReport(report({ id: 'BROKEN' }));
  raw().raw.exec(`UPDATE intel_reports SET digest = NULL`);
  raw().raw.exec(`UPDATE intel_reports SET raw_data = '{"hosts":[' WHERE id = 'BROKEN'`);

  const listed = await listReports();
  assert.equal(listed.length, 24);
  const old = listed.find(r => r.id === 'OLD-7');
  assert.equal(archivedMissionId(old), 'M-1');
  assert.equal(archivedApCount(old), 2);
  assert.equal(listed.find(r => r.id === 'BROKEN').digest.unreadable, true,
    'an unreadable archive gets a digest too, so it is not read again at every start');
  const [{ n }] = await raw().select('SELECT COUNT(*) AS n FROM intel_reports WHERE digest IS NULL');
  assert.equal(n, 0);

  // And the next listing reads no archive's data at all.
  const rows = await rowsSelectedDuring(() => listReports());
  assert.equal(rows.filter(r => 'raw_data' in r).length, 0);
});

test('a sweep listed without its data is still recognised as the one on screen', async () => {
  // SAVE INTEL compares the sweep on screen with every stored one, and after a
  // restart the stored ones carry only their digest.
  const sweep = report({ rawData: { subnet: '10.0.0.0/24', hosts: [{ ip: '10.0.0.5', ports: [22, 80] }] } });
  await saveReport(sweep);
  const [listed] = await listReports();
  assert.equal(listed.rawData, undefined);
  assert.equal(sameSweepArchive(listed, { targetName: sweep.targetName, rawData: structuredClone(sweep.rawData) }), true);
  assert.equal(sameSweepArchive(listed, {
    targetName: sweep.targetName,
    rawData: { ...sweep.rawData, hosts: [{ ip: '10.0.0.5', ports: [22, 443] }] },
  }), false, 'a changed sweep is a different archive');
  assert.equal(sameSweepArchive(listed, { targetName: 'other', rawData: sweep.rawData }), false);
});

/*
  ── Deleting a survey left its evidence rows in the file ──────────────────────

  `evidence_files` carries `mission_id` / `session_id` with no foreign key, so
  nothing cascades to it, and removing a survey hid its rows from the interface
  while leaving them on disk. The table outlived the capture feature that wrote
  it (v1.x data stays until purged), so per-item deletion still has to clear it.
*/

const evidenceRow = (filename, ids) => raw().execute(
  `INSERT INTO evidence_files (kind, path, filename, sha256, mission_id, session_id)
   VALUES ('handshake_pcap', $1, $2, $3, $4, $5)`,
  ['C:/' + filename, filename, 'h-' + filename, ids.mission_id ?? null, ids.session_id ?? null],
);
const evidenceNames = async () =>
  (await raw().select('SELECT filename FROM evidence_files')).map(r => r.filename);

test('deleting a mission takes its evidence register rows with it', async () => {
  await createMission('M-DEL2', 'Estate B');
  await evidenceRow('del.pcap', { mission_id: 'M-DEL2' });
  await evidenceRow('keep.pcap', { mission_id: 'M-KEEP2' });

  await deleteMission('M-DEL2');

  const names = await evidenceNames();
  assert.ok(!names.includes('del.pcap'), 'a capture path survived its mission');
  assert.ok(names.includes('keep.pcap'), 'another mission lost its evidence');
});

test('deleting a sweep takes its evidence register rows with it', async () => {
  await createSession('S-DEL2', '10.9.1.0/24', 'QUICK', 'eth0');
  await evidenceRow('s-del.hc', { session_id: 'S-DEL2' });

  await deleteSession('S-DEL2');

  const names = await evidenceNames();
  assert.ok(!names.includes('s-del.hc'), 'a capture path survived its sweep');
});

test('PURGE ALL in Scan History takes every sweep\'s evidence rows, and rewrites the file', async () => {
  /*
    Deleting one sweep cleared its evidence rows and reclaimed the pages;
    deleting all of them did neither, so the capture paths stayed in the table
    and the deleted hosts stayed readable in the free pages of ewac.db.
  */
  await createMission('M-EVID', 'Estate E');
  await createSession('S-ALL1', '10.9.3.0/24', 'QUICK', 'eth0');
  await createSession('S-ALL2', '10.9.4.0/24', 'QUICK', 'eth0');
  await evidenceRow('all1.hc', { session_id: 'S-ALL1' });
  await evidenceRow('all2.hc', { session_id: 'S-ALL2' });
  await evidenceRow('survey.pcap', { mission_id: 'M-EVID' });
  // Enough deleted bytes to free whole pages.
  const bulky = 'x'.repeat(64 * 1024);
  for (let i = 0; i < 4; i++) {
    await raw().execute(
      `INSERT INTO intrusion_hosts (session_id, ip, hostname) VALUES ('S-ALL1', $1, $2)`,
      [`10.9.3.${i + 1}`, bulky]);
  }

  await deleteAllSessions();

  const names = await evidenceNames();
  assert.ok(!names.includes('all1.hc') && !names.includes('all2.hc'), 'a sweep\'s capture path survived PURGE ALL');
  assert.ok(names.includes('survey.pcap'), 'a survey lost its evidence to a Scan History purge');
  const [free] = await raw().select('PRAGMA freelist_count');
  assert.equal(Number(Object.values(free)[0]), 0, 'deleted rows were left in free pages of the file');
});

test('a wardriving mission keeps its findings when a sweep is deleted', async () => {
  // The existing guarantee, re-asserted because the new deletes are in the same
  // function: `findings` is shared between missions and sweeps, and clearing by the
  // wrong key would take a survey's findings with a sweep.
  await createMission('M-SHARED', 'Estate C');
  await upsertFindings([{
    subject_type: 'AP', subject_id: 'AA:BB:CC:DD:EE:F0', mission_id: 'M-SHARED',
    category: 'encryption', title: 'OPEN network', severity: 'CRITICAL', risk_score: 95,
    confidence: 'CONFIRMED', rationale: 'r', methodology: 'm', fingerprint: 'fp-shared',
    is_simulated: false,
  }]);
  await createSession('S-OTHER', '10.9.2.0/24', 'QUICK', 'eth0');
  await deleteSession('S-OTHER');

  const findings = await getFindings({ missionId: 'M-SHARED' });
  assert.equal(findings.length, 1, 'a mission lost its findings to an unrelated sweep');
});

/*
  ── Reclaiming the space a delete frees, without stalling a survey ────────────

  Every delete ran a VACUUM and a full WAL checkpoint straight away: 7.7 s on a
  255 MB database, with the WAL grown to about the database's size. The archive
  stops only the running mission being deleted, so an older one could be
  deleted mid-drive, and the survey's writes -- not awaited, not retried --
  could fail with "database is locked" and be lost. While anything records, the
  reclaim now waits for the next start.
*/

const vacuumsRun = () => raw().statementLog.filter(sql => /^\s*VACUUM\s*$/i.test(sql)).length;
const flagValue = async key =>
  (await raw().select('SELECT value FROM maintenance_flags WHERE key = $1', [key]))[0]?.value ?? null;

const recorders = [
  ['a survey',
    () => useMissionStore.setState({ activeMission: { id: 'M-LIVE', name: 'Live' } }),
    () => useMissionStore.setState({ activeMission: null })],
  ['a LAN sweep',
    () => useIntrusionStore.setState({ isActive: true }),
    () => useIntrusionStore.setState({ isActive: false })],
  ['a passive capture',
    () => usePassiveSigintStore.setState({ isActive: true }),
    () => usePassiveSigintStore.setState({ isActive: false })],
];

for (const [what, start, stop] of recorders) {
  test(`deleting a mission during ${what} deletes it at once and leaves the VACUUM for the next start`, async () => {
    const id = await createMission('Old survey');
    await logAccessPoint(id, ap(), 13.7, 100.5);
    await logGps(id, 13.7, 100.5, 90, 5);
    const before = vacuumsRun();

    start();
    try {
      await deleteMission(id);
    } finally {
      stop();
    }

    assert.equal(vacuumsRun(), before, `the file was rewritten during ${what}`);
    assert.equal(await flagValue('reclaim_pending'), 'pending', 'nothing asks the next start to reclaim');
    // Only the reclaim waits: no query returns the mission now.
    assert.equal((await getMissions()).length, 0);
    for (const table of ['scan_logs', 'gps_logs', 'mission_access_points']) {
      const [row] = await raw().select(`SELECT count(*) n FROM ${table} WHERE mission_id = $1`, [id]);
      assert.equal(row.n, 0, `${table} still returns the deleted mission's rows`);
    }
  });
}

test('deleting a sweep during a survey leaves the VACUUM for the next start too', async () => {
  await createSession('S-OLD', '10.0.0.0/24', 'QUICK');
  await saveHost('S-OLD', host());
  const before = vacuumsRun();

  useMissionStore.setState({ activeMission: { id: 'M-LIVE', name: 'Live' } });
  try {
    await deleteSession('S-OLD');
  } finally {
    useMissionStore.setState({ activeMission: null });
  }

  assert.equal(vacuumsRun(), before);
  assert.equal(await flagValue('reclaim_pending'), 'pending');
  assert.equal((await getSessions()).length, 0, 'the sweep is gone at once');
});

test('with nothing recording, a delete reclaims the space at once', async () => {
  const id = await createMission('Old survey');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  const before = vacuumsRun();

  await deleteMission(id);

  assert.equal(vacuumsRun(), before + 1);
  assert.equal(await flagValue('reclaim_pending'), null, 'nothing was left for the next start');
  const [free] = await raw().select('PRAGMA freelist_count');
  assert.equal(Number(Object.values(free)[0]), 0, 'deleted rows were left in free pages of the file');
});

test('a reclaim left for the next start runs as the database opens, once', async () => {
  const id = await createMission('Old survey');
  await logAccessPoint(id, ap(), 13.7, 100.5);
  useIntrusionStore.setState({ isActive: true });
  try {
    await deleteMission(id);
  } finally {
    useIntrusionStore.setState({ isActive: false });
  }
  const before = vacuumsRun();

  await runPendingReclaim(raw());
  assert.equal(vacuumsRun(), before + 1);
  assert.equal(await flagValue('reclaim_pending'), 'done');

  await runPendingReclaim(raw());
  assert.equal(vacuumsRun(), before + 1, 'a done reclaim ran again');
});

test('an immediate reclaim also settles one an earlier delete left pending', async () => {
  await raw().execute("INSERT INTO maintenance_flags (key, value) VALUES ('reclaim_pending', 'pending')");
  assert.equal(await reclaimSoon(), 'reclaimed');
  assert.equal(await flagValue('reclaim_pending'), 'done', 'the next start would rewrite the file again');
});

/*
  A purge whose rewrite failed asked for nothing: the next start did not finish
  it, and EXECUTE PURGE is refused with every table empty (the review of the
  v2.1.5 candidate, item 16).
*/
test('a purge whose rewrite fails is finished by the next start, and only then', async () => {
  await createSession('S-P1', '10.0.0.0/24', 'QUICK');
  await saveHost('S-P1', host());
  const db = raw();
  const realExecute = db.execute;
  const withVacuumFailing = async run => {
    db.execute = async function (sql, values) {
      if (/^\s*VACUUM/.test(sql)) throw new Error('database or disk is full');
      return realExecute.call(this, sql, values);
    };
    try { return await run(); } finally { db.execute = realExecute; }
  };
  const results = await withVacuumFailing(() => purgeCollectedData());
  assert.ok(results.some(r => r.rowsAffected === -1 && /VACUUM FAILED/.test(r.table)), 'the failure is reported');
  assert.equal((await getSessions()).length, 0, 'the rows are gone');
  assert.equal(await flagValue('reclaim_pending'), 'pending', 'nothing asks the next start to rewrite the file');
  assert.equal(await rewritePending(), true);

  // A start that cannot do it either leaves it for the one after.
  await withVacuumFailing(() => runPendingReclaim(db));
  assert.equal(await rewritePending(), true);

  const before = vacuumsRun();
  await runPendingReclaim(db);
  assert.equal(vacuumsRun(), before + 1);
  assert.equal(await rewritePending(), false);
});

test('a purge whose checkpoint is held up leaves the rewrite pending; one that finishes does not', async () => {
  const db = raw();
  const realSelect = db.select;
  db.select = async function (sql, values) {
    if (/wal_checkpoint/.test(sql)) return [{ busy: 1, log: 9, checkpointed: 4 }];
    return realSelect.call(this, sql, values);
  };
  try {
    const results = await purgeCollectedData();
    assert.ok(results.some(r => r.rowsAffected === -1 && /VACUUM INCOMPLETE/.test(r.table)));
  } finally { db.select = realSelect; }
  assert.equal(await rewritePending(), true);

  const results = await purgeCollectedData();
  assert.ok(results.every(r => r.rowsAffected >= 0));
  assert.equal(await rewritePending(), false);
});

test("migration 020's reclaim flag is still honoured at the next start", async () => {
  await raw().execute("INSERT INTO maintenance_flags (key, value) VALUES ('reclaim_after_020', 'pending')");
  const before = vacuumsRun();
  await runPendingReclaim(raw());
  assert.equal(vacuumsRun(), before + 1);
  assert.equal(await flagValue('reclaim_after_020'), 'done');
});

