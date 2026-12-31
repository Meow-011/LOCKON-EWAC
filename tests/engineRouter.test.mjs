/**
 * Tests for the engine's contract with the application.
 *
 *     npm run test:router
 *
 * Why this exists.
 *
 * Sixty-one `engineIPC.on()` handlers lived inside `AppShell`, a layout
 * component, in one 900-line `useEffect`. Forty-eight were pure routing: take an
 * event off the sidecar, write it to a store or to SQLite. That is the boundary
 * where the engine's vocabulary meets this app's schema — and it is exactly the
 * boundary where a field renamed on one side and not the other stops being
 * stored at all, silently. This project has paid for that twice: `cipher` and
 * `auth_type` were declared in the schema, in the types and in the table, and
 * never once populated; `radio_type` reached the live feed and had no column.
 * Neither was visible from the outside, because nothing could reach the wiring.
 *
 * These tests drive the whole path — the real `ipc.ts`, a stub child process,
 * a line of JSON on its stdout, the real handlers, real stores, real SQLite with
 * the project's migrations — and assert what came out the far end.
 */

import test, { before, beforeEach, after, mock } from 'node:test';
import assert from 'node:assert/strict';

import { migrationFiles } from './stubs/plugin-sql-sqlite.mjs';
import {
  createMission,
  getDb,
  getFindings,
  getSessionHosts,
  engineIPC,
  liveChildren,
  registerEngineHandlers,
  resetShellStub,
  useEngineStore,
  useIntrusionStore,
  useMissionStore,
  usePassiveSigintStore,
  useAuditResultsStore,
  registerEngineHandlers as register,
  SETTLE_FIXES,
  startSurvey, pauseSurvey, resumeSurvey, endSurvey, scanIntervalMoved, askStatus,
  AUTO_RESUME_LIMIT, AUTO_RESUME_WINDOW_MS,
  createSession,
  recordedEnd,
} from '../.test-build/db.mjs';

/** Everything the hooks were asked to show, so a test can assert on it. */
let toasts = [];
let connErrors = [];
let pings = [];
let stopRouting = null;

const hooks = {
  showToast: (message, type, duration) => toasts.push({ message, type, duration }),
  setConnError: message => connErrors.push(message),
  sonarPing: isHighRisk => pings.push(isHighRisk),
};

/**
 * Push one engine event down the sidecar's stdout, as the real process would.
 *
 * The stream hangs off the `Command`, not the child — the child is what you
 * write *to*. Reaching for `child.stdout` finds undefined, which fails every
 * test at once and says nothing about the router.
 */
function emit(event, data = {}) {
  const child = liveChildren()[0];
  assert.ok(child, 'no live sidecar; did connect() run?');
  child.command.stdout.emit('data', JSON.stringify({ event, data, ts: '2026-09-30T00:00:00Z' }));
}

before(async () => {
  resetShellStub();
  await engineIPC.connectWithRetry();
});

beforeEach(() => {
  migrationFiles.reset?.();
  toasts = [];
  connErrors = [];
  pings = [];
  stopRouting?.();
  stopRouting = registerEngineHandlers(hooks);
});

after(() => stopRouting?.());

// ── An access point has to survive the trip ─────────────────────────────────

test('an ap_found event reaches the mission store with its fields intact', () => {
  /*
    The fields listed here are the ones this project has lost before. `cipher`
    and `auth_type` were declared everywhere and populated nowhere for weeks;
    `radio_type`, `connected_stations` and `channel_utilization_pct` reached the
    live feed and had no column to land in. Asserting them by name is the cheap
    way to notice a rename that only half happened.
  */
  emit('ap_found', {
    bssid: 'AA:BB:CC:DD:EE:01', ssid: 'GUEST', encryption: 'OPEN',
    cipher: 'NONE', auth_type: 'Open', radio_type: '802.11ax',
    connected_stations: 12, channel_utilization_pct: 41,
    channel: 6, frequency: 2437, rssi: -55, is_vulnerable: true, simulated: false,
  });

  const ap = useMissionStore.getState().accessPoints.get('AA:BB:CC:DD:EE:01');
  assert.ok(ap, 'the access point never reached the store');
  assert.equal(ap.ssid, 'GUEST');
  assert.equal(ap.encryption, 'OPEN');
  assert.equal(ap.cipher, 'NONE');
  assert.equal(ap.auth_type, 'Open');
  assert.equal(ap.radio_type, '802.11ax');
  assert.equal(ap.connected_stations, 12);
  assert.equal(ap.channel_utilization_pct, 41);
  assert.equal(ap.rssi, -55);
});

test('a station count of zero survives, because it is a measurement', () => {
  // "The adapter published a count and it was zero" and "the adapter published
  // nothing" are different findings, and a `||`-style read anywhere along this
  // path collapses them.
  emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:02', encryption: 'OPEN', connected_stations: 0 });
  const ap = useMissionStore.getState().accessPoints.get('AA:BB:CC:DD:EE:02');
  assert.equal(ap.connected_stations, 0);
});

test('the sonar pings once for a new access point, not again for a repeat sighting', () => {
  emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:03', encryption: 'WPA2' });
  emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:03', encryption: 'WPA2', rssi: -60 });
  assert.equal(pings.length, 1, 'a re-sighting is not a discovery');
});

test('the ping is told whether the network is high risk', () => {
  emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:04', encryption: 'OPEN' });
  assert.equal(pings.at(-1), true, 'an open network is high risk without needing is_vulnerable');
  emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:05', encryption: 'WPA2' });
  assert.equal(pings.at(-1), false);
});

/*
  ── What gets written while a mission is recording ───────────────────────────
*/

const flush = () => new Promise(r => setTimeout(r, 30));

async function recording() {
  const id = await createMission('ROUTER-REC');
  useMissionStore.getState().startMission({ id, name: 'ROUTER-REC' });
  return id;
}

/**
 * Fixes at one spot until the receiver counts as settled (src/lib/gpsSettling.ts):
 * the route records nothing before that, and the last of these is its first point.
 */
function settleAt(fix) {
  for (let i = 0; i < SETTLE_FIXES; i++) emit('gps_update', fix);
}

test('a sighting during a GPS dropout is stored with no position, not the last one', async () => {
  /*
    The engine stamps each access point with a validated fix, or null when there
    is none, and says so in its gps_error message. The router used the store's
    last position instead, which nothing clears, so a whole tunnel's worth of
    sightings was written at the point where the fix stopped.
  */
  const id = await recording();
  useEngineStore.setState({ latitude: 13.75, longitude: 100.5 });
  emit('aps_batch', { aps: [{ bssid: 'AA:BB:CC:00:00:01', encryption: 'WPA2', rssi: -60,
                               latitude: null, longitude: null }], total: 1 });
  await flush();
  const db = await getDb();
  const rows = await db.select('SELECT latitude, longitude FROM scan_logs WHERE mission_id = $1', [id]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].latitude, null, 'a dropout sighting was pinned to the last fix');
  assert.equal(rows[0].longitude, null);
  useMissionStore.getState().stopMission();
});

// ── What a reading is stored with, and why recording stopped (migration 024) ──

test('a reading is stored with the fix the engine placed it from, and when it was heard', async () => {
  /*
    hdop, satellites and speed came from the store's latest fix whatever the
    engine had placed the reading from, and the row's only time was its insert
    time. The engine now names the fix; the store's is the fallback.
  */
  const id = await recording();
  useEngineStore.setState({ hdop: 4.5, satellites: 4, speed: 99 });
  const heard = Date.UTC(2026, 11, 12, 11, 40, 5) / 1000;
  emit('aps_batch', { aps: [
    { bssid: 'AA:BB:CC:00:00:11', encryption: 'WPA2', rssi: -60, latitude: 13.7, longitude: 100.5,
      heard_at: heard, fix_at: heard - 0.4, fix_hdop: 0.8, fix_satellites: 12, fix_speed_kmh: 33.3 },
    { bssid: 'AA:BB:CC:00:00:12', encryption: 'WPA2', rssi: -61, latitude: 13.7, longitude: 100.5 },
  ], total: 2 });
  await flush();
  const db = await getDb();
  const rows = await db.select('SELECT bssid, hdop, satellites, speed_kmh, speed, heard_at, fix_at FROM scan_logs WHERE mission_id = $1 ORDER BY bssid', [id]);
  assert.deepEqual(
    [rows[0].hdop, rows[0].satellites, rows[0].speed_kmh, rows[0].speed, rows[0].heard_at],
    [0.8, 12, 33.3, null, '2026-12-12 11:40:05.000']);
  assert.ok(rows[0].fix_at.startsWith('2026-12-12 11:40:04.6'));
  // No fix named: the latest fix the app had, and no fix time claimed.
  assert.deepEqual([rows[1].hdop, rows[1].satellites, rows[1].speed_kmh, rows[1].fix_at, rows[1].heard_at],
    [4.5, 4, 99, null, null]);
  useMissionStore.getState().stopMission();
});

test('the route is stored in km/h from the engine, never the receiver\'s knots', async () => {
  const id = await recording();
  settleAt({ latitude: 13.7, longitude: 100.5, heading: 0, speed: 10, speed_kmh: 18.52, hdop: 1 });
  // 22 m on: further would be an impossible jump for fixes a moment apart.
  emit('gps_update', { latitude: 13.7002, longitude: 100.5, heading: 0, speed: 10, hdop: 1 }); // older engine: no speed_kmh
  await flush();
  assert.equal(useEngineStore.getState().speed, null, 'knots must not be shown as km/h');
  const db = await getDb();
  const rows = await db.select('SELECT speed, speed_kmh FROM gps_logs WHERE mission_id = $1 ORDER BY id', [id]);
  assert.deepEqual(rows.map(r => [r.speed, r.speed_kmh]), [[null, 18.52], [null, null]]);
  useMissionStore.getState().stopMission();
});

test('a scan fault, its recovery, a lost adapter and an aborted scan are written down once each', async () => {
  const id = await recording();
  emit('scan_error', { message: 'The wireless interface returned no scan results: driver.', recoverable: true });
  emit('scan_error', { message: 'The wireless interface is returning scan results again.', recovered: true });
  // Repeated every five seconds by the engine; one row.
  emit('error', { message: 'No Wi-Fi interface found. Enable simulator.' });
  emit('error', { message: 'No Wi-Fi interface found. Enable simulator.' });
  emit('error', { message: 'Rogue AP analysis failed: boom' });
  emit('scan_error', { message: 'A Wi-Fi adapter was found.', recovered: true });
  emit('scan_error', { message: 'Wi-Fi scan loop stopped: boom' });
  emit('scan_stopped', { aborted: true });
  await flush();
  const db = await getDb();
  const events = await db.select('SELECT kind FROM mission_events WHERE mission_id = $1 ORDER BY id', [id]);
  assert.deepEqual(events.map(e => e.kind),
    ['SCAN_ERROR', 'SCAN_RECOVERED', 'NO_ADAPTER', 'SCAN_RECOVERED', 'SCAN_ABORTED']);
  useMissionStore.getState().stopMission();
});

const eventsOf = async (id) => {
  await flush();
  return (await getDb()).select('SELECT at, kind, detail FROM mission_events WHERE mission_id = $1 ORDER BY id', [id]);
};

test('a radio that stopped scanning is written down from its first bad scan, and its return', async () => {
  // Only a toast and a badge until v2.1.4: the report took the stretch for surveyed.
  const id = await createMission('ROUTER-REC');
  const start = Date.now() - 600_000;
  useMissionStore.getState().startMission({ id, name: 'ROUTER-REC', start_time: new Date(start).toISOString() });
  emit('scan_stalled', { reason: 'scan_request_refused', message: 'The Wi-Fi adapter has not been scanning.',
    why: 'the radio is off (airplane mode or the hardware switch)', seconds: 20 });
  emit('scan_resumed', { message: 'back' });
  const rows = await eventsOf(id);
  assert.deepEqual(rows.map(r => r.kind), ['SCAN_ERROR', 'SCAN_RECOVERED']);
  assert.equal(rows[0].detail, 'The Wi-Fi adapter stopped scanning: the radio is off (airplane mode or the hardware switch).');
  const ms = (s) => Date.parse(`${s.slice(0, 19).replace(' ', 'T')}Z`);
  assert.ok(Math.abs(ms(rows[1].at) - ms(rows[0].at) - 20_000) <= 2000, `${rows[0].at} to ${rows[1].at}`);
  useMissionStore.getState().stopMission();
});

test('two faults at once are over when both are', async () => {
  const id = await recording();
  emit('scan_stalled', { message: 'stalled', why: 'x', seconds: 0 });
  emit('scan_error', { message: 'no results', recoverable: true });
  emit('scan_error', { message: 'results again', recovered: true });
  assert.deepEqual((await eventsOf(id)).map(r => r.kind), ['SCAN_ERROR', 'SCAN_ERROR'], 'the radio is still off');
  emit('scan_resumed', {});
  assert.equal((await eventsOf(id)).at(-1).kind, 'SCAN_RECOVERED');
  // A new run starts clean, and a fault the engine reports again is written again.
  emit('scan_error', { message: 'no results', recoverable: true });
  emit('scan_started', { mission_id: id });
  emit('scan_error', { message: 'no results', recoverable: true });
  assert.deepEqual((await eventsOf(id)).slice(3).map(r => r.kind), ['SCAN_ERROR', 'SCAN_ERROR']);
  useMissionStore.getState().stopMission();
});

test('a radio the engine cannot judge is written as not known, and said once a run', async () => {
  const id = await recording();
  emit('scan_started', { mission_id: id });
  toasts = [];
  const quiet = { message: 'It is not known whether the Wi-Fi adapter is scanning.', why: 'nothing has been heard', certain: false, seconds: 0 };
  emit('scan_stalled', quiet);
  assert.equal(useEngineStore.getState().scanStall.unsure, true);
  emit('scan_resumed', { message: 'hearing again' });
  emit('scan_stalled', quiet);
  assert.equal(toasts.length, 1, toasts.map(t => t.message).join(' | '));
  // Then Windows refuses the requests: known now. And accepts them again: not known again.
  emit('scan_stalled', { message: 'off', why: 'the radio is off', certain: true, seconds: 0 });
  emit('scan_stalled', quiet);
  emit('scan_resumed', {});
  assert.deepEqual((await eventsOf(id)).map(r => [r.kind, r.detail.slice(0, 40)]), [
    ['SCAN_ERROR', 'It is not known whether the Wi-Fi adapte'], ['SCAN_RECOVERED', 'The Wi-Fi adapter is scanning again.'],
    ['SCAN_ERROR', 'It is not known whether the Wi-Fi adapte'], ['SCAN_ERROR', 'The Wi-Fi adapter stopped scanning: the '],
    ['SCAN_ERROR', 'It is not known whether the Wi-Fi adapte'], ['SCAN_RECOVERED', 'The Wi-Fi adapter is scanning again.']]);
  useMissionStore.getState().stopMission();
});

test('a stall is no outage while another adapter is completing scans, and is one once that stops too', async () => {
  const id = await createMission('ROUTER-REC');
  useMissionStore.getState().startMission({ id, name: 'ROUTER-REC', start_time: new Date(Date.now() - 600_000).toISOString() });
  const cover = (scanning, seconds = 0) => emit('extra_adapter', { name: 'USB adapter', state: 'cover', scanning, seconds });
  const stall = { message: 'stalled', why: 'the radio is off', certain: true, seconds: 200 };
  const kinds = async () => (await eventsOf(id)).map(r => r.kind);
  cover('yes');
  emit('scan_stalled', stall);
  assert.deepEqual(await kinds(), [], 'the survey is still listening');
  toasts = [];
  cover('no', 20);
  assert.match(toasts.at(-1).message, /Nothing is being recorded from any Wi-Fi adapter now/);
  cover('yes');
  cover('unsure', 0);
  emit('scan_resumed', {});
  const rows = await eventsOf(id);
  assert.deepEqual(rows.map(r => r.kind), ['SCAN_ERROR', 'SCAN_RECOVERED', 'SCAN_ERROR', 'SCAN_RECOVERED']);
  const ms = (s) => Date.parse(`${s.slice(0, 19).replace(' ', 'T')}Z`);
  assert.ok(Math.abs(ms(rows[1].at) - ms(rows[0].at) - 20_000) <= 2000, 'from when the other one stopped, not the first');
  assert.match(rows[2].detail, /^It is not known whether .*the other one heard nothing/);
  // A stall first, then an adapter plugged in; and the next run starts with none.
  emit('scan_stalled', stall);
  cover('yes');
  emit('scan_started', { mission_id: id });
  emit('scan_stalled', { ...stall, seconds: 0 });
  assert.deepEqual((await kinds()).slice(4), ['SCAN_ERROR', 'SCAN_RECOVERED', 'SCAN_ERROR']);
  useMissionStore.getState().stopMission();
});

test('a fallback adapter that works, and a refused second START, are said and not recorded as faults', async () => {
  const id = await recording();
  emit('scan_error', { message: 'The adapter chosen in Settings (USB) was not found, so this survey is scanning with Built-in instead.',
    recoverable: true, adapter_fallback: true });
  assert.equal(toasts.at(-1).type, 'warning');
  emit('scan_error', { message: 'A scan is already running. Stop it before starting another.' });
  assert.equal(toasts.at(-1).type, 'error');
  assert.deepEqual(await eventsOf(id), []);
  useMissionStore.getState().stopMission();
});

test('a sleep is written down as SUSPENDED and WOKE at the times the engine ran, and said on wake', async () => {
  /*
    The lid was closed on battery and the laptop slept 22 minutes mid-survey;
    the mission came back with a hole and nothing saying why. The engine now
    says `computer_slept` with when it last ran and ran again.
  */
  const id = await recording();
  const went = Date.UTC(2026, 11, 13, 11, 51, 51) / 1000;
  const came = went + 1333;
  emit('computer_slept', { from: went, to: came, seconds: 1333 });
  await flush();
  const db = await getDb();
  const rows = await db.select('SELECT at, kind, detail FROM mission_events WHERE mission_id = $1 ORDER BY id', [id]);
  assert.deepEqual(rows.map(r => r.kind), ['SUSPENDED', 'WOKE']);
  assert.ok(rows[0].at.startsWith('2026-12-13 11:51:51'), rows[0].at);
  assert.ok(rows[1].at.startsWith('2026-12-13 12:14:04'), rows[1].at);
  assert.match(rows[0].detail, /^The computer was asleep from \d\d:\d\d to \d\d:\d\d \(22 min\); nothing was recorded\.$/);
  // The route is not joined across it.
  assert.deepEqual(useMissionStore.getState().pathPauses, [went * 1000, came * 1000]);
  const said = toasts.at(-1);
  assert.equal(said.type, 'warning');
  assert.equal(said.message,
    'This computer slept for 22 min during the survey; nothing was recorded. Closing the lid puts it to sleep.');
  useMissionStore.getState().stopMission();
});

test('the lid warning at START is shown as it was said', () => {
  emit('power_warning', { message: "Closing the lid will put this laptop to sleep and stop recording. To keep scanning with the lid closed, set 'When I close the lid' (on battery) to 'Do nothing'.", lid: true });
  assert.equal(toasts.at(-1).type, 'warning');
  assert.match(toasts.at(-1).message, /^Closing the lid will put this laptop to sleep/);
});

test('a second adapter joining or leaving is told, and leaves no mission event', async () => {
  const id = await recording();
  const db = await getDb();
  const before = (await db.select('SELECT COUNT(*) AS n FROM mission_events WHERE mission_id = $1', [id]))[0].n;
  emit('extra_adapter', { name: 'USB adapter', state: 'scanning', reference: 'Built-in', message: 'Also scanning with USB adapter.' });
  assert.equal(toasts.at(-1).type, 'info');
  assert.equal(toasts.at(-1).message, 'SCAN: Also scanning with USB adapter.');
  emit('extra_adapter', { name: 'USB adapter', state: 'lost', message: 'USB adapter was disconnected; the survey carries on with Built-in.' });
  assert.match(toasts.at(-1).message, /disconnected; the survey carries on/);
  const n = toasts.length;
  emit('extra_adapter', {});
  assert.equal(toasts.length, n, 'nothing to say, nothing shown');
  await flush();
  const after = (await db.select('SELECT COUNT(*) AS n FROM mission_events WHERE mission_id = $1', [id]))[0].n;
  assert.equal(after, before);
  useMissionStore.getState().stopMission();
});

test('an impossible jump moves neither the marker nor the route; fixes that agree are believed', async () => {
  const id = await recording();
  settleAt({ latitude: 13.7, longitude: 100.5, hdop: 1 });
  emit('gps_update', { latitude: 13.7063, longitude: 100.5, hdop: 1 });   // 700 m at once
  assert.equal(useEngineStore.getState().acceptedLatitude, 13.7, 'the marker jumped');
  assert.equal(useMissionStore.getState().pathCoords.length, 1);
  // The next ordinary fix is used.
  emit('gps_update', { latitude: 13.7001, longitude: 100.5, hdop: 1 });
  assert.equal(useMissionStore.getState().pathCoords.length, 2);
  await flush();
  const db = await getDb();
  const lats = (await db.select('SELECT latitude FROM gps_logs WHERE mission_id = $1 ORDER BY id', [id])).map(r => r.latitude);
  assert.ok(!lats.includes(13.7063), 'the jump was recorded');
  useMissionStore.getState().stopMission();
});

test('with no mission running nothing is written', async () => {
  useMissionStore.getState().stopMission();
  const db = await getDb();
  const count = async () => (await db.select('SELECT count(*) AS n FROM mission_events'))[0].n;
  const before = await count();
  emit('scan_error', { message: 'no results' });
  emit('error', { message: 'No Wi-Fi interface found. Enable simulator.' });
  await flush();
  assert.equal(await count(), before);
});

test('a weaker later sighting does not downgrade a stored rogue finding', async () => {
  const id = await recording();
  const bssid = 'AA:BB:CC:00:00:02';
  emit('aps_batch', { aps: [{ bssid, ssid: 'CORP', encryption: 'WPA2',
                               rogue_verdict: 'CONFIRMED', rogue_score: 90 }], total: 1 });
  await flush();
  emit('aps_batch', { aps: [{ bssid, ssid: 'CORP', encryption: 'WPA2',
                               rogue_verdict: 'SUSPECTED', rogue_score: 45 }], total: 1 });
  await flush();
  const rogue = (await getFindings({ mission_id: id })).find(f => f.category === 'rogue_ap');
  assert.ok(rogue, 'no rogue finding was stored');
  assert.equal(rogue.confidence, 'CONFIRMED', 'the later, weaker batch overwrote the verdict');
  useMissionStore.getState().stopMission();
});

test('routing runs with no sonarPing hook at all', () => {
  // The hook is optional so the routing can be exercised without Web Audio.
  // If this throws, the split has leaked a UI dependency back into the router.
  stopRouting?.();
  stopRouting = register({ showToast: hooks.showToast, setConnError: hooks.setConnError });
  assert.doesNotThrow(() => emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:06', encryption: 'OPEN' }));
  assert.ok(useMissionStore.getState().accessPoints.has('AA:BB:CC:DD:EE:06'));
});

// ── GPS ────────────────────────────────────────────────────────────────────

test('a gps_update carries fix quality, not just a position', () => {
  // `satellites` and `hdop` are why this matters: the KPI tile used to show a
  // hardcoded 8 satellites, so a bad fix looked like a good one.
  emit('gps_update', {
    latitude: 13.7, longitude: 100.5, heading: 90, speed: 12, satellites: 6, hdop: 1.8,
  });
  const s = useEngineStore.getState();
  assert.equal(s.latitude, 13.7);
  assert.equal(s.longitude, 100.5);
  assert.equal(s.satellites, 6);
  assert.equal(s.hdop, 1.8);
});

test('standing still keeps writing the track, so a stop is not a GPS dropout', async () => {
  /*
    Fixes were written only on movement, and coverage calls any gap over 30 s
    between rows a dropout: a minute at a traffic light went into the report
    as lost signal. A stationary receiver now re-records the position it is
    already at, every GPS_HEARTBEAT_MS, without adding a step to the track.
  */
  const id = await recording();
  mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-08T00:00:00Z') });
  try {
    const fix = { latitude: 13.7, longitude: 100.5, heading: 0, speed: 0, hdop: 1 };
    settleAt(fix);                                 // settled: the first step
    for (let s = 0; s < 6; s++) {                  // a minute stopped, a fix every 10 s
      mock.timers.tick(10_000);
      emit('gps_update', { ...fix, latitude: 13.70001 });  // ~1 m of scatter
    }
    await flush();
    const db = await getDb();
    const rows = await db.select('SELECT latitude FROM gps_logs WHERE mission_id = $1', [id]);
    assert.ok(rows.length >= 6, `only ${rows.length} row(s) for a minute stationary`);
    assert.ok(rows.every(r => r.latitude === 13.7), 'the heartbeat repeats the accepted position, not the scatter');
    const { pathCoords } = useMissionStore.getState();
    assert.ok(pathCoords.every(([lon, lat]) => lon === 100.5 && lat === 13.7), 'no step was added to the track');
  } finally {
    mock.timers.reset();
    useMissionStore.getState().stopMission();
  }
});

test('a 45 s stop leaves no gap of over 30 s in the in-memory track', async () => {
  /*
    The heartbeat reached gps_logs but not the in-memory track, which only grew
    on movement: a red light longer than 30 s was drawn as a dashed "no position
    recorded" bridge, dropped from the debrief distance, and archived as a GPS
    dropout the PDF did not have.
  */
  await recording();
  mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-15T00:00:00Z') });
  try {
    const fix = { latitude: 13.7, longitude: 100.5, heading: 0, speed: 0, hdop: 1 };
    settleAt(fix);
    const movedAt = useMissionStore.getState().lastMovedAt;
    for (let s = 0; s < 9; s++) {                 // 45 s at the light, a fix every 5 s
      mock.timers.tick(5_000);
      emit('gps_update', fix);
    }
    assert.equal(useMissionStore.getState().lastMovedAt, movedAt, 'a heartbeat counted as movement');
    mock.timers.tick(1_000);
    emit('gps_update', { ...fix, latitude: 13.7002 });  // ~22 m: driving off
    const { pathCoords, pathTimes } = useMissionStore.getState();
    assert.equal(pathTimes.length, pathCoords.length, 'the track lost its times');
    assert.ok(pathCoords.length >= 2);
    for (let i = 1; i < pathTimes.length; i++) {
      assert.ok((pathTimes[i] - pathTimes[i - 1]) / 1000 <= 30,
        `${(pathTimes[i] - pathTimes[i - 1]) / 1000} s between two points of the track: read as a dropout`);
    }
  } finally {
    mock.timers.reset();
    useMissionStore.getState().stopMission();
  }
});

test('nothing is recorded until the GPS settles, and the top bar is told meanwhile', async () => {
  /*
    The first fix of a survey became its S marker however the receiver was
    converging. The route now waits for SETTLE_FIXES fixes that agree; the
    vehicle marker and the readouts do not wait.
  */
  const id = await recording();
  mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-13T00:00:00Z') });
  try {
    assert.equal(useMissionStore.getState().gpsSettling, true, 'a new mission starts unsettled');
    // Converging: a 40 m jump, then fixes that agree.
    emit('gps_update', { latitude: 13.7004, longitude: 100.5, heading: 0, hdop: 1.2, satellites: 9 });
    for (let i = 0; i < SETTLE_FIXES - 1; i++) {
      mock.timers.tick(1000);
      emit('gps_update', { latitude: 13.7, longitude: 100.5, heading: 0, hdop: 1.2, satellites: 9 });
    }
    await flush();
    const db = await getDb();
    assert.equal((await db.select('SELECT id FROM gps_logs WHERE mission_id = $1', [id])).length, 0,
      'a fix was recorded before the receiver settled');
    assert.equal(useMissionStore.getState().pathCoords.length, 0);
    assert.equal(useMissionStore.getState().gpsSettling, true);
    assert.equal(useEngineStore.getState().latitude, 13.7, 'the readouts follow every fix');

    mock.timers.tick(1000);
    emit('gps_update', { latitude: 13.7, longitude: 100.5, heading: 0, hdop: 1.2, satellites: 9 });
    await flush();
    const rows = await db.select('SELECT latitude, hdop, satellites FROM gps_logs WHERE mission_id = $1', [id]);
    assert.deepEqual(rows.map(r => [r.latitude, r.hdop, r.satellites]), [[13.7, 1.2, 9]],
      'the first point is a settled fix, with its HDOP and satellites (migration 026)');
    assert.equal(useMissionStore.getState().gpsSettling, false);
    assert.deepEqual(useMissionStore.getState().pathTimes, [Date.parse('2026-12-13T00:00:05Z')],
      'the point carries its time, for the maps to break the line by');
  } finally {
    mock.timers.reset();
    useMissionStore.getState().stopMission();
  }
});

test('a pause starts the settling again, and is noted on the route', async () => {
  const id = await recording();
  mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-13T01:00:00Z') });
  try {
    settleAt({ latitude: 13.7, longitude: 100.5, hdop: 1 });
    mock.timers.tick(1000);
    useMissionStore.getState().notePathPause();
    mock.timers.tick(5000);
    useMissionStore.getState().notePathPause();
    mock.timers.tick(1000);
    emit('gps_update', { latitude: 13.701, longitude: 100.5, hdop: 1 });
    assert.equal(useMissionStore.getState().gpsSettling, true, 'the first fix after a pause is settling again');
    assert.equal(useMissionStore.getState().pathCoords.length, 1);
    for (let i = 1; i < SETTLE_FIXES; i++) {
      mock.timers.tick(1000);
      emit('gps_update', { latitude: 13.701, longitude: 100.5, hdop: 1 });
    }
    const s = useMissionStore.getState();
    assert.equal(s.pathCoords.length, 2);
    assert.equal(s.pathPauses.length, 2);
    assert.ok(s.pathPauses[0] > s.pathTimes[0] && s.pathPauses[1] < s.pathTimes[1],
      'the pause lies between the two points, so the line is not joined across it');
    await flush();
    const db = await getDb();
    assert.equal((await db.select('SELECT id FROM gps_logs WHERE mission_id = $1', [id])).length, 2);
  } finally {
    mock.timers.reset();
    useMissionStore.getState().stopMission();
  }
});

// ── Engine state ───────────────────────────────────────────────────────────

test('a pong marks the engine connected', () => {
  useEngineStore.getState().setConnected(false);
  emit('pong');
  assert.equal(useEngineStore.getState().connected, true);
});

test('a disconnect marks it offline rather than leaving the last state showing', () => {
  useEngineStore.getState().setConnected(true);
  emit('disconnected');
  assert.equal(useEngineStore.getState().connected, false);
});

test('a disconnect mid-sweep ends the sweep as interrupted instead of leaving it running', async () => {
  // The replacement engine never sends intrusion_complete for the old one's
  // sweep, so the page sat on HALT SCAN and the session was never completed.
  const db = await getDb();
  await db.execute(
    "INSERT INTO scan_sessions (id, subnet, scan_mode) VALUES ('S-CUT', '10.0.0.0/24', 'QUICK')");
  useIntrusionStore.getState().reset();
  useIntrusionStore.setState({ isActive: true, currentSessionId: 'S-CUT',
                               hosts: { '10.0.0.5': { ip: '10.0.0.5', open_ports: [] } } });
  usePassiveSigintStore.getState().setActive(true);
  emit('disconnected');
  await flush();
  const s = useIntrusionStore.getState();
  assert.equal(s.isActive, false);
  assert.equal(s.interrupted, true);
  // Its coverage is what was probed before the disconnect: archived as stopped.
  assert.equal(s.sweepAborted, true);
  assert.ok(s.hosts['10.0.0.5'], 'what it had found is kept');
  assert.equal(usePassiveSigintStore.getState().isActive, false);
  const [row] = await db.select("SELECT completed_at, host_count FROM scan_sessions WHERE id = 'S-CUT'");
  assert.ok(row.completed_at, 'the session row was left open');
  assert.equal(row.host_count, 1);
});

test('a subnet with no SSID at START takes the one the network context names now', async () => {
  // START read a context that may be stale and stored null; the `in` check took
  // that null over the context the engine had sent since.
  const db = await getDb();
  await db.execute(
    "INSERT INTO scan_sessions (id, subnet, scan_mode) VALUES ('S-SSID', '10.0.0.0/24', 'QUICK')");
  useIntrusionStore.getState().reset();
  useIntrusionStore.setState({ isActive: true, currentSessionId: 'S-SSID', currentScanMode: 'QUICK',
                               subnetSsids: { '10.0.0.0/24': null, '10.1.0.0/24': null } });
  const saved = useEngineStore.getState().netContext;
  useEngineStore.setState({ netContext: {
    connected: true, ssid: 'Office', interface: 'Wi-Fi', local_ip: '10.0.0.7', subnet: '10.0.0.0/24',
    wireless_adapters: [{ interface: 'Wi-Fi', guid: 'g', description: 'Wi-Fi', connected: true, ssid: 'Office',
                          bssid: null, local_ip: '10.0.0.7', cidr: null, default_route: true }],
  } });
  try {
    emit('intrusion_subnets_found', { subnets: ['10.0.0.0/24', '10.1.0.0/24'] });
    await flush();
    await flush();
    const [row] = await db.select("SELECT subnet, subnets FROM scan_sessions WHERE id = 'S-SSID'");
    assert.equal(row.subnet, '10.0.0.0/24 [Office]');
    assert.deepEqual(JSON.parse(row.subnets),
      [{ cidr: '10.0.0.0/24', ssid: 'Office' }, { cidr: '10.1.0.0/24', ssid: null }]);
  } finally {
    useEngineStore.setState({ netContext: saved });
  }
});

test('a disconnect mid-join ends the join instead of leaving CONNECTING… for ever', () => {
  /*
    The join state was cleared only by the engine's own completion or error
    event, which the replacement engine never sends for the old one's join, so
    CONNECT & AUDIT stayed on CONNECTING… and disabled.
  */
  useEngineStore.setState({ join: { status: 'joining', ssid: 'CORP', stage: 'connect', result: null, error: null } });
  emit('disconnected');
  const join = useEngineStore.getState().join;
  assert.equal(join.status, 'failed');
  assert.equal(join.ssid, 'CORP');
  assert.match(join.error ?? '', /engine disconnected/i);
  assert.ok(toasts.some(t => /join/i.test(t.message) && /interrupted/i.test(t.message)));
});

test('a disconnect ends a web exposure run that was still going', () => {
  useAuditResultsStore.getState().clear();
  emit('web_exposure_started', { target: '10.0.0.8', port: 80 });
  emit('disconnected');
  const run = useAuditResultsStore.getState().webExposure['10.0.0.8:80'];
  assert.equal(run.state, 'ERROR');
  assert.match(run.message ?? '', /engine disconnected/i);
});

test('a disconnect mid-survey is written down and shows the survey paused, not still scanning', async () => {
  /*
    The disconnect handler ended the LAN sweep, the join and web checks, and
    left a recording survey alone: SCANNING and FIX stayed on screen with the
    last coordinates, and the report had a hole with no reason given.
  */
  const id = await recording();
  useEngineStore.getState().setScanning(true);
  useEngineStore.getState().setGpsLocked(true);
  const pausesBefore = useMissionStore.getState().pathPauses.length;
  emit('disconnected');
  await flush();
  assert.equal(useEngineStore.getState().scanning, false);
  assert.equal(useEngineStore.getState().gpsLocked, false);
  assert.equal(useMissionStore.getState().activeMission?.id, id, 'the mission stays open to be resumed');
  assert.equal(useMissionStore.getState().pathPauses.length, pausesBefore + 1, 'the route is broken across it');
  const db = await getDb();
  const rows = await db.select('SELECT kind, detail FROM mission_events WHERE mission_id = $1', [id]);
  assert.deepEqual(rows.map(r => r.kind), ['SCAN_ABORTED']);
  assert.match(rows[0].detail, /engine stopped/i);
  assert.ok(toasts.some(t => /the survey/.test(t.message) && /interrupted/i.test(t.message)));
  useMissionStore.getState().stopMission();
});

test('a disconnect while a survey is paused records nothing more', async () => {
  const id = await recording();
  useEngineStore.getState().setScanning(false);
  emit('disconnected');
  await flush();
  const db = await getDb();
  const rows = await db.select('SELECT kind FROM mission_events WHERE mission_id = $1', [id]);
  assert.deepEqual(rows, []);
  useMissionStore.getState().stopMission();
});

// ── A survey resumes by itself when the engine comes back (v2.1.5) ──────────

const engineNow = () => liveChildren()[0];
const commands = () => engineNow().written.map(l => JSON.parse(l)).filter(c => /_scan$/.test(c.cmd));
const until = async (check, ms = 5000) => {
  const end = Date.now() + ms;
  while (!check()) {
    assert.ok(Date.now() < end, `not within ${ms} ms: ${check}`);
    await new Promise(r => setTimeout(r, 10));
  }
};
/** End the engine process and wait for the one `ipc.ts` starts in its place. */
async function crash() {
  const old = engineNow();
  old.command.handlers.close();
  await until(() => engineNow() && engineNow() !== old && engineIPC.connected);
}
/** A mission started as START SCAN does. */
async function surveying(config = {}) {
  await until(() => engineIPC.connected);
  useMissionStore.getState().stopMission();
  useEngineStore.getState().setConfig({ comPort: 'COM7', baudRate: 4800, interfaceName: 'USB adapter', emulateHardware: false, ...config });
  await startSurvey();
  return useMissionStore.getState().activeMission.id;
}

test('an engine that died mid-survey is given the same survey again, and the gap is recorded', async () => {
  const id = await surveying();
  const first = commands().at(-1);
  // The receiver was found on another port meanwhile.
  emit('gps_error', { message: 'found', recovered: true, reconnected: true, port: 'COM9' });
  await crash();
  assert.match(toasts.map(t => t.message).join('\n'), /The survey resumes by itself once the engine is back\./);
  assert.deepEqual(commands(), [], 'nothing is sent before the engine says it is ready');
  emit('ready', { version: 'x' });
  await until(() => commands().length === 1);
  assert.deepEqual(commands()[0].data, { ...first.data, com_port: 'COM9' }, 'same mission, mode, adapter and GPS settings');
  assert.equal(first.data.mission_id, id);
  assert.equal(useEngineStore.getState().scanning, false, 'not shown as scanning before the engine says so');
  emit('scan_started', { mission_id: id });
  assert.equal(useEngineStore.getState().scanning, true);
  const rows = await eventsOf(id);
  assert.deepEqual(rows.map(r => [r.kind, r.detail]), [
    ['SCAN_ABORTED', 'The engine stopped while the survey was recording; nothing was recorded until it was resumed.'],
    ['RESUMED', 'Resumed by the app after the engine restarted.']]);
  assert.equal(useMissionStore.getState().pathPauses.length, 2, 'the route is not joined across it');
  assert.match(toasts.at(-1).message, /resumed by itself\. Nothing was recorded for \d+ s\./);
  await endSurvey();
});

test('a survey the operator paused, or ended, is not resumed when the engine comes back', async () => {
  const id = await surveying();
  pauseSurvey();
  // A status answered before the pause took effect says scanning for a moment more.
  emit('status', { scanning: true });
  await crash();
  emit('ready');
  await flush();
  assert.deepEqual(commands(), []);
  assert.ok(toasts.some(t => /The survey is PAUSED: press RESUME/.test(t.message)));
  assert.ok(!(await eventsOf(id)).some(r => r.kind === 'RESUMED'));

  await resumeSurvey();
  const old = engineNow();
  old.command.handlers.close();
  await endSurvey();
  await until(() => engineNow() && engineNow() !== old && engineIPC.connected);
  emit('ready');
  await flush();
  assert.deepEqual(commands(), [], 'ended while the engine was away');
});

test('an engine that keeps dying is resumed three times in ten minutes, then left to the operator', async () => {
  const id = await surveying();
  // The first two tests spent attempts of their own; ten minutes later they do not count.
  const realNow = Date.now;
  const later = AUTO_RESUME_WINDOW_MS + 60_000;
  Date.now = () => realNow() + later;
  try {
    for (let i = 0; i < AUTO_RESUME_LIMIT; i++) {
      await crash();
      emit('ready');
      await until(() => commands().length === 1);
      emit('scan_started', { mission_id: id });
    }
    toasts = [];
    await crash();
    emit('ready');
    await flush();
    assert.deepEqual(commands(), [], 'not a fourth time');
    assert.equal(useEngineStore.getState().scanning, false);
    assert.ok(toasts.some(t => /engine keeps stopping.*PAUSED: press RESUME/s.test(t.message)));
    // The operator still can.
    await resumeSurvey();
    assert.equal(useEngineStore.getState().scanning, true);
    assert.equal((await eventsOf(id)).at(-1).detail, 'Resumed by the operator.');
  } finally {
    Date.now = realNow;
    await endSurvey();
  }
});

/** Run `fn` `n` windows from now, so the resumes other tests used up do not count. */
async function laterOn(n, fn) {
  const realNow = Date.now;
  Date.now = () => realNow() + AUTO_RESUME_WINDOW_MS * n;
  try { await fn(); } finally { Date.now = realNow; }
}

test('a survey resumed by itself scans at the interval now set, with the adapter it was running', async () => {
  const id = await surveying({ scanInterval: 3 });
  // As the slider in Settings does, during the survey and again while the engine is away.
  const slide = (scanInterval) => { useEngineStore.getState().setConfig({ scanInterval }); scanIntervalMoved(scanInterval); };
  slide(1);
  const sent = () => engineNow().written.map(l => JSON.parse(l)).filter(c => c.cmd === 'set_scan_interval').map(c => c.data.scan_interval);
  await until(() => sent().length === 1);
  useEngineStore.getState().setConfig({ interfaceName: 'Built-in' });  // for the next START or RESUME
  await laterOn(3, async () => {
    await crash();
    slide(2);
    assert.deepEqual(sent(), [], 'no engine to tell');
    emit('ready');
    await until(() => commands().length === 1);
  });
  assert.deepEqual([commands()[0].data.scan_interval, commands()[0].data.interface_name], [2, 'USB adapter']);
  // Asked to start and not yet started: the change follows the command.
  slide(4);
  await until(() => sent().length === 1);
  emit('scan_started', { mission_id: id });
  pauseSurvey();
  slide(5);
  await resumeSurvey();
  assert.deepEqual([commands().at(-1).data.scan_interval, commands().at(-1).data.interface_name], [5, 'Built-in']);
  await endSurvey();
});

// ── PAUSE and RESUME before the engine has answered (v2.1.5 candidate) ──────

const scanning = () => useEngineStore.getState().scanning;
/** A survey the engine has started. */
async function started() {
  const id = await surveying();
  emit('scan_started', { mission_id: id });
  return id;
}

test('the answer to an earlier PAUSE does not pause the survey resumed since', async () => {
  const id = await started();
  pauseSurvey();
  askStatus();
  await resumeSurvey();
  emit('scan_stopped', { total_aps: 1 });
  assert.equal(scanning(), true);
  emit('status', { scanning: false, wifi_ready: true });
  assert.equal(scanning(), true, 'a status asked for before RESUME is about the run before');
  emit('scan_started', { mission_id: id });
  assert.equal(scanning(), true);
  askStatus();
  emit('status', { scanning: false });
  assert.equal(scanning(), false, 'one asked for since is the truth');
  await endSurvey();
});

test('an engine that dies before it has answered the stop is resumed, and the stop written down', async () => {
  for (const answered of [false, true]) {
    const id = await started();
    pauseSurvey();
    await resumeSurvey();
    if (answered) emit('scan_stopped', { total_aps: 1 });
    await laterOn(answered ? 7 : 5, async () => {
      await crash();
      emit('ready');
      await until(() => commands().length === 1);
      emit('scan_started', { mission_id: id });
    });
    assert.deepEqual((await eventsOf(id)).filter(e => !/clock was set back/.test(e.detail)).map(e => e.kind),
      ['PAUSED', 'RESUMED', 'SCAN_ABORTED', 'RESUMED']);
    await endSurvey();
  }
});

test('a stop that was the last word stops: PAUSE alone, PAUSE again, and a scan that ended by itself', async () => {
  const id = await started();
  pauseSurvey();
  await resumeSurvey();
  pauseSurvey();
  emit('scan_stopped', {});
  emit('scan_started', { mission_id: id });
  assert.equal(scanning(), false, 'a second PAUSE is still to be answered');
  emit('scan_stopped', {});
  assert.equal(scanning(), false);

  // The run resumed is up, and dies: its own end, written down.
  await resumeSurvey();
  emit('scan_started', { mission_id: id });
  emit('scan_stopped', { aborted: true });
  assert.equal(scanning(), false);
  assert.equal((await eventsOf(id)).at(-1).kind, 'SCAN_ABORTED');

  // The run before dies as PAUSE is pressed: RESUME has started another since.
  await resumeSurvey();
  emit('scan_started', { mission_id: id });
  pauseSurvey();
  await resumeSurvey();
  emit('scan_stopped', { aborted: true });
  emit('scan_stopped', {});
  emit('scan_started', { mission_id: id });
  assert.equal(scanning(), true);
  assert.equal((await eventsOf(id)).at(-1).kind, 'RESUMED', 'not "stopped by itself and was not resumed"');
  // Nobody asked for this one.
  emit('scan_stopped', {});
  assert.equal(scanning(), false);
  await endSurvey();
});

test('an engine that dies as RESUME is sent leaves the survey PAUSED, not SCANNING', async () => {
  const id = await started();
  pauseSurvey();
  const old = engineNow();
  const said = [];
  globalThis.window = { dispatchEvent: e => said.push(e.detail.message) };
  try {
    // The host takes the command, and the engine is gone before the app hears that it did.
    engineIPC.send = async function (...a) {
      await Object.getPrototypeOf(this).send.apply(this, a);
      old.command.handlers.close();
    };
    await resumeSurvey();
  } finally {
    delete engineIPC.send;
    delete globalThis.window;
  }
  assert.equal(scanning(), false);
  assert.match(said.join(), /^Could not resume, so the survey stays PAUSED/);
  assert.ok(!(await eventsOf(id)).some(e => e.kind === 'RESUMED'));
  await until(() => engineNow() && engineNow() !== old && engineIPC.connected);
  await endSurvey();
});

test('END MISSION stops a survey that resumed while the panel was open', async () => {
  await surveying();
  await endSurvey();
  await until(() => commands().at(-1)?.cmd === 'stop_scan');
  assert.equal(useEngineStore.getState().scanning, false);
  assert.equal(useMissionStore.getState().activeMission, null);
});

test('when the engine is not coming back, an open survey is said to be paused and how to keep it', () => {
  useMissionStore.getState().startMission({ id: 'M-OPEN', name: 'M' });
  emit('reconnect_failed', { attempts: 10 });
  assert.match(connErrors.at(-1), /The survey is PAUSED: END MISSION keeps what was recorded, then restart LOCKON EWAC\./);
  useMissionStore.getState().stopMission();
});

test('a survey is named for the operator\'s own date', async () => {
  // 00:30 on 5 March in a zone east of Greenwich is still 4 March in UTC.
  const zone = process.env.TZ;
  process.env.TZ = 'Asia/Bangkok';
  mock.timers.enable({ apis: ['Date'], now: Date.UTC(2026, 2, 4, 17, 30) });
  try {
    await startSurvey();
  } finally {
    mock.timers.reset();
    if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone;
  }
  assert.equal(useMissionStore.getState().activeMission.name, 'WARDESK-2026-03-05');
  await endSurvey();
});

test('a disconnect with nothing running does not report an interrupted join', () => {
  useEngineStore.setState({ join: { status: 'done', ssid: 'CORP', stage: null, result: null, error: null } });
  emit('disconnected');
  assert.equal(useEngineStore.getState().join.status, 'done');
});

test('a ready event records the build stamp, which is what names a sidecar', () => {
  /*
    "0.1.0" names every build ever made. The git describe and the build time are
    what let a severity in a report be traced to the software that produced it,
    and the store field existed for a while with nothing writing to it.
  */
  emit('ready', {
    version: '0.1.0',
    build: {
      version: '0.1.0', frozen: true, built_at: '2026-09-29T08:23:10+00:00',
      git_describe: '19fc107', python: '3.13.5', bundle_dir: null,
    },
  });
  const build = useEngineStore.getState().engineBuild;
  assert.ok(build, 'the build stamp was dropped');
  assert.equal(build.git_describe, '19fc107');
  assert.equal(build.frozen, true);
});

// ── Intrusion ──────────────────────────────────────────────────────────────

test('intrusion progress reaches the intrusion store with all three numbers', () => {
  /*
    Three separate figures, and the report reads all of them: a percentage is
    not enough to state what the sweep covered. `progress` is a number, so a
    truthiness check would pass on a store that recorded nothing — assert the
    values.
  */
  emit('intrusion_progress', { progress: 37, scanned: 94, total: 254 });
  const s = useIntrusionStore.getState();
  assert.equal(s.progress, 37);
  assert.equal(s.scannedCount, 94);
  assert.equal(s.totalCount, 254);
});

test('a host found during a sweep is keyed by address, so a re-sighting is one host', () => {
  // `hosts` is keyed on the IP, which is what makes this true by construction —
  // the test is here so a change to a list would have to justify itself.
  emit('intrusion_host_found', { ip: '10.0.0.5', hostname: 'nas', open_ports: [] });
  emit('intrusion_host_found', { ip: '10.0.0.5', hostname: 'nas-renamed', open_ports: [] });
  const hosts = useIntrusionStore.getState().hosts;
  assert.equal(Object.keys(hosts).filter(ip => ip === '10.0.0.5').length, 1);
  assert.equal(hosts['10.0.0.5'].hostname, 'nas-renamed', 'the later sighting wins');
});

/*
  Events from a sweep that is no longer the current one.

  A DEEP sweep's workers finish their probes seconds after STOP. A RE-SCAN of
  another subnet started meanwhile received those hosts, saved them under its
  own session and archived them as site B's; a late intrusion_complete from the
  old run ended the new one. The engine now echoes the session id the page sent
  with start_intrusion, and the router drops what does not match.
*/
test('when the retries run out, the banner says what to do next', () => {
  // It stayed on "Reconnecting... (attempt 10)" for good, with no next step.
  emit('reconnect_failed', { attempts: 10 });
  const last = connErrors.at(-1) ?? '';
  assert.match(last, /Restart LOCKON EWAC/);
  assert.match(last, /ewac-engine\.log/);
});

test('a start that fails gives its reason one full stop, then says what to do next', () => {
  // Item 13 of the review of v2.1.3: a reason with a full stop of its own was
  // given a second, "…specified.. Restart". Windows' own messages end with one.
  emit('spawn_failed', { message: 'The system cannot find the file specified.', attempt: 1 });
  assert.match(connErrors.at(-1) ?? '',
    /^Engine failed to start: The system cannot find the file specified\. Restart LOCKON EWAC; log: .*ewac-engine\.log$/);
});

test('a host from an earlier sweep does not land in the current one', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'DEEP');
  const current = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_host_found', { ip: '10.9.9.9', open_ports: [], session_id: 'SCAN-1' });
  emit('intrusion_host_found', { ip: '10.0.0.7', open_ports: [], session_id: current });
  const hosts = useIntrusionStore.getState().hosts;
  assert.equal(hosts['10.9.9.9'], undefined, 'a host from the stopped sweep was added');
  assert.ok(hosts['10.0.0.7'], 'a host from the current sweep was dropped');
});

test('an earlier sweep finishing does not end the current one', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  emit('intrusion_complete', { aborted: true, host_count: 3, session_id: 'SCAN-1' });
  assert.equal(useIntrusionStore.getState().isActive, true);
  emit('intrusion_complete', { host_count: 0, session_id: useIntrusionStore.getState().currentSessionId });
  assert.equal(useIntrusionStore.getState().isActive, false);
});

test('a halted sweep finishing after the next one started still gets its full host count', async () => {
  /*
    HALT records the count on screen at the click. A host the engine had already
    sent is saved after it, and once the next sweep has started the halted run's
    completion was dropped whole, so the row kept the short count.
  */
  const db = await getDb();
  await db.execute(
    "INSERT INTO scan_sessions (id, subnet, scan_mode) VALUES ('S-HALT', '10.0.0.0/24', 'DEEP')");
  useIntrusionStore.getState().reset();
  useIntrusionStore.setState({ isActive: true, currentSessionId: 'S-HALT' });
  emit('intrusion_host_found', { ip: '10.0.0.5', open_ports: [], session_id: 'S-HALT' });
  await flush();
  // HALT: the count at the click.
  await db.execute(
    "UPDATE scan_sessions SET completed_at = datetime('now'), host_count = 1 WHERE id = 'S-HALT'");
  useIntrusionStore.getState().stopIntrusion();
  // A host already on its way, handled after the click.
  emit('intrusion_host_found', { ip: '10.0.0.6', open_ports: [], session_id: 'S-HALT' });
  await flush();
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  const next = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_complete', { aborted: true, scanned_count: 2, session_id: 'S-HALT' });
  await flush();
  const [row] = await db.select("SELECT host_count FROM scan_sessions WHERE id = 'S-HALT'");
  assert.equal(row.host_count, 2);
  const s = useIntrusionStore.getState();
  assert.equal(s.currentSessionId, next);
  assert.equal(s.isActive, true, 'the halted run ended the current sweep');
  assert.equal(s.sweepAborted, false, 'the halted run marked the current sweep stopped');
});

/*
  How a sweep ended is kept with its row (the review of the v2.1.5 candidate,
  item 2). `completed_at` is written whatever ended it, so nothing in the row
  told a stopped sweep from a finished one.
*/
const endOf = async id => {
  const db = await getDb();
  const [row] = await db.select('SELECT probed_ports, completed_at, host_count FROM scan_sessions WHERE id = $1', [id]);
  assert.ok(row.completed_at, 'the end time is written however the sweep ended');
  return recordedEnd(row);
};
const running = async id => {
  await createSession(id, '192.0.2.0/24', 'QUICK');
  useIntrusionStore.getState().reset();
  useIntrusionStore.setState({ isActive: true, currentSessionId: id, targetSubnet: '192.0.2.0/24' });
};
const scope = (subnet, over = {}) => ({
  subnet, addresses_in_range: 254, addresses_probed: 40, scan_mode: 'QUICK', discovery: 'ARP', caveat: '', ...over,
});

test('a sweep the engine says it aborted is recorded as stopped, with the subnets it had finished', async () => {
  await running('S-ABORT');
  emit('intrusion_scope', scope('192.0.2.0/24', { session_id: 'S-ABORT' }));
  emit('intrusion_scope', scope('198.51.100.0/24', { session_id: 'S-ABORT', addresses_not_reached: 0, finished: true }));
  emit('intrusion_scope', scope('192.0.2.0/24', { session_id: 'S-ABORT', addresses_probed: 8, addresses_not_reached: 32, aborted: true }));
  emit('intrusion_complete', { aborted: true, scanned_count: 8, session_id: 'S-ABORT' });
  await flush();
  assert.deepEqual(await endOf('S-ABORT'),
    { stopped: true, finished: ['198.51.100.0/24'], unfinished: ['192.0.2.0/24'] });
});

test('a sweep that ran to its end is recorded as not stopped', async () => {
  await running('S-FULL');
  emit('intrusion_scope', scope('192.0.2.0/24', { session_id: 'S-FULL', addresses_not_reached: 0, finished: true }));
  emit('intrusion_complete', { scanned_count: 40, session_id: 'S-FULL' });
  await flush();
  assert.deepEqual(await endOf('S-FULL'), { stopped: false, finished: ['192.0.2.0/24'], unfinished: [] });
});

test('a subnet that stopped on an error in a sweep that went on is recorded as unfinished', async () => {
  await running('S-STALL');
  emit('intrusion_scope', scope('192.0.2.0/24', { session_id: 'S-STALL', addresses_not_reached: 0, finished: true }));
  emit('intrusion_scope', scope('198.51.100.0/24', { session_id: 'S-STALL', addresses_probed: 5, addresses_not_reached: 35, error: 'no address finished in 120 s' }));
  emit('intrusion_complete', { scanned_count: 40, session_id: 'S-STALL' });
  await flush();
  assert.deepEqual(await endOf('S-STALL'),
    { stopped: false, finished: ['192.0.2.0/24'], unfinished: ['198.51.100.0/24'] });
});

test('a sweep cut by a disconnect, or that never started, is recorded as stopped', async () => {
  await running('S-GONE');
  emit('disconnected');
  await flush();
  assert.equal((await endOf('S-GONE')).stopped, true);

  await running('S-NEVER');
  emit('intrusion_complete', { aborted: false, not_started: true, scanned_count: 0, host_count: 0, session_id: 'S-NEVER' });
  await flush();
  assert.deepEqual(await endOf('S-NEVER'), { stopped: true, finished: [], unfinished: [] });
});

test('a halted sweep stays recorded as stopped when its own completion follows', async () => {
  await running('S-HALTED');
  useIntrusionStore.getState().stopIntrusion();
  useIntrusionStore.getState().markSweepAborted();
  // The run had drained as STOP was pressed, so the engine does not call it aborted.
  emit('intrusion_complete', { scanned_count: 40, session_id: 'S-HALTED' });
  await flush();
  assert.equal((await endOf('S-HALTED')).stopped, true);
});

test('a host whose banner ends in half a surrogate pair is stored with its ports and findings', async () => {
  /*
    A device on the audited LAN answered GET / on 9200 with
    `{"version":{"number":"1.4.2\udc80"}}`, and the banner kept the lone
    surrogate. The Tauri IPC refuses any invoke carrying one (serde_json), so
    the host, its ports and its findings were never written: the live list
    showed the host and Scan History and Sweep Comparison did not. The stubs
    refuse such a write as the IPC does, so this fails where the app did.
  */
  const db = await getDb();
  await db.execute("INSERT INTO scan_sessions (id, subnet, scan_mode) VALUES ('S-ES', '192.0.2.0/24', 'DEEP')");
  useIntrusionStore.getState().reset();
  useIntrusionStore.setState({ isActive: true, currentSessionId: 'S-ES' });
  emit('intrusion_host_found', {
    ip: '192.0.2.10', hostname: 'Unknown Host (10)', os: 'Linux/Unix', mac: '00:00:5E:00:53:10',
    vendor: null, is_gateway: false, session_id: 'S-ES',
    open_ports: [{
      port: 9200, service: 'Elasticsearch', banner: 'Elasticsearch 1.4.2\udc80',
      service_name: 'Elasticsearch', service_version: '1.4.2',
      cves: [{ cve: 'CVE-2015-1427', severity: 'CRITICAL', description: 'Groovy sandbox escape' }],
    }],
  });
  await flush();

  const [host] = await getSessionHosts('S-ES');
  assert.ok(host, 'the host never reached the database');
  assert.equal(host.ports.length, 1);
  assert.equal(host.ports[0].banner, 'Elasticsearch 1.4.2\uFFFD');
  const cve = (await getFindings({ session_id: 'S-ES' })).find(f => /CVE-2015-1427/.test(f.rationale ?? ''));
  assert.ok(cve, 'the CVE finding never reached the database');
  assert.ok(!/\p{Cs}/u.test(cve.rationale), 'a lone surrogate reached the findings table');
});

/*
  A stopped sweep must not look complete.

  The completion event says `aborted: true` when the run was torn down before
  it finished, and nothing read it: the sweep ended exactly as a finished one
  did, and its archive described it as one. A secondary subnet that was cut
  short says so in a second scope event carrying only what changed, and that
  event replaced the first, so `addresses_in_range` and the rest read 0.
*/
test('a later scope event for a subnet updates its record instead of replacing it', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', {
    subnet: '10.20.0.0/24', addresses_in_range: 253, addresses_probed: 40,
    skipped_by_arp_filter: 213, scan_mode: 'QUICK', discovery: 'ARP cache from the primary subnet\'s sweep',
    caveat: 'Additional subnet.', session_id: sid,
  });
  emit('intrusion_scope', {
    subnet: '10.20.0.0/24', addresses_probed: 12, scan_mode: 'QUICK',
    caveat: "This subnet's sweep was stopped after 12 of 40 planned address(es).", session_id: sid,
  });
  const scope = useIntrusionStore.getState().sweepScopes['10.20.0.0/24'];
  assert.equal(scope.addressesInRange, 253, 'the range was wiped by the stop notice');
  assert.equal(scope.skippedByArpFilter, 213);
  assert.equal(scope.discovery, "ARP cache from the primary subnet's sweep");
  assert.equal(scope.addressesProbed, 12, 'the stop notice is what was actually probed');
  assert.match(scope.caveat, /stopped after 12 of 40/);
});

/*
  A figure the engine did not send was stored as `Number(undefined) || 0`: a
  measured zero. The report reads a count as recorded only when it is a number,
  so it could never say "not recorded".
*/
test('a count the engine did not send is stored as not recorded, and a real 0 stays 0', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  const sid = useIntrusionStore.getState().currentSessionId;
  // A secondary subnet that failed before its first scope event: only what it reached.
  emit('intrusion_scope', { subnet: '10.40.0.0/24', addresses_probed: 0, error: 'OSError: x', caveat: 'stopped early', session_id: sid });
  const failed = useIntrusionStore.getState().sweepScopes['10.40.0.0/24'];
  assert.equal(failed.addressesProbed, 0, 'a real 0 was lost');
  assert.equal(failed.addressesInRange, null, 'an unsent range was stored as a measured 0');
  assert.equal(failed.addressesNeverSwept, null, 'an unsent never-swept count was stored as a measured 0');

  emit('intrusion_scope', {
    subnet: '10.50.0.0/24', addresses_in_range: 254, addresses_probed: 0, addresses_never_swept: 0, session_id: sid,
  });
  const quiet = useIntrusionStore.getState().sweepScopes['10.50.0.0/24'];
  assert.equal(quiet.addressesInRange, 254);
  assert.equal(quiet.addressesProbed, 0);
  assert.equal(quiet.addressesNeverSwept, 0);

  // A later partial event, including an explicit null, never erases a known count.
  emit('intrusion_scope', { subnet: '10.50.0.0/24', addresses_in_range: null, addresses_probed: 3, session_id: sid });
  const after = useIntrusionStore.getState().sweepScopes['10.50.0.0/24'];
  assert.equal(after.addressesInRange, 254);
  assert.equal(after.addressesNeverSwept, 0);
  assert.equal(after.addressesProbed, 3);
});

test('a stopped subnet\'s second scope event records what was planned and never reached', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', {
    subnet: '10.60.0.0/24', addresses_in_range: 254, addresses_probed: 40, skipped_by_arp_filter: 214,
    addresses_never_swept: 0, scan_mode: 'QUICK', caveat: 'first', session_id: sid,
  });
  const first = useIntrusionStore.getState().sweepScopes['10.60.0.0/24'];
  assert.equal(first.addressesPlanned, null, 'a finished subnet has no planned figure');
  assert.equal(first.addressesNotReached, null);
  assert.ok(!first.aborted);

  emit('intrusion_scope', {
    subnet: '10.60.0.0/24', addresses_in_range: 254, addresses_probed: 12, skipped_by_arp_filter: 214,
    addresses_never_swept: 0, addresses_planned: 40, addresses_not_reached: 28, aborted: true,
    scan_mode: 'QUICK', caveat: 'stopped after 12 of 40', session_id: sid,
  });
  const s = useIntrusionStore.getState().sweepScopes['10.60.0.0/24'];
  assert.equal(s.addressesProbed, 12);
  assert.equal(s.addressesPlanned, 40);
  assert.equal(s.addressesNotReached, 28);
  assert.equal(s.aborted, true);
  assert.equal(s.addressesInRange, 254);

  // An error event for the subnet afterwards, with no range and no `aborted`, keeps both.
  emit('intrusion_scope', { subnet: '10.60.0.0/24', addresses_in_range: null, addresses_probed: 12, error: 'x', session_id: sid });
  const after = useIntrusionStore.getState().sweepScopes['10.60.0.0/24'];
  assert.equal(after.addressesInRange, 254);
  assert.equal(after.aborted, true);
  assert.equal(after.addressesNotReached, 28);
});

test('an aborted completion marks every scope record of the sweep, and says so', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  useIntrusionStore.setState({ targetSubnet: '10.0.0.0/24' });
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 30, session_id: sid });
  emit('intrusion_scope', { subnet: '10.20.0.0/24', addresses_in_range: 253, addresses_probed: 9, session_id: sid });
  emit('intrusion_complete', { aborted: true, scanned_count: 11, addresses_in_range: 254, session_id: sid });

  const s = useIntrusionStore.getState();
  assert.equal(s.isActive, false);
  assert.equal(s.sweepAborted, true);
  for (const scope of Object.values(s.sweepScopes)) {
    assert.equal(scope.aborted, true, `${scope.subnet} reads as a finished sweep`);
  }
  // The primary subnet's figure becomes what was actually probed before the stop.
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesProbed, 11);
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesInRange, 254);
  assert.ok(toasts.some(t => /stopped before it finished/i.test(t.message)), 'the operator was not told');

  // A secondary subnet's own stop notice arriving afterwards belongs to the same stopped sweep.
  emit('intrusion_scope', { subnet: '10.30.0.0/24', addresses_probed: 0, caveat: 'x', session_id: sid });
  assert.equal(useIntrusionStore.getState().sweepScopes['10.30.0.0/24'].aborted, true);
});

/*
  A DEEP sweep planned 200 of 254 addresses, HALT after about ten, SAVE INTEL:
  the PDF said "Probed 200 / 79%" under "the figures below are what had been
  probed before the stop". The first scope event's figure is the plan, and it
  stayed until the engine's restated scope and the aborted completion arrived
  -- seconds later, or never on a disconnect.
*/
test('a halted sweep holds no probed figure until the engine says what was reached', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'DEEP');
  useIntrusionStore.setState({ targetSubnet: '10.0.0.0/24' });
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 200, session_id: sid });
  emit('intrusion_scope', { subnet: '10.20.0.0/24', addresses_in_range: 253, addresses_probed: 9, session_id: sid });

  // HALT, as the page does it.
  useIntrusionStore.getState().stopIntrusion();
  useIntrusionStore.getState().markSweepAborted();
  let s = useIntrusionStore.getState();
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesProbed, null, 'the plan was kept as the probed figure');
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesPlanned, 200);
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesInRange, 254);
  assert.equal(s.sweepScopes['10.20.0.0/24'].addressesProbed, null);
  assert.equal(s.sweepScopes['10.20.0.0/24'].aborted, true);

  // A late first-scope event for another subnet is a plan too.
  emit('intrusion_scope', { subnet: '10.30.0.0/24', addresses_in_range: 254, addresses_probed: 40, session_id: sid });
  assert.equal(useIntrusionStore.getState().sweepScopes['10.30.0.0/24'].addressesProbed, null);
  assert.equal(useIntrusionStore.getState().sweepScopes['10.30.0.0/24'].addressesPlanned, 40);

  // The engine's restatement is what was reached, and it overwrites the null.
  emit('intrusion_scope', {
    subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 10, addresses_planned: 200,
    addresses_not_reached: 190, aborted: true, session_id: sid,
  });
  emit('intrusion_complete', { aborted: true, scanned_count: 10, session_id: sid });
  s = useIntrusionStore.getState();
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesProbed, 10, 'the completion erased the restated figure');
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesNotReached, 190);
  assert.equal(s.sweepScopes['10.20.0.0/24'].addressesProbed, null, 'nothing said what this one reached');
});

test('an aborted completion with no restated scope gives the primary its reached figure', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  useIntrusionStore.setState({ targetSubnet: '10.0.0.0/24' });
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 30, session_id: sid });
  useIntrusionStore.getState().markSweepAborted();
  emit('intrusion_complete', { aborted: true, scanned_count: 30, session_id: sid });
  assert.equal(useIntrusionStore.getState().sweepScopes['10.0.0.0/24'].addressesProbed, 30);
});

test('a disconnect mid-sweep keeps the last progress count as the primary probed figure, and no plan', () => {
  useIntrusionStore.getState().reset();
  useIntrusionStore.getState().startIntrusion(undefined, 'DEEP');
  useIntrusionStore.setState({ targetSubnet: '10.0.0.0/24' });
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 200, session_id: sid });
  emit('intrusion_scope', { subnet: '10.20.0.0/24', addresses_in_range: 253, addresses_probed: 9, session_id: sid });
  emit('intrusion_progress', { progress: 15, scanned: 30, total: 200, session_id: sid });
  emit('disconnected');
  const s = useIntrusionStore.getState();
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesProbed, 30);
  assert.equal(s.sweepScopes['10.0.0.0/24'].aborted, true);
  assert.equal(s.sweepScopes['10.20.0.0/24'].addressesProbed, null, 'a plan was kept as probed');
});

/*
  A subnet that had finished before a HALT lost its figure for good: the stop
  nulls every planned probed figure until the engine restates it, and the
  engine restated only subnets cut short. It now says a finished subnet
  finished (`finished: true`), and that is kept whether it lands before or
  after the HALT, and whatever the stopped sweep's completion says after it.
*/
test('a subnet that finished before a HALT keeps its figure and is not called stopped', () => {
  const finished = (subnet, n, sid) => ({
    subnet, addresses_in_range: 254, addresses_probed: n, addresses_planned: n,
    addresses_not_reached: 0, finished: true, session_id: sid,
  });
  useIntrusionStore.getState().reset();
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  useIntrusionStore.setState({ targetSubnet: '10.0.0.0/24' });
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 200, session_id: sid });
  emit('intrusion_scope', { subnet: '172.20.0.0/24', addresses_in_range: 254, addresses_probed: 2, session_id: sid });
  emit('intrusion_scope', { subnet: '172.21.0.0/24', addresses_in_range: 254, addresses_probed: 3, session_id: sid });
  // One secondary finished before the HALT.
  emit('intrusion_scope', finished('172.20.0.0/24', 2, sid));
  const before = toasts.length;

  useIntrusionStore.getState().stopIntrusion();
  useIntrusionStore.getState().markSweepAborted();
  // The other's notice was already on its way when HALT was pressed.
  emit('intrusion_scope', finished('172.21.0.0/24', 3, sid));
  emit('intrusion_scope', {
    subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 50, addresses_planned: 200,
    addresses_not_reached: 150, aborted: true, session_id: sid,
  });
  emit('intrusion_complete', { aborted: true, scanned_count: 50, session_id: sid });

  const s = useIntrusionStore.getState().sweepScopes;
  for (const [subnet, n] of [['172.20.0.0/24', 2], ['172.21.0.0/24', 3]]) {
    assert.equal(s[subnet].addressesProbed, n, `${subnet} lost its probed figure`);
    assert.equal(s[subnet].addressesNotReached, 0);
    assert.equal(s[subnet].finished, true);
    assert.ok(!s[subnet].aborted, `${subnet} finished and was called stopped`);
  }
  assert.equal(s['10.0.0.0/24'].addressesProbed, 50);
  assert.equal(s['10.0.0.0/24'].aborted, true);
  assert.ok(!toasts.slice(before).some(t => /172\.2[01]/.test(t.message)), 'a finished subnet fired a scope notice');
});

test('a primary that finished keeps its figure through a HALT or a disconnect', () => {
  for (const end of ['halt', 'disconnect']) {
    useIntrusionStore.getState().reset();
    useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
    useIntrusionStore.setState({ targetSubnet: '10.0.0.0/24' });
    const sid = useIntrusionStore.getState().currentSessionId;
    emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 10, session_id: sid });
    emit('intrusion_scope', { subnet: '172.20.0.0/24', addresses_in_range: 254, addresses_probed: 254, session_id: sid });
    emit('intrusion_progress', { progress: 100, scanned: 10, total: 10, session_id: sid });
    emit('intrusion_scope', {
      subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 10, addresses_planned: 10,
      addresses_not_reached: 0, finished: true, session_id: sid,
    });
    if (end === 'halt') {
      useIntrusionStore.getState().stopIntrusion();
      useIntrusionStore.getState().markSweepAborted();
      emit('intrusion_complete', { aborted: true, scanned_count: 10, session_id: sid });
    } else {
      emit('disconnected');
    }
    const p = useIntrusionStore.getState().sweepScopes['10.0.0.0/24'];
    assert.equal(p.addressesProbed, 10, end);
    assert.equal(p.finished, true, end);
    assert.ok(!p.aborted, `${end}: a finished primary was called stopped`);
    assert.equal(useIntrusionStore.getState().sweepScopes['172.20.0.0/24'].addressesProbed, null, end);
  }
});

/*
  While the run waits for its additional subnets the engine reports progress
  across all of them. Read as the primary's, the bar fell from 100% to 12%, and
  a disconnect recorded the all-subnet count as the primary's probed figure: 34
  probed of a plan of 10.
*/
test('progress across all subnets never moves the bar back or becomes the primary figure', () => {
  useIntrusionStore.getState().reset();
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  useIntrusionStore.setState({ targetSubnet: '10.0.0.0/24' });
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 10, session_id: sid });
  emit('intrusion_scope', { subnet: '172.20.0.0/24', addresses_in_range: 254, addresses_probed: 254, session_id: sid });
  emit('intrusion_progress', { progress: 100, scanned: 10, total: 10, session_id: sid });
  emit('intrusion_progress', { progress: 12, scanned: 34, total: 264, all_subnets: true, session_id: sid });
  let s = useIntrusionStore.getState();
  assert.equal(s.progress, 100, 'the bar went backwards');
  assert.equal(s.scannedCount, 10);
  assert.equal(s.totalCount, 10);
  assert.deepEqual(s.allSubnetsProgress, { scanned: 34, total: 264 });

  emit('disconnected');
  s = useIntrusionStore.getState();
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesProbed, 10, 'the all-subnet count became the primary figure');
  assert.equal(s.sweepScopes['172.20.0.0/24'].addressesProbed, null);

  // A new sweep starts with none.
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  assert.equal(useIntrusionStore.getState().allSubnetsProgress, null);
});

test('a failed ARP read on a full-range DEEP sweep is not called a fallback sample', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'DEEP');
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', {
    subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 254, arp_read_error: 'arp -a timed out',
    discovery: 'full range (DEEP ignores the ARP pre-filter)', scan_mode: 'DEEP', session_id: sid,
  });
  const said = toasts.filter(t => /10\.0\.0\.0\/24/.test(t.message));
  assert.equal(said.length, 1);
  assert.doesNotMatch(said[0].message, /unsurveyed|fallback sample/);
  assert.match(said[0].message, /ARP table could not be read/);
  assert.match(said[0].message, /whole range was probed directly/);

  // A QUICK sweep's failure is still the fallback sample it was.
  emit('intrusion_scope', {
    subnet: '10.1.0.0/24', addresses_in_range: 254, addresses_probed: 2, arp_read_error: 'arp -a timed out',
    discovery: 'ARP cache after a UDP ping sweep', scan_mode: 'QUICK', session_id: sid,
  });
  assert.ok(toasts.some(t => /10\.1\.0\.0\/24/.test(t.message) && /unsurveyed/.test(t.message)));
});

test('the restated scope after a stop does not re-fire the scope notices with a false reason', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.2.0.0/24', addresses_in_range: 254, addresses_probed: 40, addresses_never_swept: 0, session_id: sid });
  emit('intrusion_scope', {
    subnet: '10.3.0.0/24', addresses_in_range: 254, addresses_probed: 2, arp_read_error: 'arp -a timed out',
    discovery: 'ARP cache after a UDP ping sweep', session_id: sid,
  });
  const before = toasts.length;

  // HALT. The engine restates each subnet with what it reached.
  useIntrusionStore.getState().markSweepAborted();
  emit('intrusion_scope', {
    subnet: '10.2.0.0/24', addresses_in_range: 254, addresses_probed: 0, addresses_never_swept: 0,
    addresses_planned: 40, addresses_not_reached: 40, aborted: true, session_id: sid,
  });
  emit('intrusion_scope', {
    subnet: '10.3.0.0/24', addresses_in_range: 254, addresses_probed: 1, arp_read_error: 'arp -a timed out',
    addresses_planned: 2, addresses_not_reached: 1, aborted: true, session_id: sid,
  });
  const after = toasts.slice(before).map(t => t.message);
  assert.deepEqual(after, [], `a stop re-fired: ${after.join(' | ')}`);

  // A plain repeat of an ARP failure for a subnet already told is not said twice.
  emit('intrusion_scope', {
    subnet: '10.3.0.0/24', addresses_in_range: 254, addresses_probed: 2, arp_read_error: 'arp -a timed out', session_id: sid,
  });
  assert.equal(toasts.filter(t => /10\.3\.0\.0\/24/.test(t.message)).length, 1);

  // A subnet that stopped on an error says so.
  emit('intrusion_scope', {
    subnet: '10.4.0.0/24', addresses_in_range: 254, addresses_probed: 3, addresses_planned: 10,
    addresses_not_reached: 7, error: 'OSError: network unreachable', session_id: sid,
  });
  const failed = toasts.filter(t => /10\.4\.0\.0\/24/.test(t.message));
  assert.equal(failed.length, 1);
  assert.match(failed[0].message, /OSError: network unreachable/);
  assert.doesNotMatch(failed[0].message, /answer(ed)? ARP/);
});

test('a sweep that never started is ended, not called stopped', () => {
  useIntrusionStore.getState().reset();
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  let sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_complete', {
    aborted: false, not_started: true, scanned_count: 0,
    reason: 'No local subnet detected — nothing to sweep.', session_id: sid,
  });
  let s = useIntrusionStore.getState();
  assert.equal(s.isActive, false);
  assert.equal(s.sweepAborted, false, 'a sweep that never began was called stopped');
  assert.ok(toasts.some(t => /No local subnet detected/.test(t.message)), 'the reason was not shown');
  assert.ok(!toasts.some(t => /stopped before it finished/i.test(t.message)));

  // An older engine: aborted, with nothing scoped, probed or found.
  toasts = [];
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_error', { message: 'No local subnet detected — nothing to sweep.', session_id: sid });
  emit('intrusion_complete', { aborted: true, host_count: 0, session_id: sid });
  s = useIntrusionStore.getState();
  assert.equal(s.isActive, false);
  assert.equal(s.sweepAborted, false);
  assert.ok(!toasts.some(t => /stopped before it finished/i.test(t.message)));

  // HALT pressed before anything was scoped is still a stop.
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  sid = useIntrusionStore.getState().currentSessionId;
  useIntrusionStore.getState().markSweepAborted();
  emit('intrusion_complete', { aborted: true, scanned_count: 0, session_id: sid });
  assert.equal(useIntrusionStore.getState().sweepAborted, true);
});

test('a sweep that failed says why, and its 0 never sits above a list of probed hosts', () => {
  const run = () => {
    useIntrusionStore.getState().reset();
    useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
    useIntrusionStore.setState({ targetSubnet: '10.0.0.0/24' });
    const sid = useIntrusionStore.getState().currentSessionId;
    emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 200, session_id: sid });
    emit('intrusion_host_found', { ip: '10.0.0.5', open_ports: [], session_id: sid });
    emit('intrusion_host_found', { ip: '10.0.0.6', open_ports: [], session_id: sid });
    return sid;
  };

  let sid = run();
  emit('intrusion_error', { message: 'Scan failed: RuntimeError: boom', session_id: sid });
  emit('intrusion_complete', { aborted: true, scanned_count: 0, error: 'RuntimeError: boom', session_id: sid });
  let scope = useIntrusionStore.getState().sweepScopes['10.0.0.0/24'];
  assert.notEqual(scope.addressesProbed, 0, 'no address probed, above two probed hosts');
  assert.equal(scope.addressesProbed, null);
  assert.equal(scope.aborted, true);
  const said = toasts.filter(t => /RuntimeError: boom/.test(t.message) && /before it finished/.test(t.message));
  assert.equal(said.length, 1, 'the error was not given as the reason the sweep ended');

  // A restated figure is not lowered by the completion's 0.
  sid = run();
  emit('intrusion_scope', {
    subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 12, addresses_planned: 200,
    addresses_not_reached: 188, session_id: sid,
  });
  emit('intrusion_complete', { aborted: true, scanned_count: 0, error: 'RuntimeError: boom', session_id: sid });
  assert.equal(useIntrusionStore.getState().sweepScopes['10.0.0.0/24'].addressesProbed, 12);

  // The engine's actual figure is kept when it accounts for the hosts.
  sid = run();
  emit('intrusion_complete', { aborted: true, scanned_count: 7, error: 'RuntimeError: boom', session_id: sid });
  assert.equal(useIntrusionStore.getState().sweepScopes['10.0.0.0/24'].addressesProbed, 7);
});

/*
  A failed run no longer sends a fatal intrusion_error ahead of its completion:
  that ended the sweep while the engine was still waiting on its secondaries,
  with the sweep not marked stopped, so SAVE INTEL archived planned figures as
  probed. The completion alone ends it, stopped, and says why once.
*/
test('a failed run ends on its completion, marked stopped, with the error said once', () => {
  useIntrusionStore.getState().reset();
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  useIntrusionStore.setState({ targetSubnet: '10.0.0.0/24' });
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 200, session_id: sid });
  emit('intrusion_scope', { subnet: '172.20.0.0/24', addresses_in_range: 254, addresses_probed: 40, session_id: sid });
  // The secondary is stopped; the engine restates it, then completes.
  emit('intrusion_scope', {
    subnet: '172.20.0.0/24', addresses_in_range: 254, addresses_probed: 3, addresses_planned: 40,
    addresses_not_reached: 37, aborted: true, session_id: sid,
  });
  assert.equal(useIntrusionStore.getState().isActive, true, 'the sweep ended before its completion');
  emit('intrusion_complete', {
    aborted: true, scanned_count: 12, error: 'RuntimeError: adapter vanished', session_id: sid,
  });
  const s = useIntrusionStore.getState();
  assert.equal(s.isActive, false);
  assert.equal(s.sweepAborted, true);
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesProbed, 12);
  assert.equal(s.sweepScopes['172.20.0.0/24'].addressesProbed, 3);
  assert.equal(toasts.filter(t => /adapter vanished/.test(t.message)).length, 1);
});

test('a sweep that finished is not marked stopped', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 30, session_id: sid });
  emit('intrusion_complete', { scanned_count: 30, session_id: sid });
  const s = useIntrusionStore.getState();
  assert.equal(s.sweepAborted, false);
  assert.ok(!s.sweepScopes['10.0.0.0/24'].aborted);
  assert.equal(s.sweepScopes['10.0.0.0/24'].addressesProbed, 30);
  assert.ok(!toasts.some(t => /stopped before it finished/i.test(t.message)));
});

test('a subnet the engine refused does not end the sweep of the others', () => {
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  emit('intrusion_error', { message: "Not swept (1): 'fe80::/64': IPv6 ranges are not swept", fatal: false });
  assert.equal(useIntrusionStore.getState().isActive, true);
  emit('intrusion_error', { message: 'scan failed' });
  assert.equal(useIntrusionStore.getState().isActive, false);
});

test('an event with no session id is still accepted', () => {
  // Errors outside a run carry none, and neither does an older engine.
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  emit('intrusion_host_found', { ip: '10.0.0.8', open_ports: [] });
  assert.ok(useIntrusionStore.getState().hosts['10.0.0.8']);
});

test('a simulation run under a mission recorded as measured marks that mission simulated', async () => {
  /*
    The mission's record is what the report trusts. If the engine says it is
    driving the simulator for a mission recorded as a field survey -- however
    that came about -- the record is corrected, rather than a rehearsal being
    archived as field evidence. `markMissionSimulated` existed for exactly this
    and had no caller.
  */
  const id = await createMission('FIELD-THEN-SIM', false);
  useMissionStore.getState().startMission({ id, name: 'FIELD-THEN-SIM', status: 'ACTIVE', is_simulated: 0 });
  emit('simulation_started', { ap_count: 11, route_length_m: 900, aps: [] });
  await flush();
  const db = await getDb();
  const [row] = await db.select('SELECT is_simulated FROM missions WHERE id = $1', [id]);
  assert.equal(Number(row.is_simulated), 1);
  assert.equal(useMissionStore.getState().activeMission.is_simulated, 1);
  assert.equal(useMissionStore.getState().lastMissionSimulated, true);
  useMissionStore.getState().reset();
});

// ── Inspection results that finish while LAN AUDIT is closed ───────────────

/*
  Every inspection listener lived in the LAN AUDIT page. A TLS check or a
  segmentation check is slow enough that the operator goes elsewhere, and a
  result that landed while the page was closed went nowhere: not on screen
  when they came back, not in SAVE INTEL. These are emitted with no page
  mounted, which is the case that was lost.
*/
test('a TLS result is kept, under its host and port, with no page open', () => {
  useAuditResultsStore.getState().clear();
  emit('deep_ssl_scan_completed', { target: '10.0.0.5', port: 8443, certificate: { subject: 'nas' } });
  const s = useAuditResultsStore.getState();
  assert.equal(s.tlsByTarget['10.0.0.5:8443']?.certificate?.subject, 'nas');
  assert.equal(s.ssl?.owner, '10.0.0.5', 'the panel comes back showing it, under that host');
  assert.equal(s.ssl?.error, null);
});

test('a TLS failure is kept as a failure, not as a clean host', () => {
  useAuditResultsStore.getState().clear();
  emit('ssl_scan_error', { target: '10.0.0.5', port: 443, message: 'handshake refused' });
  const s = useAuditResultsStore.getState();
  assert.equal(s.ssl?.report, null);
  assert.match(s.ssl?.error ?? '', /handshake refused/);
});

test('a segmentation result is kept with no page open', () => {
  useAuditResultsStore.getState().clear();
  emit('vlan_scan_completed', { subnets_analyzed: 2, vlan_map: [{ subnet: '10.0.1.0/24' }], findings: [] });
  assert.equal(useAuditResultsStore.getState().vlan?.report?.subnets_analyzed, 2);
});

test('vulnerability, SMB, trace and web exposure results reach the archive maps', () => {
  useAuditResultsStore.getState().clear();
  emit('vuln_scan_completed', { target: '10.0.0.5', findings: [{ code: 'telnet_cleartext', port: 23 }], ports_examined: [23] });
  emit('smb_enum_completed', { target: '10.0.0.6', shares: [] });
  emit('traceroute_completed', { target: '10.0.0.7', ok: true, hops: [{ hop: 1, ip: '10.0.0.1' }], analysis: [{ type: 'direct' }] });
  emit('web_exposure_started', { target: '10.0.0.8', port: 80 });
  emit('web_exposure_finding', { target: '10.0.0.8', port: 80, path: '/.env' });
  emit('web_exposure_completed', { target: '10.0.0.8', port: 80, findings: [{ path: '/.env' }], complete: true });
  const s = useAuditResultsStore.getState();
  assert.deepEqual(s.vulnByTarget['10.0.0.5']?.ports_examined, [23]);
  assert.equal(s.vuln?.owner, '10.0.0.5');
  assert.ok(s.smbByTarget['10.0.0.6']);
  assert.equal(s.traceByTarget['10.0.0.7']?.hops.length, 1);
  assert.equal(s.traceroute?.target, '10.0.0.7');
  assert.equal(s.webExposure['10.0.0.8:80']?.state, 'DONE');
  assert.equal(s.webExposure['10.0.0.8:80']?.complete, true);
});

test('a web port the vulnerability scan could not check fully is kept, and where a web run was asked', () => {
  /*
    The scan's completion now names the web ports whose exposure check did not
    test every path, and a web exposure run says which URL it checked in the
    end -- the server can move it to HTTPS, on another port. A finding from
    that other port is filed under the run it came from.
  */
  useAuditResultsStore.getState().clear();
  emit('vuln_scan_completed', { target: '10.0.0.5', findings: [], ports_examined: [22],
                                ports_incomplete: [{ port: 80, caveat: 'Every request was answered 400.' }] });
  emit('web_exposure_started', { target: '10.0.0.8', port: 80 });
  emit('web_exposure_finding', { target: '10.0.0.8', run_port: 80, port: 443, path: '/.env' });
  assert.equal(useAuditResultsStore.getState().webExposure['10.0.0.8:80']?.findings.length, 1);
  assert.equal(useAuditResultsStore.getState().webExposure['10.0.0.8:443'], undefined);
  emit('web_exposure_completed', { target: '10.0.0.8', port: 80, findings: [{ path: '/.env', port: 443 }], complete: true,
                                   url: 'https://10.0.0.8:443', scheme: 'https',
                                   scheme_note: 'Port 80 answered every request 301 to https://10.0.0.8/, so the paths were checked at https://10.0.0.8:443.' });
  const s = useAuditResultsStore.getState();
  assert.deepEqual(s.vulnByTarget['10.0.0.5']?.ports_incomplete, [{ port: 80, caveat: 'Every request was answered 400.' }]);
  const run = s.webExposure['10.0.0.8:80'];
  assert.equal(run?.url, 'https://10.0.0.8:443');
  assert.equal(run?.scheme, 'https');
  assert.match(run?.scheme_note ?? '', /answered every request 301/);
});

test('a trace that did not run is not kept as a path', () => {
  useAuditResultsStore.getState().clear();
  emit('traceroute_completed', { target: '10.0.0.7', ok: false, error: 'tracert not found', hops: [], analysis: [] });
  assert.equal(useAuditResultsStore.getState().traceByTarget['10.0.0.7'], undefined);
});

/*
  The passive capture's listeners lived in its view, mounted only on the
  PASSIVE tab. The engine sends a host's first sighting once, so a host heard
  while the operator was elsewhere was missing from the list, the archive and
  the PDF, and a capture that ended meanwhile stayed ACTIVE.
*/
test('a passive capture keeps its hosts, counts and end with its view closed', () => {
  const passive = usePassiveSigintStore.getState();
  passive.reset();
  passive.setActive(true);
  emit('passive_started', { interface: 'Ethernet', address: '10.0.0.2' });
  emit('passive_host', { ip: '10.0.0.9', mac: 'aa:bb:cc:00:00:09', hostname: 'nas', source: 'DHCP',
                         timestamp: '2026-09-30T00:00:00Z' });
  emit('passive_summary', { feed: { suppressed_repeat_events: 7, min_interval_seconds: 5 } });
  emit('passive_stopped', {});
  const s = usePassiveSigintStore.getState();
  assert.deepEqual(s.passiveHosts.map(h => h.ip), ['10.0.0.9']);
  assert.equal(s.listening?.interface, 'Ethernet');
  assert.equal(s.feedStats?.suppressed_repeat_events, 7);
  assert.equal(s.isActive, false, 'the capture ended; it is not shown running');
});

// ── Whether Windows remembers a network ─────────────────────────────────────

test('a saved-profile answer is kept per SSID, and an unclear one stays unknown', () => {
  useEngineStore.setState({ savedProfiles: {} });
  emit('saved_profile_status', { ssid: 'Office-5G', saved: true });
  emit('saved_profile_status', { ssid: 'ฟุฟุฟ', saved: false });
  emit('saved_profile_status', { ssid: 'Cafe', saved: null });
  emit('saved_profile_status', { ssid: 'Odd', saved: 'yes' });
  emit('saved_profile_status', { saved: true });
  assert.deepEqual(useEngineStore.getState().savedProfiles,
    { 'Office-5G': true, 'ฟุฟุฟ': false, Cafe: null, Odd: null });
});

test('a sweep keeps the CVE data in force when it started, whatever an update brings after', () => {
  const data = (generated_at, entry_count) => ({ generated_at, entry_count, source: 'NVD', origin: 'snapshot+seed', age_days: 2, stale: false });
  const [before, after] = [data('2026-11-01T00:00:00Z', 5000), data('2026-12-20T00:00:00Z', 5100)];
  const held = () => useIntrusionStore.getState().sweepCveData?.generated_at ?? null;
  emit('cve_info', before);
  useIntrusionStore.getState().startIntrusion('192.0.2.0/24', 'QUICK');
  assert.equal(held(), before.generated_at);
  // UPDATE NOW during the sweep, with the Settings page closed: the app knows, and the sweep keeps the older.
  emit('cve_update_complete', after);
  assert.equal(useEngineStore.getState().cveInfo.generated_at, after.generated_at);
  assert.equal(held(), before.generated_at);
  // And after it, before SAVE TO ARCHIVE.
  useIntrusionStore.getState().stopIntrusion();
  emit('cve_info', after);
  assert.equal(held(), before.generated_at);
  useIntrusionStore.getState().startIntrusion('192.0.2.0/24', 'QUICK');
  assert.equal(held(), after.generated_at, 'the next sweep is matched against the new data');

  // Started before the engine had answered: the answer is the data it matches against.
  useEngineStore.setState({ cveInfo: null });
  useIntrusionStore.getState().startIntrusion('192.0.2.0/24', 'QUICK');
  assert.equal(held(), null);
  emit('cve_info', before);
  assert.equal(held(), before.generated_at);
  useIntrusionStore.getState().reset();
  assert.equal(held(), null);
});

// ── Failures the operator has to be told about ──────────────────────────────

/*
  CVE data downloaded before v2.1.0 matches each range only in the version line
  it starts in. After an upgrade the only sign was a grey sentence in Settings,
  under a green badge, and the start toast fired only once the data was 30 days
  old. Now it fires at start, in place of the age toast, since UPDATE NOW fixes both.
*/
test('CVE data that does not compare ranges asks for UPDATE NOW at start, in one toast', () => {
  const base = { origin: 'snapshot+seed', source: 'NVD', generated_at: '2026-12-12T00:00:00Z',
    entry_count: 100, coverage_note: 'x' };
  emit('cve_info', { ...base, age_days: 10, stale: false, compares_ranges: false });
  assert.equal(useEngineStore.getState().cveInfo.compares_ranges, false);
  assert.equal(toasts.length, 1);
  assert.equal(toasts[0].type, 'warning');
  assert.match(toasts[0].message, /downloaded by an earlier version/);
  assert.match(toasts[0].message, /Press UPDATE NOW once \(Settings, Local Data, CVE intelligence\)/);

  toasts = [];
  emit('cve_info', { ...base, age_days: 40, stale: true, compares_ranges: false });
  assert.equal(toasts.length, 1, 'stale and not comparing is one toast, not two');
  assert.match(toasts[0].message, /UPDATE NOW/);

  toasts = [];
  emit('cve_info', { ...base, age_days: 2, stale: false, compares_ranges: true });
  assert.equal(toasts.length, 0, 'current data that compares ranges is nothing to say');

  // The seed, and an engine from before the field: the age toast as before.
  emit('cve_info', { ...base, origin: 'builtin', age_days: 1087, stale: true, compares_ranges: null });
  emit('cve_info', { ...base, age_days: 45, stale: true });
  assert.equal(toasts.length, 2);
  assert.match(toasts[0].message, /^CVE data is 1087 days old\./);
  assert.match(toasts[1].message, /^CVE data is 45 days old\./);
});

test('an engine error is surfaced rather than swallowed', () => {
  // A capture that cannot run and a target that is secure produce the same
  // silence. Every failure path here has to reach the operator.
  emit('error', { message: 'monitor mode unavailable' });
  assert.ok(toasts.length > 0, 'nothing was shown for an engine error');
  assert.match(toasts.at(-1).message, /monitor mode unavailable/);
});

test('a gps_error says the receiver is absent instead of inventing a position', () => {
  emit('gps_error', { message: 'COM3 did not respond in time' });
  assert.ok(toasts.some(t => /COM3/.test(t.message)));
  const s = useEngineStore.getState();
  assert.ok(s.latitude === null || typeof s.latitude === 'number',
    'a GPS error must not leave a fabricated coordinate');
});

/*
  Every gps_error unlocked the GPS, including the engine's own "GPS fix
  recovered." and the notice that the reference position was rebuilt and
  positions are being recorded again. The indicator went to NO FIX, under a
  warning, at the moment the fix came back, until the 2 s poll put it right.
*/
test('a GPS recovery notice is news, not a lost fix', () => {
  useEngineStore.getState().setGpsLocked(true);
  emit('gps_error', { message: 'GPS fix recovered.', stale: false, recovered: true });
  assert.equal(useEngineStore.getState().gpsLocked, true, 'a recovered fix was shown as lost');
  assert.equal(toasts.at(-1).type, 'info');
  assert.match(toasts.at(-1).message, /recovered/);

  emit('gps_error', { message: '20 consecutive GPS fixes disagreed... Positions are being recorded again.', rebaselined: true });
  assert.equal(useEngineStore.getState().gpsLocked, true, 'a rebuilt reference was shown as a lost fix');
  assert.equal(toasts.at(-1).type, 'info');
});

/*
  The engine found the receiver on another port (it had moved from COM4 to COM7)
  and said so, and the UI ignored the port: Settings kept COM4, so the next
  survey failed on it the same way.
*/
test('the port a receiver is found on becomes the GPS port in Settings', () => {
  const engine = useEngineStore.getState();
  engine.setConfig({ comPort: 'COM4' });
  emit('gps_error', { message: 'GPS receiver found on COM7 (it was on COM4); positions start with its first fix.',
    recovered: true, reconnected: true, port: 'COM7', previous_port: 'COM4' });
  assert.equal(useEngineStore.getState().config.comPort, 'COM7');
  assert.equal(toasts.at(-1).type, 'info');
  assert.match(toasts.at(-1).message, /Settings now uses COM7\.$/);

  // Back on the port Settings already names: nothing to change or to say.
  emit('gps_error', { message: 'GPS receiver reconnected on COM7.', recovered: true, reconnected: true,
    port: 'COM7', previous_port: 'COM7' });
  assert.equal(useEngineStore.getState().config.comPort, 'COM7');
  assert.doesNotMatch(toasts.at(-1).message, /Settings now uses/);

  // A loss names the port it lost, and a fix coming back names none: neither is a new port.
  emit('gps_error', { message: 'The GPS receiver on COM7 stopped answering.', waiting: true, port: 'COM9' });
  emit('gps_error', { message: 'GPS fix recovered.', stale: false, recovered: true });
  assert.equal(useEngineStore.getState().config.comPort, 'COM7');
});

/*
  Two ports sending NMEA (a USB receiver beside a laptop's own GNSS) left the
  survey with no positions, and the only word of it was in the engine log. The
  engine says it now (engine/ipc/gps_track.py, `_say_gps_notices`), naming both
  ports; neither may go into Settings, since neither is known to be the one.
*/
test('two ports sending GPS data are a warning that names both and changes no setting', () => {
  const engine = useEngineStore.getState();
  engine.setConfig({ comPort: 'COM9' });
  engine.setGpsLocked(true);
  emit('gps_error', {
    message: "GPS data (NMEA) is arriving on COM3 and COM10, so there is no telling which is the receiver, "
      + 'and neither is used: access points are recorded with no position. Choose the receiver\'s port in '
      + 'Settings, then PAUSE and RESUME; or unplug the other one, and the one left is used by itself.',
    waiting: true, ports: ['COM3', 'COM10'],
  });
  const said = toasts.at(-1);
  assert.equal(said.type, 'warning');
  assert.match(said.message, /^GPS: GPS data \(NMEA\) is arriving on COM3 and COM10,/);
  assert.match(said.message, /Choose the receiver's port in Settings, then PAUSE and RESUME/);
  assert.equal(said.duration, 15000, 'a warning that asks for something to be done went in the usual 5 s');
  assert.equal(useEngineStore.getState().config.comPort, 'COM9', 'one of the two ports was put in Settings');
  assert.equal(useEngineStore.getState().gpsLocked, false);
});

/*
  COM3, the default, is often a laptop's own AMT or modem port: it opens and
  sends nothing, and the survey ran with no positions and nothing said. The
  engine says so after 10 s, looks for the receiver on the other ports, and
  names the port it found, which becomes the GPS port in Settings.
*/
test('a port that sends no GPS data is said, and the receiver found past it goes into Settings', () => {
  const engine = useEngineStore.getState();
  engine.setConfig({ comPort: 'COM3' });
  engine.setGpsLocked(true);
  emit('gps_error', {
    message: "COM3 is open but has sent no GPS data (NMEA) in 10 seconds: it may not be the receiver's port, "
      + "or the receiver may not be at the baud rate in Settings. Looking for the receiver on the other serial "
      + 'ports: positions start as soon as it answers, and the port it answers on becomes the GPS port in Settings.',
    waiting: true, silent: true, port: 'COM3',
  });
  assert.equal(toasts.at(-1).type, 'warning');
  assert.match(toasts.at(-1).message, /^GPS: COM3 is open but has sent no GPS data/);
  assert.equal(toasts.at(-1).duration, 15000);
  assert.equal(useEngineStore.getState().config.comPort, 'COM3');
  assert.equal(useEngineStore.getState().gpsLocked, false);

  emit('gps_error', { message: 'GPS receiver found on COM7; COM3 sent no GPS data. Positions start with its first fix.',
    recovered: true, reconnected: true, port: 'COM7', previous_port: 'COM3' });
  assert.equal(useEngineStore.getState().config.comPort, 'COM7');
  assert.equal(toasts.at(-1).type, 'info');
  assert.match(toasts.at(-1).message, /COM3 sent no GPS data\. Positions start with its first fix\. Settings now uses COM7\.$/);

  // The silent port turning out to be the receiver: news, and Settings already names it.
  engine.setConfig({ comPort: 'COM3' });
  emit('gps_error', { message: "GPS data (NMEA) is arriving on COM3 now: it is the receiver's port after all, "
      + 'and the other ports are no longer searched.',
    recovered: true, reconnected: true, port: 'COM3', previous_port: 'COM3' });
  assert.equal(toasts.at(-1).type, 'info');
  assert.doesNotMatch(toasts.at(-1).message, /Settings now uses/);
  assert.equal(useEngineStore.getState().config.comPort, 'COM3');

  // Other GPS warnings keep the usual time.
  emit('gps_error', { message: 'No GPS fix for 9.0s', stale: true, fix_age_seconds: 9 });
  assert.equal(toasts.at(-1).duration, undefined);
});

test('a stale receiver and a GPS that failed still read as no fix', () => {
  useEngineStore.getState().setGpsLocked(true);
  emit('gps_error', { message: 'No GPS fix for 6.1s', stale: true, fix_age_seconds: 6.1 });
  assert.equal(useEngineStore.getState().gpsLocked, false);
  assert.equal(toasts.at(-1).type, 'warning');

  useEngineStore.getState().setGpsLocked(true);
  emit('gps_error', { message: 'GPS loop stopped: serial port closed' });
  assert.equal(useEngineStore.getState().gpsLocked, false);
});

/*
  A radio that stops scanning looks exactly like an empty street: nothing is
  heard, nothing is recorded, and nothing used to say why. The engine now says
  so with scan_stalled and scan_resumed; the operator has to see both.
*/
const STALL = {
  reason: 'scan_request_refused', error_code: '0x80342002', cycles: 6, seconds: 15,
  message: 'The Wi-Fi adapter has not been scanning for 15 s (6 cycles): the radio is off.',
  refused_requests: 6, notice_timeouts: 0, failed_scans: 0, recoverable: true,
};

test('a stalled radio is a warning the operator sees, and is held until it is back', () => {
  useEngineStore.setState({ scanStall: null });
  emit('scan_stalled', STALL);
  const stall = useEngineStore.getState().scanStall;
  assert.ok(stall, 'the stall never reached the store');
  assert.equal(stall.reason, 'scan_request_refused');
  assert.equal(stall.error_code, '0x80342002');
  assert.equal(toasts.at(-1).type, 'warning');
  assert.match(toasts.at(-1).message, /radio is off/);

  emit('scan_resumed', { message: 'The Wi-Fi adapter is scanning again.', stalled_seconds: 30, fresh: 4 });
  assert.equal(useEngineStore.getState().scanStall, null, 'recovery did not clear the warning');
  assert.equal(toasts.at(-1).type, 'info');
  assert.match(toasts.at(-1).message, /scanning again/);
});

test('a resume with no stall showing says nothing, and a malformed stall is ignored', () => {
  useEngineStore.setState({ scanStall: null });
  const before = toasts.length;
  emit('scan_resumed', { message: 'The Wi-Fi adapter is scanning again.' });
  emit('scan_stalled', { reason: 'scan_failed' });           // no message
  assert.equal(toasts.length, before);
  assert.equal(useEngineStore.getState().scanStall, null);
});

test('stopping the survey clears a stall it showed', () => {
  emit('scan_stalled', STALL);
  assert.ok(useEngineStore.getState().scanStall);
  emit('scan_stopped', { total_aps: 3 });
  assert.equal(useEngineStore.getState().scanStall, null);
});

// ── Unsubscribing has to actually unsubscribe ──────────────────────────────

test('the returned cleanup detaches every handler', () => {
  /*
    61 subscriptions and 61 unsubscribe calls. A handler left attached after
    cleanup is how a development double-mount ends up writing every access point
    twice — which looks like the engine reporting duplicates.
  */
  emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:07', encryption: 'WPA2' });
  assert.ok(useMissionStore.getState().accessPoints.has('AA:BB:CC:DD:EE:07'));

  stopRouting();
  stopRouting = null;
  const before = useMissionStore.getState().accessPoints.size;
  const pingsBefore = pings.length;

  emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:08', encryption: 'OPEN' });
  emit('gps_update', { latitude: 1, longitude: 2 });
  emit('error', { message: 'should not be shown' });

  assert.equal(useMissionStore.getState().accessPoints.size, before,
    'a handler survived cleanup');
  assert.equal(pings.length, pingsBefore);
  assert.ok(!toasts.some(t => /should not be shown/.test(t.message)));
});

/**
 * Every event the router answers, once each.
 *
 * Written before `registerEngineHandlers` was split into one registrar per
 * subject, and passed against the single function first. A move that drops a
 * subscription is silent -- the event simply stops being stored -- and one that
 * registers it twice writes every access point twice. Counted on `engineIPC`'s
 * own listener table, so it sees what was attached, not what the source says.
 */
const ROUTED_EVENTS = [
  'ap_found', 'aps_batch', 'audit_profiles', 'capabilities', 'capabilities_error', 'computer_slept', 'cve_info',
  'cve_update_complete',
  'data_purged', 'deep_ssl_scan_completed', 'disconnected', 'engine_error', 'error', 'extra_adapter',
  'forget_network_completed',
  'gps_error', 'gps_update', 'interfaces_list',
  'intrusion_complete', 'intrusion_diff', 'intrusion_error', 'intrusion_host_found',
  'intrusion_progress', 'intrusion_scope', 'intrusion_subnets_found',
  'join_network_completed', 'join_network_error', 'join_network_progress', 'net_context',
  'passive_host', 'passive_started', 'passive_stopped', 'passive_summary',
  'pong', 'power_warning', 'ready', 'reconnect_failed', 'reconnected', 'reconnecting', 'saved_profile_status',
  'scan_error', 'scan_resumed', 'scan_stalled', 'scan_started', 'scan_stopped', 'simulation_started', 'smb_enum_completed', 'spawn_failed',
  'ssl_scan_error', 'status', 'sweep_targets', 'traceroute_completed', 'vlan_scan_completed', 'vuln_scan_completed',
  'web_exposure_completed', 'web_exposure_error', 'web_exposure_finding', 'web_exposure_started',
];

function listenerCounts() {
  const counts = {};
  for (const [event, handlers] of engineIPC.listeners) counts[event] = handlers.length;
  return counts;
}

test('the router answers exactly these events, once each, and cleanup takes every one away', () => {
  stopRouting();
  stopRouting = null;
  const bare = listenerCounts();
  const stop = register(hooks);
  const routed = listenerCounts();
  const added = Object.keys(routed)
    .filter(e => (routed[e] ?? 0) !== (bare[e] ?? 0))
    .sort();
  assert.deepEqual(added, [...ROUTED_EVENTS].sort());
  for (const e of ROUTED_EVENTS) {
    assert.equal((routed[e] ?? 0) - (bare[e] ?? 0), 1, `${e} is answered more than once`);
  }
  stop();
  assert.deepEqual(
    Object.fromEntries(Object.entries(listenerCounts()).filter(([, n]) => n > 0)),
    Object.fromEntries(Object.entries(bare).filter(([, n]) => n > 0)),
  );
  stopRouting = register(hooks);
});

test('registering twice and cleaning up both leaves no listener behind', () => {
  // The cleanup returned by one registration must not detach another's handlers,
  // and must fully detach its own. The ambient registration from `beforeEach` has
  // to come down too, or it routes the event and the assertion blames the wrong
  // thing — which is exactly what happened when this was first written.
  stopRouting();
  stopRouting = null;
  const first = register(hooks);
  const second = register(hooks);
  first();
  second();
  const before = useMissionStore.getState().accessPoints.size;
  emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:09', encryption: 'OPEN' });
  assert.equal(useMissionStore.getState().accessPoints.size, before);
  stopRouting = register(hooks);
});

// ── Malformed input from a process we do not control ────────────────────────

test('a subnet that finished with failed hosts records them and says so once', () => {
  useIntrusionStore.getState().reset();
  useIntrusionStore.getState().startIntrusion(undefined, 'QUICK');
  const sid = useIntrusionStore.getState().currentSessionId;
  emit('intrusion_scope', { subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 254, session_id: sid });
  toasts = [];
  emit('intrusion_scope', {
    subnet: '10.0.0.0/24', addresses_in_range: 254, addresses_probed: 253, addresses_planned: 254,
    addresses_not_reached: 1, addresses_failed: 1, finished: true, session_id: sid,
    failed_hosts: [{ ip: '10.0.0.5', error: 'RuntimeError: adapter vanished' }, null],
  });
  const s = useIntrusionStore.getState().sweepScopes['10.0.0.0/24'];
  assert.equal(s.addressesProbed, 253);
  assert.equal(s.addressesFailed, 1);
  assert.deepEqual(s.failedHosts, [{ ip: '10.0.0.5', error: 'RuntimeError: adapter vanished' }]);
  assert.equal(s.finished, true);
  assert.equal(toasts.length, 1, toasts.map(t => t.message).join(' | '));
  assert.match(toasts[0].message, /1 address\(es\) could not be probed.*adapter vanished/);
  assert.doesNotMatch(toasts[0].message, /stopped early/);
});

test('an event with no data does not take the router down', () => {
  // The sidecar is a separate process and its output is not a contract this
  // module can enforce. A handler that throws would break the whole event loop
  // for every later event, not just its own.
  for (const event of ['ap_found', 'gps_update', 'status', 'intrusion_progress', 'ready']) {
    assert.doesNotThrow(() => emit(event, {}), `${event} with empty data`);
  }
  // Still routing afterwards.
  emit('ap_found', { bssid: 'AA:BB:CC:DD:EE:0A', encryption: 'WPA2' });
  assert.ok(useMissionStore.getState().accessPoints.has('AA:BB:CC:DD:EE:0A'));
});
