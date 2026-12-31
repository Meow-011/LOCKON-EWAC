/**
 * Tests for what happens when the engine reports an access point twice.
 *
 *     npm run test:mission
 *
 * Why this exists.
 *
 * `mergeEngineFields` decides which fields of a second sighting overwrite the
 * first, and the live map it maintains is what a report is archived from. It had
 * no test, and neither did anything else in `missionStore`.
 *
 * The merge exists because of a defect worth restating, since these tests are the
 * only thing holding the fix in place. Both callers used to inline a spread that
 * re-applied ten fields and dropped everything else on the incoming record —
 * including all three rogue fields. That interacts badly with how the engine is
 * deliberately built: rogue scoring runs over the whole session cache rather than
 * the current batch, because a twin is only visible relative to its peers. So the
 * verdict *upgrades* on a later cycle than first sighting, which was exactly the
 * update being discarded. **An access point first seen as CLEAR stayed CLEAR
 * forever.** Meanwhile `wardrivingDB.logAccessPoint` wrote the raw engine record
 * to SQLite and kept the highest-scoring verdict — so the database held the
 * correct verdict, the exported report did not, and the report was the one going
 * to a manager.
 *
 * The rules here mirror that table's `ON CONFLICT` clause on purpose. Each test
 * names the SQL behaviour it is holding the store to, because the point is not
 * that either is right in isolation — it is that they cannot disagree.
 */

import test, { beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { useMissionStore, archivedAccessPoint, settleEstimates, apCounter, isHighRiskAp } from '../.test-build/db.mjs';

const add = ap => useMissionStore.getState().addAccessPoint(ap);
const get = bssid => useMissionStore.getState().accessPoints.get(bssid);
const BSSID = 'AA:BB:CC:DD:EE:FF';
const seen = (over = {}) => ({ bssid: BSSID, encryption: 'WPA2', rssi: -60, ...over });

beforeEach(() => useMissionStore.getState().reset());

test('OPEN NETWORKS counts networks, not the radios broadcasting them', () => {
  // One open guest SSID on three radios is one network to fix, and was three.
  add({ bssid: '00:00:00:00:00:01', ssid: 'Guest', encryption: 'OPEN' });
  add({ bssid: '00:00:00:00:00:02', ssid: 'Guest', encryption: 'OPEN' });
  add({ bssid: '00:00:00:00:00:03', ssid: 'Guest', encryption: 'OPEN' });
  add({ bssid: '00:00:00:00:00:04', ssid: 'Cafe', encryption: 'OPEN' });
  // Hidden networks have no name to group by, so each counts on its own.
  add({ bssid: '00:00:00:00:00:05', ssid: '', encryption: 'OPEN' });
  add({ bssid: '00:00:00:00:00:06', encryption: 'OPEN' });
  add({ bssid: '00:00:00:00:00:07', ssid: 'Office', encryption: 'WPA2' });
  const s = useMissionStore.getState();
  assert.equal(s.totalAPs, 7);
  assert.equal(s.openNetworks, 4);
});

// ── The rogue verdict that used to be frozen at first sighting ──────────────

test('a verdict that upgrades on a later cycle reaches the store', () => {
  // The original defect. The engine scores rogues across the whole session
  // cache, so CONFIRMED routinely arrives after the AP was first seen CLEAR.
  add(seen({ rogue_verdict: 'CLEAR', rogue_score: 0 }));
  add(seen({ rogue_verdict: 'CONFIRMED', rogue_score: 90, rogue_indicators: [{ code: 'x', weight: 50, detail: 'd' }] }));

  const ap = get(BSSID);
  assert.equal(ap.rogue_verdict, 'CONFIRMED');
  assert.equal(ap.rogue_score, 90);
  assert.equal(ap.rogue_indicators.length, 1);
});

test('a later scan that saw fewer peers does not erase a better verdict', () => {
  /*
    Decided by the engine's own score, never by recency — the same rule as the
    table's `CASE WHEN excluded.rogue_score >= access_points.rogue_score`. A scan
    that happened to catch fewer members of the SSID group is less informed, not
    more recent in any way that matters.
  */
  add(seen({ rogue_verdict: 'CONFIRMED', rogue_score: 90, rogue_indicators: [{ code: 'x', weight: 50, detail: 'd' }] }));
  add(seen({ rogue_verdict: 'CLEAR', rogue_score: 0, rogue_indicators: [] }));

  const ap = get(BSSID);
  assert.equal(ap.rogue_verdict, 'CONFIRMED');
  assert.equal(ap.rogue_score, 90);
  assert.equal(ap.rogue_indicators.length, 1, 'the indicators must stay with their verdict');
});

test('the three rogue fields move together or not at all', () => {
  // A verdict without its own score and indicators cannot be explained to a
  // reader, and the report prints all three side by side.
  add(seen({ rogue_verdict: 'LIKELY', rogue_score: 60, rogue_indicators: [{ code: 'a', weight: 30, detail: 'first' }] }));
  add(seen({ rogue_verdict: 'SUSPECTED', rogue_score: 30, rogue_indicators: [{ code: 'b', weight: 10, detail: 'second' }] }));

  const ap = get(BSSID);
  assert.equal(ap.rogue_verdict, 'LIKELY');
  assert.equal(ap.rogue_indicators[0].detail, 'first', 'indicators from the losing verdict must not survive');
});

test('an equal score lets the newer verdict through', () => {
  // Ties go to the incoming record, matching the SQL's `>=`.
  add(seen({ rogue_verdict: 'SUSPECTED', rogue_score: 45 }));
  add(seen({ rogue_verdict: 'LIKELY', rogue_score: 45 }));
  assert.equal(get(BSSID).rogue_verdict, 'LIKELY');
});

// ── Sticky flags: the worst state observed is what belongs in a report ──────

test('is_vulnerable and is_evil_twin are sticky, like the database MAX()', () => {
  add(seen({ is_vulnerable: true, is_evil_twin: true }));
  add(seen({ is_vulnerable: false, is_evil_twin: false }));
  const ap = get(BSSID);
  assert.equal(ap.is_vulnerable, true);
  assert.equal(ap.is_evil_twin, true);
});

test('a flag can still be raised by a later sighting', () => {
  add(seen({ is_vulnerable: false }));
  add(seen({ is_vulnerable: true }));
  assert.equal(get(BSSID).is_vulnerable, true);
});

// ── Provenance ─────────────────────────────────────────────────────────────

test('a real sighting clears a simulated-only record, like the database MIN()', () => {
  add(seen({ simulated: true }));
  add(seen({ simulated: false }));
  assert.equal(get(BSSID).simulated, false);
});

test('a simulated sighting never downgrades an access point seen for real', () => {
  // Simulated data presented as field data is the failure this project treats as
  // blocking, so this direction matters more than the other one.
  add(seen({ simulated: false }));
  add(seen({ simulated: true }));
  assert.equal(get(BSSID).simulated, false);
});

// ── The twelve fields that used to be dropped ──────────────────────────────

test('every field the old spread dropped now survives a second sighting', () => {
  /*
    Named individually because that is the failure mode: a field is added to the
    engine, to the types and to the table, and silently never re-applied here. It
    then exists during the first sighting and vanishes on the second, which looks
    like the adapter being inconsistent rather than like a merge bug.
  */
  add(seen({}));
  add(seen({
    cipher: 'CCMP', auth_type: 'WPA3-Personal', radio_type: '802.11ax',
    band: '5G', frequency: 5745, connected_stations: 12,
    channel_utilization_pct: 41, rssi_trend: 'RISING', channel: 149,
  }));

  const ap = get(BSSID);
  assert.equal(ap.cipher, 'CCMP');
  assert.equal(ap.auth_type, 'WPA3-Personal');
  assert.equal(ap.radio_type, '802.11ax');
  assert.equal(ap.band, '5G');
  assert.equal(ap.frequency, 5745);
  assert.equal(ap.connected_stations, 12);
  assert.equal(ap.channel_utilization_pct, 41);
  assert.equal(ap.rssi_trend, 'RISING');
  assert.equal(ap.channel, 149);
});

test('a measured zero is kept, not treated as a missing value', () => {
  // `connected_stations: 0` means the AP published a BSS Load and nobody was on
  // it. A `||`-style merge would fall back to the previous reading and turn a
  // measurement into stale data.
  add(seen({ connected_stations: 7, channel_utilization_pct: 30 }));
  add(seen({ connected_stations: 0, channel_utilization_pct: 0 }));
  const ap = get(BSSID);
  assert.equal(ap.connected_stations, 0);
  assert.equal(ap.channel_utilization_pct, 0);
});

test('a field the adapter stopped reporting keeps its last known value', () => {
  // netsh enrichment is best-effort and can miss an AP on a later cycle. A gap
  // scattered through a scan reads as a finding, so the last real reading stays.
  add(seen({ radio_type: '802.11ac', connected_stations: 3 }));
  add(seen({}));
  const ap = get(BSSID);
  assert.equal(ap.radio_type, '802.11ac');
  assert.equal(ap.connected_stations, 3);
});

test('an empty string does not overwrite a real value', () => {
  add(seen({ ssid: 'REAL-SSID', cipher: 'CCMP' }));
  add(seen({ ssid: '', cipher: '' }));
  const ap = get(BSSID);
  assert.equal(ap.ssid, 'REAL-SSID');
  assert.equal(ap.cipher, 'CCMP');
});

test('the octets of a name that is not UTF-8 move with the name', () => {
  // A join names such a network by them. A radio renamed to a UTF-8 name must
  // not keep the old name's, or the join would be refused as a mismatch.
  const listed = '\u00c3\u00e9\u00d2\u00b9';                     // TIS-620 C3 E9 D2 B9
  add(seen({ ssid: listed, ssid_hex: 'C3E9D2B9' }));
  add(seen({ ssid: '' }));
  assert.equal(get(BSSID).ssid_hex, 'C3E9D2B9', 'a sighting with no name keeps the octets');
  add(seen({ ssid: 'Port Kestrel Depot' }));
  assert.equal(get(BSSID).ssid, 'Port Kestrel Depot');
  assert.equal(get(BSSID).ssid_hex, undefined, 'the renamed radio kept the old name\'s octets');
});

// ── Timestamps ─────────────────────────────────────────────────────────────

test('first_seen is the first sighting and last_seen is the latest', () => {
  add(seen({ first_seen: '2026-09-30T10:00:00Z', last_seen: '2026-09-30T10:00:00Z' }));
  add(seen({ first_seen: '2026-09-30T10:05:00Z', last_seen: '2026-09-30T10:05:00Z' }));
  const ap = get(BSSID);
  assert.equal(ap.first_seen, '2026-09-30T10:00:00Z', 'a later batch must not reset the first sighting');
  assert.equal(ap.last_seen, '2026-09-30T10:05:00Z');
});

// ── Signal ─────────────────────────────────────────────────────────────────

test('the newest signal reading always wins, because it is a fresh measurement', () => {
  // Unlike the enrichment fields, RSSI is not carried forward: it describes this
  // sighting from this position, and an old value would be attributed to a new
  // place.
  add(seen({ rssi: -40 }));
  add(seen({ rssi: -75 }));
  assert.equal(get(BSSID).rssi, -75);
});

test('a sighting that carries no signal reading leaves rssi unset rather than inventing one', () => {
  /*
    Current behaviour, recorded deliberately: `rssi` takes the incoming value
    unconditionally, so a record with no reading clears it. That is consistent
    with the rest of the project — `scan_logs.rssi` used to be written as
    `ap.rssi ?? -90`, which stored an invented reading that then fed the
    localizer, and the fix was to stop substituting. An absent reading showing as
    absent is the honest outcome; the display layer reads it as "not reported".

    If this is ever changed to carry the previous reading forward, that is a
    decision to attribute an old measurement to a new position, and it should
    fail this test first.
  */
  add(seen({ rssi: -40 }));
  add({ bssid: BSSID, encryption: 'WPA2' });
  assert.equal(get(BSSID).rssi, undefined);
});

// ── First sighting ─────────────────────────────────────────────────────────

test('a first sighting is stored as given', () => {
  add(seen({ ssid: 'NEW', cipher: 'CCMP', connected_stations: 0 }));
  const ap = get(BSSID);
  assert.equal(ap.ssid, 'NEW');
  assert.equal(ap.cipher, 'CCMP');
  assert.equal(ap.connected_stations, 0);
  assert.equal(useMissionStore.getState().accessPoints.size, 1);
});

test('two different radios are two entries', () => {
  add(seen({ bssid: 'AA:AA:AA:AA:AA:AA' }));
  add(seen({ bssid: 'BB:BB:BB:BB:BB:BB' }));
  assert.equal(useMissionStore.getState().accessPoints.size, 2);
});

// ── The position caveat that never reached a live archive ────────────────────

/*
  `location_resolved` was written by `addAccessPoint` and not by `addAccessPoints`,
  which took six other fields off the same `estimate` object.

  That was not an edge case. The engine has no `ap_found` emitter at all --
  `handler.py` only ever sends `aps_batch` -- so `addAccessPoint` is dead code and
  the batch path is the one every live survey takes. `isUnresolved` in
  `report/archive.ts` reads `location_resolved === false`, so it was permanently
  false for a live archive: an access point the receiver never moved far enough to
  place was drawn on the survey map as an ordinary measured fix. A mission replayed
  from SQLite showed the caveat correctly, because `wardrivingDB` sets the field,
  so one mission produced two different documents depending on how it was read.
*/

const addBatch = aps => useMissionStore.getState().addAccessPoints(aps);

/** `count` sightings of one radio, all reported from the same coordinate. */
const stationary = (count, lat = 13.7563, lon = 100.5018) =>
  Array.from({ length: count }, (_, i) => seen({
    latitude: lat, longitude: lon, rssi: -55 - (i % 3), frequency: 2437,
  }));

/** `count` sightings along a line, as a vehicle driving past would report. */
// Each step is about 62 m. The fall-off was 4 dB a step, which kept a reading
// of -57 dBm 185 m from the transmitter: no fixed radio does that, and the
// moving-with-the-rig rule (strong readings more than 300 m apart) now says so.
// 8 dB a step is still gentler than the path-loss model and is a real drive-past.
const driving = count =>
  Array.from({ length: count }, (_, i) => seen({
    latitude: 13.7563 + i * 0.0004,
    longitude: 100.5018 + i * 0.0004,
    rssi: -45 - Math.abs(i - count / 2) * 8,
    frequency: 2437,
  }));

test('the batch path writes location_resolved at all', () => {
  // The whole defect in one assertion: the field was simply absent, and absent
  // is not false, so every caveat downstream was unreachable.
  for (const ap of driving(14)) addBatch([ap]);
  assert.notEqual(get(BSSID).location_resolved, undefined,
    'addAccessPoints produced an access point with no location_resolved field');
});

test('a receiver that never moved reports its position as unresolved', () => {
  // The case the caveat exists for. Every reading from one spot constrains
  // nothing, and the estimator says so; the store has to carry that through.
  for (const ap of stationary(14)) addBatch([ap]);
  const ap = get(BSSID);
  assert.equal(ap.location_resolved, false,
    `a stationary survey was recorded as resolved (method ${ap.location_method})`);
});

test('a parked radius takes the HDOP of the fixes that placed the readings, as the replay does', () => {
  // The receiver's own error is part of a parked radius; a reading names the
  // fix behind it (`fix_at`, `fix_hdop`), and without that its HDOP is unknown.
  const radiusWith = fix => {
    useMissionStore.getState().reset();
    for (const ap of stationary(14, 19.8421, -141.2367)) addBatch([{ ...ap, ...fix }]);
    return get(BSSID).location_error_m;
  };
  const good = radiusWith({ fix_at: 1_790_000_000, fix_hdop: 1 });
  const poor = radiusWith({ fix_at: 1_790_000_000, fix_hdop: 3 });
  // The same readings, so only the receiver's 95% error differs, in quadrature:
  // 2.448 x 5 m x HDOP.
  const g95 = Math.sqrt(-2 * Math.log(0.05)) * 5;
  assert.ok(Math.abs((poor ** 2 - good ** 2) - (9 - 1) * g95 ** 2) < 1e-6,
    `HDOP 3 gave ${poor} m against ${good} m at HDOP 1`);
  assert.equal(radiusWith({ fix_hdop: 3 }), good, 'an HDOP with no fix named is not the fix\'s');
  assert.equal(radiusWith({}), good, 'no HDOP is taken as 1');
});

test('a real drive-past is resolved', () => {
  // The other side of it: the fix must not start labelling good surveys as
  // unresolved, or the caveat becomes noise and gets ignored.
  for (const ap of driving(14)) addBatch([ap]);
  assert.equal(get(BSSID).location_resolved, true);
});

test('location_resolved is a boolean, never a truthy estimate object', () => {
  for (const ap of driving(14)) addBatch([ap]);
  assert.equal(typeof get(BSSID).location_resolved, 'boolean');
});

// ── What a live survey's archive carries ────────────────────────────────────
//
// The live store and the replay each copied the estimate's fields by hand, and
// the live copy never set `location_notes` or the along/cross-track spread. An
// archive taken at End Mission therefore printed no position caveats in the
// PDF, CSV, KML or GeoJSON, while the same mission replayed from SQLite did.

test('a live survey keeps the estimate notes the report prints as caveats', () => {
  for (const ap of stationary(14)) addBatch([ap]);
  const ap = get(BSSID);
  assert.equal(typeof ap.location_notes, 'string', 'location_notes was never set on the live path');
  const notes = JSON.parse(ap.location_notes);
  assert.ok(Array.isArray(notes) && notes.length > 0,
    'an unresolved position reached the archive with no note saying why');
});

test('a live survey keeps the route geometry the CSV and GeoJSON export', () => {
  for (const ap of driving(14)) addBatch([ap]);
  const ap = get(BSSID);
  assert.equal(typeof ap.geometry_cross_track_m, 'number');
  assert.equal(typeof ap.geometry_along_track_m, 'number');
});

test('the archive records the strongest reading, not the latest', () => {
  // `driving` peaks in the middle of the pass and ends weaker. The report
  // labels this column "Strongest RSSI"; a replay sets it to the peak.
  const sightings = driving(14);
  for (const ap of sightings) addBatch([ap]);
  const peak = Math.max(...sightings.map(s => s.rssi));
  const latest = sightings.at(-1).rssi;
  assert.notEqual(peak, latest, 'fixture must end below its peak to test anything');
  assert.equal(get(BSSID).rssi, latest, 'the live record shows the latest reading on the dashboard');
  assert.equal(archivedAccessPoint(get(BSSID)).rssi, peak);
});

test('the archive leaves the store bookkeeping behind', () => {
  for (const ap of driving(14)) addBatch([ap]);
  const archived = archivedAccessPoint(get(BSSID));
  for (const key of ['_history', '_estimate', '_peakRssi', '_lastEstimateAt', '_lastEstimateCount']) {
    assert.equal(key in archived, false, `${key} was stored in the archive`);
  }
  assert.equal(typeof archived.location_notes, 'string');
});

test('one sighting and a batch of one are merged the same way', () => {
  // addAccessPoint had its own copy of the merge, which fell behind.
  for (const ap of driving(14)) add(ap);
  const single = get(BSSID);
  useMissionStore.getState().reset();
  for (const ap of driving(14)) addBatch([ap]);
  const batch = get(BSSID);
  for (const key of ['location_resolved', 'location_notes', 'geometry_ambiguous', 'location_mode_error_m']) {
    assert.deepEqual(single[key], batch[key], key);
  }
});

// ── WPS read from the beacon (v2.0.7) ───────────────────────────────────────

test('a sighting whose beacon was read for WPS is a measurement, timed when it was heard', () => {
  add(seen({ wps_measured: true, wps_enabled: true, wps_locked: false, wps_version: '2.0', heard_at: 1796900000 }));
  const ap = get(BSSID);
  assert.equal(ap.wps_enabled, true);
  assert.equal(ap.wps_version, '2.0');
  assert.equal(ap.wps_scanned_at, new Date(1796900000 * 1000).toISOString());
});

test('a sighting without the WPS flag leaves the measurement alone', () => {
  // An older engine, or the fallback scan, sends no WPS reading at all; its
  // wps_enabled default must not erase or invent one.
  add(seen({ wps_measured: true, wps_enabled: true, wps_locked: true, heard_at: 1796900000 }));
  add(seen({ wps_enabled: false }));
  assert.equal(get(BSSID).wps_enabled, true);
  assert.equal(get(BSSID).wps_locked, true);
  add({ bssid: '00:00:00:00:00:09', encryption: 'WPA2', rssi: -70, wps_enabled: false });
  assert.equal(get('00:00:00:00:00:09').wps_scanned_at, undefined, 'never measured stays never measured');
});

test('the freshest beacon reading wins: WPS switched off is seen as off', () => {
  add(seen({ wps_measured: true, wps_enabled: true, heard_at: 1796900000 }));
  add(seen({ wps_measured: true, wps_enabled: false, heard_at: 1796900060 }));
  assert.equal(get(BSSID).wps_enabled, false);
  assert.equal(get(BSSID).wps_scanned_at, new Date(1796900060 * 1000).toISOString());
});

// ── Positions settled before an archive (v2.0.7) ────────────────────────────

test('settleEstimates brings a throttled estimate up to every sighting', async () => {
  // The live estimate is budgeted; an archive taken from the store carried the
  // last one even when it was several sightings behind.
  const at = (i) => seen({ latitude: 13.75 + i * 0.0003, longitude: 100.5 + (i % 2) * 0.0002, rssi: -60 - i });
  for (let i = 0; i < 12; i++) add(at(i));
  // Make the stored estimate stale on purpose: as if the budget ran out.
  const stale = { ...get(BSSID), _lastEstimateCount: 3 };
  useMissionStore.setState(s => ({ accessPoints: new Map(s.accessPoints).set(BSSID, stale) }));

  const updated = await settleEstimates();
  assert.equal(updated, 1);
  assert.equal(get(BSSID)._lastEstimateCount, 12);
  assert.equal(await settleEstimates(), 0, 'nothing left to settle');
});

test('settleEstimates places the networks of one device together, as a replay does', async () => {
  // Two networks of one router, each heard from its own stop: neither has a
  // baseline alone. Settled before an archive, they are one device, placed once.
  const M = 111320, mLon = M * Math.cos(13.7563 * Math.PI / 180);
  const box = { lat: 13.7563 + 25 / M, lon: 100.5018 };
  const rssiAt = (lat, lon, mhz) => Math.round(-40 - 20 * Math.log10(mhz / 2437)
    - 25 * Math.log10(Math.max(1, Math.hypot((lat - box.lat) * M, (lon - box.lon) * mLon))));
  for (let i = 0; i < 6; i++) {
    const dy = Math.floor(i / 3) * 3 / M, dx = (i % 3) * 3;
    const west = { latitude: 13.7563 + dy, longitude: 100.5018 + (-30 + dx) / mLon };
    const east = { latitude: 13.7563 + dy, longitude: 100.5018 + (30 + dx) / mLon };
    add({ bssid: '00:11:22:33:44:55', ssid: 'Office', encryption: 'WPA2', frequency: 2437, ...west, rssi: rssiAt(west.latitude, west.longitude, 2437) });
    add({ bssid: '00:11:22:33:44:56', ssid: '', encryption: 'WPA2', frequency: 5180, ...east, rssi: rssiAt(east.latitude, east.longitude, 5180) });
  }
  assert.equal(get('00:11:22:33:44:55').location_resolved, false, 'alone, it has no position');
  await settleEstimates();
  const named = get('00:11:22:33:44:55');
  const hidden = get('00:11:22:33:44:56');
  for (const a of [named, hidden]) {
    assert.equal(a.device_networks, 2);
    assert.equal(a.location_resolved, true);
    assert.equal(a.location_pooled, true);
    assert.equal(a._estimate.resolved, false, 'the store keeps each network\'s own estimate');
  }
  assert.equal(hidden.device_named_ssid, 'Office');
  // The archive carries the device, without the store's bookkeeping.
  const archived = archivedAccessPoint(hidden);
  assert.equal(archived.device_id, '00:11:22:33:44:55');
  assert.equal(archived._estimate, undefined);
});

test('a network marked at two groups of places keeps the mark through settleEstimates and into the archive', async () => {
  /*
    Review of v2.1.4, positions finding 1. A copy of one of a router's networks
    500 m away: the cloned one was marked, then placed with its device from the
    readings of both radios, and the archive had no mark. Port Kestrel.
  */
  const lat0 = 19.8421, lon0 = -141.2367, M = 111320, mLon = M * Math.cos(lat0 * Math.PI / 180);
  const cloned = '00:00:5E:00:53:10', guest = '00:00:5E:00:53:11';
  let k = 0;
  for (const east of [-30, 530]) {
    for (let north = -250; north <= 250; north += 25) {
      const at = { latitude: lat0 + north / M, longitude: lon0 + east / mLon };
      const wobble = [2, -3, 1, 3, -2, -1][k++ % 6];
      const rssi = radio => Math.round(20 - 20 * Math.log10(Math.hypot(east - radio, north)) - 20 * Math.log10(2437) + 27.55) + wobble;
      const heard = Math.max(rssi(0), rssi(500));
      add({ bssid: cloned, ssid: 'Office', encryption: 'WPA2', frequency: 2437, ...at, rssi: heard });
      if (rssi(0) >= -91) add({ bssid: guest, ssid: 'Guest', encryption: 'WPA2', frequency: 2437, ...at, rssi: rssi(0) });
    }
  }
  await settleEstimates();
  assert.equal(get(cloned)._estimate.twoGroups, true, 'its own estimate is marked');
  const archived = archivedAccessPoint(get(cloned));
  assert.equal(archived.device_networks, 2);
  assert.equal(archived.location_pooled, true);
  assert.equal(archived.location_two_groups, true, 'the device pass dropped the mark');
  assert.match(JSON.parse(archived.location_notes)[0], /^Heard at two groups of places /);
  const other = archivedAccessPoint(get(guest));
  assert.ok(!other.location_two_groups);
  assert.equal(archived.latitude, other.latitude);
  assert.equal(archived.longitude, other.longitude);
});

/*
  ── The counters re-judged every access point on every batch ─────────────────

  `countsOf` ran the whole rule set over every access point in the map each time
  a scan batch arrived: 17-28 ms a batch at 10,000 access points, for a batch
  that changes a few dozen. A verdict is now remembered against the record, and
  records are replaced, never changed in place, so only new and changed ones are
  judged. These hold the counts to what judging every one gives.
*/

/** A small deterministic generator, so a failure can be replayed. */
function rng(seed) {
  let s = seed >>> 0;
  return () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 2 ** 32);
}

function randomAp(rand, i) {
  const pick = (xs) => xs[Math.floor(rand() * xs.length)];
  return {
    bssid: `02:00:00:00:${String(Math.floor(i / 256)).padStart(2, '0')}:${String(i % 256).padStart(2, '0')}`,
    ssid: pick(['Guest', 'Corp', 'Cafe', '', 'Home']),
    encryption: pick(['OPEN', 'WEP', 'WPA', 'WPA2', 'WPA3', 'WPA2-Enterprise']),
    wps_enabled: pick([0, 1]),
    wps_scanned_at: pick([null, '2026-12-16 10:00:00']),
    wps_locked: pick([0, 1]),
    is_evil_twin: rand() < 0.05,
    simulated: rand() < 0.1,
    rssi: -40 - Math.floor(rand() * 50),
  };
}

function naiveCounts(aps) {
  let highRiskCount = 0;
  let evilTwinCount = 0;
  const open = new Set();
  for (const ap of aps.values()) {
    if (isHighRiskAp(ap, !!ap.simulated)) highRiskCount++;
    if (ap.encryption === 'OPEN') {
      const ssid = typeof ap.ssid === 'string' ? ap.ssid.trim() : '';
      open.add(ssid ? `SSID:${ssid}` : `BSSID:${ap.bssid}`);
    }
    if (ap.is_evil_twin) evilTwinCount++;
  }
  return { totalAPs: aps.size, highRiskCount, openNetworks: open.size, evilTwinCount };
}

test('the counters equal judging every access point, and only changed ones are judged', () => {
  const rand = rng(20261216);
  let judged = 0;
  const counts = apCounter(ap => { judged++; return isHighRiskAp(ap, !!ap.simulated); });

  let aps = new Map();
  for (let i = 0; i < 2000; i++) { const ap = randomAp(rand, i); aps.set(ap.bssid, ap); }
  assert.deepEqual(counts(aps), naiveCounts(aps));
  assert.equal(judged, 2000);

  for (let round = 0; round < 25; round++) {
    judged = 0;
    const next = new Map(aps);
    const keys = [...aps.keys()];
    const changed = new Set();
    // Some records replaced with changed fields, some new ones, as a batch does.
    for (let k = 0; k < 40; k++) {
      const bssid = keys[Math.floor(rand() * keys.length)];
      const fresh = randomAp(rand, 0);
      next.set(bssid, { ...next.get(bssid), encryption: fresh.encryption, wps_enabled: fresh.wps_enabled,
        wps_scanned_at: fresh.wps_scanned_at, is_evil_twin: fresh.is_evil_twin, ssid: fresh.ssid });
      changed.add(bssid);
    }
    for (let k = 0; k < 10; k++) {
      const ap = randomAp(rand, 2000 + round * 10 + k);
      next.set(ap.bssid, ap);
      changed.add(ap.bssid);
    }
    aps = next;
    assert.deepEqual(counts(aps), naiveCounts(aps), `round ${round}`);
    assert.equal(judged, changed.size, `round ${round}: only the changed and new records are judged`);
  }
});

test('the store\'s counters still follow a sighting that changes an access point\'s risk', () => {
  const store = useMissionStore.getState();
  store.addAccessPoints([{ bssid: '02:AA:00:00:00:01', ssid: 'Shop', encryption: 'WPA2', rssi: -60 }]);
  const before = useMissionStore.getState().highRiskCount;
  store.addAccessPoints([{ bssid: '02:AA:00:00:00:01', ssid: 'Shop', encryption: 'WEP', rssi: -58 }]);
  const after = useMissionStore.getState();
  assert.equal(after.highRiskCount, naiveCounts(after.accessPoints).highRiskCount);
  assert.equal(after.highRiskCount, before + 1, 'WEP is high risk; the remembered WPA2 verdict must not stand');
});
