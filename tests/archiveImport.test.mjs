/**
 * Importing an archive file: what is stored, and what an imported archive may
 * look up on this computer.
 *
 *     npm run test:archive
 *
 * Why this exists.
 *
 * IMPORT checked that six keys were truthy and stored the file as it came. A
 * file with `open_ports: "22"`, `accessPoints: [null]` or a route point at
 * latitude 500 then threw during the Reports page's render, under the one error
 * boundary that wraps the whole app -- on every visit, because the page opens on
 * the newest archive and the file chose its own date. `normaliseArchive` puts
 * the file into the shape the readers assume before it is stored.
 *
 * The other half of the risk is the opposite one: a check strict enough to stop
 * those files can mangle a good one. So the first tests here take the archives
 * this app itself writes, by the builders that write them, and require them to
 * come back exactly as they went in.
 */
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  normaliseArchive,
  sweepReport,
  nodeReport,
  assessReport,
  apsOf,
  surveyTracksFor,
  localMissionIdOf,
  missionIdOf,
  formatCoverage,
} from '../.test-build/archive.mjs';

/** What a file holds after the round trip through disk. */
const asFile = (archive) => JSON.parse(JSON.stringify(archive));

/** The import, asserting it was accepted. */
function imported(archive, now = Date.parse('2026-12-16T00:00:00Z')) {
  const result = normaliseArchive(archive, now);
  assert.equal(result.ok, true, result.ok ? '' : result.reason);
  return result;
}

// ── An archive this app wrote imports unchanged ─────────────────────────────

const HOST = {
  ip: '10.0.0.5', hostname: 'nas', os: 'Linux', mac: '00:11:22:33:44:55', vendor: 'Synology',
  open_ports: [
    { port: 22, protocol: 'TCP', service: 'ssh', banner: 'OpenSSH_8.2' },
    { port: 443, service: 'https', server_header: 'nginx', cves: [{ cve: 'CVE-2021-23017', severity: 'HIGH', description: 'resolver' }] },
  ],
  timestamp: 1765000000000, isGateway: false,
  ssl_cert: { subject: 'nas.local', expired: false },
};

const COVERAGE = {
  mission_id: 'M-1', computed_at: '2026-12-10 11:00:00', duration_seconds: 1800, distance_metres: 4200.5,
  point_count: 900, bbox_min_lat: 13.7, bbox_min_lon: 100.5, bbox_max_lat: 13.8, bbox_max_lon: 100.6,
  avg_hdop: 0.9, worst_hdop: 2.1, avg_satellites: 9.5, gap_count: 1, max_gap_seconds: 45, gap_threshold_seconds: 30,
  aps_2g: 120, aps_5g: 80, aps_6g: 0, aps_unknown_band: 2, channels_seen: '[1,6,11,36]', notes: null,
  recorded_seconds: 1700, unrecorded_seconds: 100, unrecorded_spans: '[]',
};

const AP = {
  bssid: 'AA:BB:CC:00:00:01', ssid: 'CORP-GUEST', vendor: 'Cisco', encryption: 'WPA2', cipher: 'CCMP',
  auth_type: 'WPA2-Personal', is_vulnerable: false, is_evil_twin: false, rogue_verdict: 'SUSPECTED', rogue_score: 0.4,
  rogue_indicators: [{ code: 'ssid_encryption_split', weight: 0.4, detail: 'two configurations' }],
  wps_enabled: true, wps_locked: false, wps_version: '2.0', wps_scanned_at: '2026-12-10T10:00:00Z',
  channel: 6, frequency: 2437, band: '2.4G', rssi: -48, connected_stations: 0, channel_utilization_pct: null,
  latitude: 13.75, longitude: 100.55, location_method: 'bayesian_grid', location_confidence: 0.7,
  location_error_m: 35, location_mode_error_m: 20, location_mirror_lat: 13.751, location_mirror_lon: 100.551,
  location_mirror_distance_m: 60, geometry_cross_track_m: 12, geometry_along_track_m: 80, geometry_ambiguous: 1,
  location_notes: '["straight route"]', device_id: 'AA:BB:CC:00:00:01', device_networks: 2, device_index: 0,
  first_seen: '2026-12-10 10:00:00', last_seen: '2026-12-10 10:20:00',
};

test('a LAN sweep archive, as SAVE TO ARCHIVE writes it, imports unchanged', () => {
  const sweep = asFile(sweepReport({
    hosts: [HOST, { ...HOST, ip: '10.0.0.9', hostname: '', open_ports: [] }],
    targetSubnet: '10.0.0.0/24',
    subnets: [{ cidr: '10.0.0.0/24', ssid: 'CORP' }],
    sessionId: 'S-1',
    sweepScopes: [{ subnet: '10.0.0.0/24', addressesInRange: 254, addressesProbed: 254, skippedByArpFilter: 0,
      addressesNeverSwept: 0, arpReadError: null, scanMode: 'QUICK', discovery: 'arp', caveat: '' }],
    aborted: true,
    inspections: {
      vulnByTarget: { '10.0.0.5': { findings: [{ id: 'redis_noauth' }], complete: true } },
      webExposure: {}, smbFindings: { target: '10.0.0.5', smbv1: false }, tlsReport: { target: '10.0.0.5', port: 443 },
      vlanReport: { gateway_alive: true }, vlanError: null,
      trace: { hops: [{ ttl: 1, ip: '10.0.0.1' }], analysis: ['NAT at hop 1'], target: '10.0.0.5' },
    },
    passive: { hosts: [{ ip: '10.0.0.7', mac: 'aa', hostname: null, source: 'mdns', timestamp: '2026-12-10' }], startedAt: 1, interface: null, dropped: 0 },
    cveData: { generated_at: '2026-11-01T00:00:00Z', source: 'nvd', entry_count: 4000, age_days: 40, stale: false },
    now: 1765000000000,
  }));
  const { report, repairs } = imported(sweep);
  assert.deepEqual(report, sweep);
  assert.deepEqual(repairs, []);
});

test('a single-host archive, as EXPORT NODE REPORT writes it, imports unchanged', () => {
  const node = asFile(nodeReport(HOST, ['10.0.0.0/24'], 1765000000000));
  const { report, repairs } = imported(node);
  assert.deepEqual(report, node);
  assert.deepEqual(repairs, []);
});

test('a Wi-Fi survey archive, with route times, pauses and frozen coverage, imports unchanged', () => {
  const survey = asFile({
    id: 'WIFI-1765000000000-12', type: 'WIFI_WARDRIVE', targetName: 'WARDESK-2026-12-10 18:05',
    timestamp: 1765000000000, simulated: false,
    summary: { totalAPs: 2, vulnerableAPs: 1 },
    rawData: {
      missionId: 'M-1',
      accessPoints: [AP, { ...AP, bssid: 'AA:BB:CC:00:00:02', ssid: '', latitude: 0, longitude: 0 }],
      pathCoords: [[100.55, 13.75], [100.551, 13.751], [100.552, 13.752]],
      pathTimes: [1765000000000, null, 1765000010000],
      pathPauses: [1765000005000],
      coverage: COVERAGE,
    },
  });
  const { report, repairs } = imported(survey);
  assert.deepEqual(report, survey);
  assert.deepEqual(repairs, []);
});

test("an archive keeps the build that saved it, and a malformed stamp is repaired, never this build's", () => {
  /*
    From the review of v2.1.0 (docs-operator finding 4). An archive records the
    build and the position method that saved it (v2.1.1 on), and the appendix
    prints what it recorded. Imported on another computer, or on a later
    build, it is still that build's work.
  */
  const survey = asFile({
    id: 'WIFI-1765000000000-13', type: 'WIFI_WARDRIVE', targetName: 'PORT KESTREL', timestamp: 1765000000000,
    summary: { totalAPs: 1, vulnerableAPs: 0 },
    rawData: { missionId: 'M-2', accessPoints: [AP], savedBy: { app: '2.1.1', positionMethod: 2 } },
  });
  const { report, repairs } = imported(survey);
  assert.deepEqual(report.rawData.savedBy, { app: '2.1.1', positionMethod: 2 });
  assert.deepEqual(repairs, []);

  // A stamp that is not an object is dropped (the archive reads as unrecorded);
  // a field of the wrong kind is put right or dropped, as anywhere else.
  const notObject = imported(asFile({ ...survey, rawData: { ...survey.rawData, savedBy: '2.1.1' } }));
  assert.equal('savedBy' in notObject.report.rawData, false);
  const wrongKinds = imported(asFile({ ...survey, rawData: { ...survey.rawData, savedBy: { app: 211, positionMethod: '2' } } }));
  assert.deepEqual(wrongKinds.report.rawData.savedBy, { app: '211', positionMethod: 2 });
  const junk = imported(asFile({ ...survey, rawData: { ...survey.rawData, savedBy: { app: ['2.1.1'], positionMethod: 'three' } } }));
  assert.deepEqual(junk.report.rawData.savedBy, {});
});

test('archives written by older versions import unchanged too', () => {
  // `aps` rather than `accessPoints`, route points as objects, notes as a list,
  // a single SMB/TLS/trace result, logins as one object, no summary figures.
  const olderWifi = asFile({
    id: 'WIFI-OLD', type: 'WIFI_SCAN', targetName: 'FIELD SCAN 7:31:03 PM', timestamp: 1700000000000,
    summary: {},
    rawData: {
      aps: [{ bssid: 'AA:BB:CC:00:00:09', ssid: 'Old', encryption: 'WEP', rssi: -70, location_notes: ['note'] }],
      pathCoords: [{ lat: 13.7, lon: 100.5 }, { lat: 13.71, lng: 100.51 }],
    },
  });
  assert.deepEqual(imported(olderWifi).report, olderWifi);
  assert.deepEqual(imported(olderWifi).repairs, []);

  const olderLan = asFile({
    id: 'INT-OLD', type: 'INTRUSION', targetName: '192.168.1.0/24', timestamp: 1700000000000,
    summary: { totalNodes: 1, criticalNodes: 1 },
    rawData: {
      subnet: '192.168.1.0/24',
      hosts: [{ ...HOST, default_creds: { username: 'admin', password: 'admin' }, snmp_communities: ['public'] }],
      smbEnum: { target: '192.168.1.5', smbv1: true }, tlsInspection: null,
      traceroutePath: { target: '192.168.1.5', hops: [], analysis: [] },
      dirbuster: { hits: [{ url: 'http://192.168.1.5/admin', status: 200 }] },
    },
  });
  assert.deepEqual(imported(olderLan).report, olderLan);
  assert.deepEqual(imported(olderLan).repairs, []);
});

// ── A malformed file is repaired before anything reads it ───────────────────

const lan = (rawData, over = {}) => ({
  id: 'INT-BAD', type: 'INTRUSION', targetName: 'bad', timestamp: 1765000000000, summary: {}, rawData, ...over,
});
const wifi = (rawData, over = {}) => ({
  id: 'WIFI-BAD', type: 'WIFI_WARDRIVE', targetName: 'bad', timestamp: 1765000000000, summary: {}, rawData, ...over,
});

test('open ports that are not a list are dropped, and the archive can be assessed', () => {
  // `toHostInput` called `.filter` on the string during the page's render.
  const { report, repairs } = imported(lan({ hosts: [{ ip: '10.0.0.5', open_ports: '22' }] }));
  assert.equal('open_ports' in report.rawData.hosts[0], false);
  assert.doesNotThrow(() => assessReport(report));
  assert.ok(repairs.some(r => /open_ports/.test(r)), repairs.join('\n'));
});

test('an access point that is not an object is dropped from the list', () => {
  // The table read `ap.bssid` off it.
  const { report, repairs } = imported(wifi({ accessPoints: [null, 'x', { bssid: 'AA:BB:CC:00:00:01' }] }));
  assert.deepEqual(report.rawData.accessPoints, [{ bssid: 'AA:BB:CC:00:00:01' }]);
  assert.match(repairs.join('\n'), /2 of 3 entries were not usable/);
});

test('a route point off the globe is dropped, with its time, so the two stay in step', () => {
  // `setLngLat([0, 500])` threw from the map's effect.
  const { report } = imported(wifi({
    pathCoords: [[100.5, 13.7], [0, 500], [200, 10], ['100.6', '13.8']],
    pathTimes: [1, 2, 3, 4],
  }));
  assert.deepEqual(report.rawData.pathCoords, [[100.5, 13.7], [100.6, 13.8]]);
  assert.deepEqual(report.rawData.pathTimes, [1, 4]);
});

test('an access point position off the globe is removed, never moved onto it', () => {
  const { report } = imported(wifi({ accessPoints: [{ bssid: 'A', latitude: 95, longitude: 100.5, location_mirror_lat: 13.7, location_mirror_lon: 181 }] }));
  const [ap] = report.rawData.accessPoints;
  assert.equal('latitude' in ap || 'longitude' in ap, false);
  assert.equal('location_mirror_lat' in ap || 'location_mirror_lon' in ap, false);
});

test('a text field that is an object is dropped; a number written as text is kept as the number', () => {
  // React cannot render an object as text: `ssid: {}` threw in the table.
  const { report } = imported(wifi({ accessPoints: [{ bssid: 'A', ssid: { x: 1 }, encryption: ['WPA2'], rssi: '-60', channel: 'six' }] }));
  const [ap] = report.rawData.accessPoints;
  assert.equal('ssid' in ap, false);
  assert.equal('encryption' in ap, false);
  assert.equal(ap.rssi, -60);
  assert.equal('channel' in ap, false);
});

test('frozen coverage figures written as text become numbers, so the PDF can format them', () => {
  // `formatCoverage` called `.toFixed` on them and the merged PDF export failed.
  const { report } = imported(wifi({ coverage: { ...COVERAGE, bbox_min_lat: '13.7', avg_hdop: '0.9', worst_hdop: 'bad', notes: { x: 1 } } }));
  const c = report.rawData.coverage;
  assert.equal(c.bbox_min_lat, 13.7);
  assert.equal(c.avg_hdop, 0.9);
  assert.equal(c.worst_hdop, null);
  assert.equal(c.notes, null);
  assert.doesNotThrow(() => formatCoverage(c));
});

test('a coverage row stored with text figures before imports were checked still formats', () => {
  // Already in the database, so the import check never saw it.
  const lines = formatCoverage({ ...COVERAGE, bbox_min_lat: '13.7', bbox_min_lon: '100.5', bbox_max_lat: '13.8',
    bbox_max_lon: '100.6', avg_hdop: '0.9', worst_hdop: 'bad' });
  assert.ok(lines.some(l => l.startsWith('Area surveyed: 13.70000, 100.50000')));
  assert.ok(lines.some(l => l === 'Positional quality: average HDOP 0.90'));
});

test('lists and objects of the wrong kind are dropped', () => {
  const { report } = imported(lan({
    hosts: 'none', sweepScopes: {}, serviceObservations: [null, { target: 'x', findings: [] }],
    smbEnum: [1], segmentation: 'flat', cveData: 'today', coverage: 7, missionId: { id: 1 },
  }));
  const raw = report.rawData;
  for (const k of ['hosts', 'sweepScopes', 'smbEnum', 'segmentation', 'cveData', 'coverage', 'missionId']) {
    assert.equal(k in raw, false, k);
  }
  assert.deepEqual(raw.serviceObservations, [{ target: 'x', findings: [] }]);
});

test('a future timestamp is set to the time of import, so it cannot pin itself to the top', () => {
  const now = Date.parse('2026-12-16T00:00:00Z');
  const { report, repairs } = imported(wifi({}, { timestamp: Date.parse('2099-01-01T00:00:00Z') }), now);
  assert.equal(report.timestamp, now);
  assert.match(repairs.join('\n'), /in the future/);
});

test('a timestamp written as a date is stored as a number', () => {
  // SQLite sorts any text above every number, so a text date sat at the top of
  // the newest-first list as surely as a future one.
  const { report } = imported(wifi({}, { timestamp: '2026-09-01T10:00:00.000Z' }));
  assert.equal(report.timestamp, Date.parse('2026-09-01T10:00:00.000Z'));
});

test('a simulated flag that is not a boolean is read as the readers read it', () => {
  assert.equal(imported(wifi({}, { simulated: 'yes' })).report.simulated, true);
  assert.equal(imported(wifi({}, { simulated: 0 })).report.simulated, false);
});

test('a file whose core is unusable is refused with a reason', () => {
  const refused = (v) => {
    const r = normaliseArchive(v);
    assert.equal(r.ok, false);
    assert.ok(r.reason.length > 0);
  };
  refused(null);
  refused([]);
  refused({ hello: 'world' });
  refused(wifi({}, { id: '' }));
  refused(wifi({}, { id: { a: 1 } }));
  refused(wifi({}, { type: 7 }));
  refused(wifi({}, { targetName: ['x'] }));
  refused(wifi({}, { timestamp: 'last tuesday' }));
  refused(wifi({}, { summary: 'none' }));
  refused(wifi([]));
  refused(wifi('data'));
});

test('the file is not modified in place', () => {
  const file = wifi({ accessPoints: [null, { bssid: 'A', rssi: '-50' }] });
  const before = JSON.stringify(file);
  imported(file);
  assert.equal(JSON.stringify(file), before);
});

// ── An imported archive's mission id is not looked up on this computer ──────

test("an imported archive's route is its own path, not this computer's track for its id", async () => {
  /*
    The figure, the KML and the map read `gps_logs` for the archive's mission id.
    An imported file's id names a mission on another computer, and one here that
    shares it was drawn as the imported survey's route.
  */
  const path = [[100.5, 13.7], [100.51, 13.71]];
  const localTrack = async () => [
    { lon: 120.0, lat: 15.0, t: 0 }, { lon: 120.1, lat: 15.1, t: 10_000 },
  ];
  const file = { id: 'IMP', type: 'WIFI_WARDRIVE', origin: 'IMPORTED', rawData: { missionId: 'M-1', pathCoords: path } };
  const [track] = await surveyTracksFor([file], localTrack);
  assert.equal(track.timed, false, "this computer's track was used");
  assert.deepEqual(track.segments, [path]);

  // The id is still what the file says it is; only the lookup is refused.
  assert.equal(missionIdOf(file), 'M-1');
  assert.equal(localMissionIdOf(file), null);

  // A local archive is still drawn from its timed track.
  const [own] = await surveyTracksFor([{ ...file, origin: 'LOCAL' }], localTrack);
  assert.equal(own.timed, true);
  assert.equal(apsOf(file).length, 0);
});
