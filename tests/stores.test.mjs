/**
 * Tests for the four stores that had none.
 *
 *     npm run test:stores
 *
 * Why these four, and why these cases.
 *
 * None of them is large, and none holds an algorithm. What they hold is a set of
 * decisions about **what the application is allowed to claim** when something
 * goes wrong or arrives twice, and every one of those decisions is written down
 * in a comment next to the code that makes it. A comment is not a guarantee, so
 * each of those comments has an assertion here.
 *
 * Three recurring shapes, all of them things this project has been burned by:
 *
 *   * **A failed write must not look like a successful one.** `addReport` used
 *     to swallow a duplicate-id failure and still show a success toast, so the
 *     operator believed an archive was stored when nothing had been.
 *   * **A failed read must not look like an empty result.** An empty archive list
 *     reads as "no surveys were ever done", which is a different statement from
 *     "the database could not be read".
 *   * **A session that runs for hours must stay bounded**, and the caps are the
 *     only thing making that true.
 *
 * `reportStore` runs against real SQLite with the project's migrations, so the
 * duplicate-id case is exercised by the actual primary key rather than a mock.
 */

import test, { beforeEach } from 'node:test';
import assert from 'node:assert/strict';

/*
  zustand's `persist` middleware reaches for `localStorage` at import time.
  Node has none, so `uiStore` would be imported through a warning path that
  behaves differently from the browser. This is the smallest shim that lets the
  real middleware run, and the persistence test below asserts against it
  directly.
*/
const store = new Map();
const shim = {
  getItem: k => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: k => store.delete(k),
  clear: () => store.clear(),
};
globalThis.localStorage = shim;
// zustand's default persist storage looks for `window.localStorage`, not the
// bare global, so both have to be present before the store module is imported.
globalThis.window = globalThis.window ?? {};
globalThis.window.localStorage = shim;
// The LAN audit is kept in sessionStorage so a reload does not empty it.
const session = new Map();
globalThis.sessionStorage = {
  getItem: k => (session.has(k) ? session.get(k) : null),
  setItem: (k, v) => session.set(k, String(v)),
  removeItem: k => session.delete(k),
  clear: () => session.clear(),
};

const {
  getDb,
  usePassiveSigintStore,
  useReportStore,
  useUIStore,
  useIntrusionStore,
  useAuditResultsStore,
  finishedWebExposure,
  withRawData,
  archiveCurrentSurvey,
} = await import('../.test-build/db.mjs');

const report = (over = {}) => ({
  id: 'R1',
  type: 'WIFI_WARDRIVE',
  targetName: 'FIELD SCAN',
  timestamp: 1790580589986,
  summary: { totalAPs: 10, vulnerableAPs: 2 },
  rawData: { accessPoints: [] },
  ...over,
});

beforeEach(async () => {
  /*
    Wipe the tables rather than the database. `resetDatabase()` closes the
    connection, and the modules under test hold their own handle to it — so the
    next call would run against a closed database. This is the same approach
    `database.test.mjs` takes, and for the same reason.
  */
  const db = await getDb();
  db.raw.exec('PRAGMA foreign_keys = OFF');
  for (const { name } of db.raw
    .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
    .all()) {
    if (name === '_sqlx_migrations') continue;
    db.raw.exec(`DELETE FROM "${name}"`);
  }
  db.raw.exec('PRAGMA foreign_keys = ON');

  useReportStore.setState({ reports: [] });
  usePassiveSigintStore.getState().reset();
  store.clear();
});

// ── reportStore: a write that failed must not read as one that worked ────────

test('a stored archive appears newest first', async () => {
  await useReportStore.getState().addReport(report({ id: 'R1' }));
  await useReportStore.getState().addReport(report({ id: 'R2' }));
  assert.deepEqual(useReportStore.getState().reports.map(r => r.id), ['R2', 'R1']);
});

test('re-importing the same archive rejects instead of reporting success', async () => {
  /*
    The defect this behaviour exists for: the duplicate INSERT failed, the error
    was swallowed, and the UI showed a success toast — so the operator believed a
    report had been stored when nothing had. `addReport` deliberately does not
    catch, so the caller has to deal with it.
  */
  await useReportStore.getState().addReport(report({ id: 'DUP' }));
  await assert.rejects(() => useReportStore.getState().addReport(report({ id: 'DUP' })));
});

test('a rejected write does not leave the archive in the list either', async () => {
  // The in-memory list is what the UI renders. A phantom row there is the same
  // lie as a success toast, one render later.
  await useReportStore.getState().addReport(report({ id: 'DUP' }));
  await useReportStore.getState().addReport(report({ id: 'DUP' })).catch(() => {});
  assert.equal(useReportStore.getState().reports.filter(r => r.id === 'DUP').length, 1);
});

test('loading archives replaces the list with what the database holds', async () => {
  await useReportStore.getState().addReport(report({ id: 'R1' }));
  useReportStore.setState({ reports: [] });
  await useReportStore.getState().loadReports();
  assert.deepEqual(useReportStore.getState().reports.map(r => r.id), ['R1']);
});

test('a failed load leaves the previous list alone rather than emptying it', async () => {
  /*
    An empty archive index reads as "no survey was ever done". That is a
    different statement from "the database could not be read", and only one of
    them is true when a read throws. The store keeps what it had; the console
    carries the error.
  */
  await useReportStore.getState().addReport(report({ id: 'KEEP' }));
  const { getDb } = await import('../.test-build/db.mjs');
  const db = await getDb();
  const realSelect = db.select;
  db.select = async () => { throw new Error('database is locked'); };
  try {
    await useReportStore.getState().loadReports();
  } finally {
    db.select = realSelect;
  }
  assert.deepEqual(useReportStore.getState().reports.map(r => r.id), ['KEEP']);
});

test('deleting an archive removes exactly that one', async () => {
  await useReportStore.getState().addReport(report({ id: 'R1' }));
  await useReportStore.getState().addReport(report({ id: 'R2' }));
  await useReportStore.getState().deleteReport('R1');
  assert.deepEqual(useReportStore.getState().reports.map(r => r.id), ['R2']);
});

test('renaming changes the title of one archive and nothing else about it', async () => {
  // The title is what the operator recognises the engagement by, and it is
  // printed on the PDF cover — but it must not disturb the payload.
  await useReportStore.getState().addReport(report({ id: 'R1', targetName: 'OLD' }));
  await useReportStore.getState().renameReport('R1', 'NEW NAME');
  const [r] = useReportStore.getState().reports;
  assert.equal(r.targetName, 'NEW NAME');
  assert.equal(r.id, 'R1');
  assert.deepEqual(r.summary, { totalAPs: 10, vulnerableAPs: 2 });
});

test('renaming an archive that is not there changes nothing', async () => {
  await useReportStore.getState().addReport(report({ id: 'R1', targetName: 'OLD' }));
  await useReportStore.getState().renameReport('NOPE', 'NEW');
  assert.equal(useReportStore.getState().reports[0].targetName, 'OLD');
});

test('clearing removes every archive from the list and the database', async () => {
  await useReportStore.getState().addReport(report({ id: 'R1' }));
  await useReportStore.getState().addReport(report({ id: 'R2' }));
  await useReportStore.getState().clearAll();
  assert.deepEqual(useReportStore.getState().reports, []);
  await useReportStore.getState().loadReports();
  assert.deepEqual(useReportStore.getState().reports, []);
});

test('the provenance fields survive a round trip through the database', async () => {
  /*
    `simulated` and `origin` are provenance claims the PDF cover prints.
    `markImported` once existed with no callers, so every imported archive kept
    the schema default of LOCAL and the cover asserted "LIVE HARDWARE [FIELD
    DATA]" for a hand-written JSON file — a way around the simulated chain
    entirely, through the one door that takes input from outside.
  */
  await useReportStore.getState().addReport(report({ id: 'SIM', simulated: true }));
  useReportStore.setState({ reports: [] });
  await useReportStore.getState().loadReports();
  const [r] = useReportStore.getState().reports;
  assert.equal(r.simulated, true);
  assert.ok(r.origin !== undefined, 'origin must come back from the database, not be inferred');
});

/*
  ── An archive listed at start carries no data until it is opened ───────────

  The list is read without any archive's data (`listReports`); opening, merging
  or exporting reads it (`withRawData`). Every start used to parse every
  archive -- 37 MB for 50 surveys -- and hold it for the session.
*/

test('an archive listed at start is read when it is opened, and once', async () => {
  await useReportStore.getState().addReport(report({ id: 'R1', rawData: { accessPoints: [{ bssid: 'AA' }] } }));
  useReportStore.setState({ reports: [] });
  await useReportStore.getState().loadReports();
  const [listed] = useReportStore.getState().reports;
  assert.equal(listed.rawData, undefined);

  const opened = await withRawData(listed);
  assert.deepEqual(opened.rawData, { accessPoints: [{ bssid: 'AA' }] });
  assert.equal(opened.targetName, listed.targetName);

  // Opened again: from the cache, not the database.
  const db = await getDb();
  const realSelect = db.select;
  let selects = 0;
  db.select = async (...args) => { selects++; return realSelect.apply(db, args); };
  try {
    assert.deepEqual((await withRawData(listed)).rawData, opened.rawData);
  } finally {
    db.select = realSelect;
  }
  assert.equal(selects, 0);
});

test('a deleted archive cannot be opened from what was read before', async () => {
  // An export of an archive that is gone must fail, not print what it held.
  await useReportStore.getState().addReport(report({ id: 'R1' }));
  useReportStore.setState({ reports: [] });
  await useReportStore.getState().loadReports();
  const [listed] = useReportStore.getState().reports;
  await withRawData(listed);
  await useReportStore.getState().deleteReport('R1');
  await assert.rejects(() => withRawData(listed), /not in the database/);
});

test('a survey archived before a restart is still recognised as already archived', async () => {
  /*
    ARCHIVE checks the list for the same mission, access points and route before
    writing. It read `rawData`, which a listed archive no longer carries, so
    after a restart the same survey would have been written a second time.
  */
  const { useMissionStore } = await import('../.test-build/db.mjs');
  const before = useMissionStore.getState();
  useMissionStore.setState({
    activeMission: null,
    viewingMissionId: null,
    lastMissionId: 'M-RESTART',
    accessPoints: new Map([['AA:BB:CC:DD:EE:01', { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'x', encryption: 'WPA2', rssi: -60 }]]),
    highRiskCount: 0,
    pathCoords: [[100.5, 13.7], [100.51, 13.71]],
    pathTimes: [1, 2],
    pathPauses: [],
  });
  try {
    const first = await archiveCurrentSurvey();
    assert.equal(first.status, 'saved');
    useReportStore.setState({ reports: [] });
    await useReportStore.getState().loadReports();
    assert.equal(useReportStore.getState().reports[0].rawData, undefined);
    const second = await archiveCurrentSurvey();
    assert.equal(second.status, 'already');
    assert.equal(second.report.id, first.report.id);
  } finally {
    useMissionStore.setState(before, true);
  }
});

// ── passiveSigintStore: a run that lasts hours must stay bounded ─────────────

test('the same station seen twice is one row, merged', async () => {
  const s = usePassiveSigintStore.getState();
  s.addPassiveHost({ ip: '10.0.0.5', mac: 'AA:BB', hostname: null, source: 'ARP', timestamp: 't1' });
  s.addPassiveHost({ ip: '10.0.0.5', mac: 'AA:BB', hostname: 'nas', source: 'MDNS', timestamp: 't2' });
  const hosts = usePassiveSigintStore.getState().passiveHosts;
  assert.equal(hosts.length, 1);
  assert.equal(hosts[0].hostname, 'nas', 'the later sighting fills in what it learned');
  assert.equal(hosts[0].timestamp, 't2');
});

test('the same MAC on a different address is a different row', async () => {
  // A device that moved or was re-addressed is two observations, and collapsing
  // them would hide one of the addresses it was actually seen at.
  const s = usePassiveSigintStore.getState();
  s.addPassiveHost({ ip: '10.0.0.5', mac: 'AA:BB', hostname: null, source: 'ARP', timestamp: 't1' });
  s.addPassiveHost({ ip: '10.0.0.9', mac: 'AA:BB', hostname: null, source: 'ARP', timestamp: 't2' });
  assert.equal(usePassiveSigintStore.getState().passiveHosts.length, 2);
});

test('the host list is capped, keeps the newest, and counts what it dropped', async () => {
  // The cap was 50 and dropped the oldest without a word, under a panel that
  // called the list complete. It is now 4,096, and every row past it is counted.
  const s = usePassiveSigintStore.getState();
  for (let i = 0; i < 60; i++) {
    s.addPassiveHost({ ip: `10.0.0.${i}`, mac: `AA:${i}`, hostname: null, source: 'ARP', timestamp: `t${i}` });
  }
  assert.equal(usePassiveSigintStore.getState().passiveHosts.length, 60, 'a busy /24 is kept whole');
  assert.equal(usePassiveSigintStore.getState().droppedHosts, 0);

  for (let i = 60; i < 4100; i++) {
    s.addPassiveHost({ ip: `10.${i >> 8}.${i & 255}.1`, mac: `AA:${i}`, hostname: null, source: 'ARP', timestamp: `t${i}` });
  }
  const st = usePassiveSigintStore.getState();
  assert.equal(st.passiveHosts.length, 4096);
  assert.equal(st.droppedHosts, 4);
  assert.equal(st.passiveHosts[0].mac, 'AA:4099', 'newest first');
  s.clearHosts();
  assert.equal(usePassiveSigintStore.getState().droppedHosts, 0, 'a new capture starts its count again');
});

test('reset clears everything a session accumulated', async () => {
  const s = usePassiveSigintStore.getState();
  s.setActive(true);
  s.setStartTime(1234);
  s.addPassiveHost({ ip: '1', mac: 'a', hostname: null, source: 'ARP', timestamp: 't' });
  s.reset();
  assert.deepEqual(usePassiveSigintStore.getState(), {
    ...usePassiveSigintStore.getState(),
    isActive: false, passiveHosts: [], droppedHosts: 0, startTime: null,
  });
  assert.equal(usePassiveSigintStore.getState().isActive, false);
  assert.equal(usePassiveSigintStore.getState().startTime, null);
});

// ── intrusionStore: the NEW marker describes one comparison ─────────────────

test('a new sweep clears the previous sweep markers', () => {
  const st = () => useIntrusionStore.getState();
  st().setNewDevices(['10.0.0.5']);
  st().startIntrusion(undefined, 'QUICK');
  assert.deepEqual(st().newDevices, [], 'a host stayed NEW for a sweep that never compared it');
});

test('a failed comparison clears the markers rather than leaving the old ones', () => {
  const st = () => useIntrusionStore.getState();
  st().setNewDevices(['10.0.0.5']);
  st().setDisappearedDevices(['10.0.0.9']);
  st().setNewDevices([]);
  st().setDisappearedDevices([]);
  assert.deepEqual(st().newDevices, []);
  assert.deepEqual(st().disappearedDevices, []);
});

test('a new sweep starts with no hosts from the last one', () => {
  // The page starts every sweep with no subnet, and hosts were only cleared on
  // a change of subnet: site A's hosts were archived with site B's sweep.
  const st = () => useIntrusionStore.getState();
  st().reset();
  st().startIntrusion(undefined, 'QUICK');
  st().addHost({ ip: '10.0.0.5', open_ports: [] });
  st().stopIntrusion();
  st().startIntrusion(undefined, 'QUICK');
  assert.deepEqual(st().hosts, {});
});

test('two subnets in one sweep both keep their NEW hosts', () => {
  const st = () => useIntrusionStore.getState();
  st().startIntrusion(undefined, 'QUICK');
  st().setNewDevices(['10.0.0.5']);
  st().setNewDevices(['10.0.1.7']);
  assert.deepEqual([...st().newDevices].sort(), ['10.0.0.5', '10.0.1.7']);
});

// ── uiStore ─────────────────────────────────────────────────────────────────

test('the dashboard cannot hide both the map and the feed at once', () => {
  /*
    The reason focus is one value rather than a boolean per panel: two
    independent flags can both be true, and the dashboard then hides the map
    *and* the feed and renders an empty grid. This asserts the state that would
    allow that is unrepresentable.
  */
  const s = () => useUIStore.getState();
  s().toggleDashboardFocus('map');
  assert.equal(s().dashboardFocus, 'map');
  s().toggleDashboardFocus('feed');
  assert.equal(s().dashboardFocus, 'feed', 'focusing one panel releases the other');
  s().toggleDashboardFocus('feed');
  assert.equal(s().dashboardFocus, null, 'the same panel twice collapses back to the split view');
});

test('clearing focus returns to the split view from either panel', () => {
  useUIStore.getState().toggleDashboardFocus('map');
  useUIStore.getState().clearDashboardFocus();
  assert.equal(useUIStore.getState().dashboardFocus, null);
});

test('only the vehicle and the video quality are persisted, not the rest of the session', () => {
  /*
    `partialize` is the whole point. Persisting `selectedBssid` or
    `showMissionArchive` would reopen a drawer about an access point from a
    survey that is no longer loaded — and persisting `dashboardFocus` would make
    a collapsed panel look like a broken layout on the next launch.
  */
  const s = useUIStore.getState();
  s.setEgoVehicle('car3.svg');
  s.setVideoQuality('sharpest');
  s.setSelectedBssid('AA:BB:CC:DD:EE:FF');
  s.setShowMissionArchive(true);
  s.toggleDashboardFocus('map');
  s.toggleSidebar();

  const raw = shim.getItem('lockon-uistore-storage');
  assert.ok(raw, 'nothing was persisted at all');
  const persisted = JSON.parse(raw).state;
  assert.deepEqual(Object.keys(persisted), ['egoVehicle', 'videoQuality']);
  assert.equal(persisted.egoVehicle, 'car3.svg');
  assert.equal(persisted.videoQuality, 'sharpest');
});

test('toggles flip and flip back', () => {
  const before = useUIStore.getState().sidebarCollapsed;
  useUIStore.getState().toggleSidebar();
  assert.equal(useUIStore.getState().sidebarCollapsed, !before);
  useUIStore.getState().toggleSidebar();
  assert.equal(useUIStore.getState().sidebarCollapsed, before);

  const feed = useUIStore.getState().showScanFeed;
  useUIStore.getState().toggleScanFeed();
  assert.equal(useUIStore.getState().showScanFeed, !feed);
});

/*
  ── Provenance has to survive the trip into the store ────────────────────────

  `markImported` writes `origin = 'IMPORTED'` to the database and was the only
  half of that mark. The store received the parsed file object verbatim, and
  `loadReports()` has exactly one caller, at app start -- so for the rest of the
  session the in-memory record said nothing about where the archive came from.

  The PDF cover reads `r.origin === 'IMPORTED'` off the store. The filter came
  back empty, the `!! IMPORTED DATA - NOT GATHERED BY THIS RIG !!` banner was
  skipped, and the cover printed "LIVE HARDWARE [FIELD DATA]" in green for a JSON
  file that arrived from somewhere unknown. It corrected itself after a restart,
  because the database was right, which is exactly what kept it hidden.

  `ReportsPage` now stamps `origin` on the record before handing it over. These
  pin the part of that fix the store is responsible for: a field set by the caller
  reaches the list unchanged. `addReport` builds no record of its own, so if it
  ever starts projecting a fixed set of columns the import fix breaks silently and
  the symptom is a false cover page.
*/

test('a record keeps the origin its caller stamped on it', async () => {
  await useReportStore.getState().addReport(report({ id: 'IMP-1', origin: 'IMPORTED' }));
  assert.equal(useReportStore.getState().reports[0].origin, 'IMPORTED');
});

test('an archive produced locally is not labelled imported by accident', async () => {
  // The other direction: nothing may invent provenance either. A field left
  // unset must stay unset rather than acquiring a default.
  await useReportStore.getState().addReport(report({ id: 'LOC-1' }));
  assert.equal(useReportStore.getState().reports[0].origin, undefined);
});

test('a rejected write leaves no half-marked record in the list', async () => {
  // The duplicate-id path again, now with provenance attached: a failed INSERT
  // must not leave a record the cover page would then describe.
  await useReportStore.getState().addReport(report({ id: 'DUP-IMP', origin: 'IMPORTED' }));
  await assert.rejects(
    () => useReportStore.getState().addReport(report({ id: 'DUP-IMP', origin: 'IMPORTED' })));
  assert.equal(
    useReportStore.getState().reports.filter(r => r.id === 'DUP-IMP').length, 1);
});

// ── A reload does not empty the LAN audit ─────────────────────────────────────

const HOST = { ip: '192.168.1.20', hostname: 'nas', os: 'Linux', mac: 'AA:BB:CC:00:11:22', vendor: 'Synology',
  openPorts: [{ port: 445, service: 'smb' }], timestamp: 1, isGateway: false };

test('the hosts of a finished sweep come back after a reload, as a finished sweep', async () => {
  /*
    The hosts were always written to SQLite, but the page started from an empty
    store after a reload, so the sweep in front of the operator vanished.
  */
  session.clear();
  useIntrusionStore.getState().reset();
  useIntrusionStore.getState().startIntrusion('192.168.1.0/24', 'DEEP');
  useIntrusionStore.getState().addHost(HOST);
  useIntrusionStore.getState().stopIntrusion();

  // A reload: the page starts empty, and storage still holds what was saved.
  // (setState writes through, so the saved copy is put back the way a reload finds it.)
  const kept = session.get('lockon-lan-audit');
  useIntrusionStore.setState({ hosts: {}, hasScanned: false });
  session.set('lockon-lan-audit', kept);
  await useIntrusionStore.persist.rehydrate();
  const s = useIntrusionStore.getState();
  assert.deepEqual(Object.keys(s.hosts), ['192.168.1.20']);
  assert.equal(s.currentScanMode, 'DEEP');
  assert.equal(s.isActive, false);
  assert.equal(s.interrupted, false, 'it finished, so it is not called cut short');
  assert.equal(s.sweepAborted, false, 'nor archived as stopped');
});

test('the LAN audit store holds no login-check setting to carry through a reload', async () => {
  // Removed in v2.0.7 with the check itself: nothing to remember, and a
  // session stored by an older build is read without bringing it back.
  session.clear();
  useIntrusionStore.getState().reset();
  useIntrusionStore.getState().startIntrusion('192.168.1.0/24', 'DEEP');
  assert.equal('currentDefaultCredentialCheck' in useIntrusionStore.getState(), false);
  assert.doesNotMatch(session.get('lockon-lan-audit') ?? '', /DefaultCredential/);
});

test('a sweep running at the reload comes back as cut short, not as running', async () => {
  // A reload restarts the engine, which stops the sweep.
  session.clear();
  useIntrusionStore.getState().reset();
  useIntrusionStore.getState().startIntrusion('192.168.1.0/24', 'QUICK');
  useIntrusionStore.getState().addHost(HOST);
  useIntrusionStore.getState().setProgress(40, 100, 254);
  useIntrusionStore.getState().recordSweepScope({ subnet: '192.168.1.0/24', addressesInRange: 254, addressesProbed: 40 });

  await useIntrusionStore.persist.rehydrate();
  const s = useIntrusionStore.getState();
  assert.equal(s.isActive, false);
  assert.equal(s.interrupted, true);
  // Its coverage is what was probed before the reload, so it is archived as stopped.
  assert.equal(s.sweepAborted, true);
  assert.equal(s.sweepScopes['192.168.1.0/24'].aborted, true);
  // The 40 was the plan: nothing after the reload says how many were reached.
  assert.equal(s.sweepScopes['192.168.1.0/24'].addressesProbed, null);
  assert.equal(s.sweepScopes['192.168.1.0/24'].addressesPlanned, 40);
  assert.equal(s.progress, 0, 'progress described a run the reload ended');
  assert.ok(s.hosts['192.168.1.20'], 'what it had found is kept');

  useIntrusionStore.getState().startIntrusion('192.168.1.0/24', 'QUICK');
  assert.equal(useIntrusionStore.getState().interrupted, false, 'a new sweep clears it');
});

test('inspection results are kept, except a check that was still running', async () => {
  session.clear();
  useAuditResultsStore.getState().clear();
  useAuditResultsStore.getState().save({
    webExposure: {
      '192.168.1.20:80': { target: '192.168.1.20', port: 80, state: 'DONE', findings: [{ path: '/.env' }] },
      '192.168.1.20:8080': { target: '192.168.1.20', port: 8080, state: 'SCANNING', findings: [] },
    },
    ssl: { report: { grade: 'B' }, error: null, owner: '192.168.1.20' },
  });
  const kept = session.get('lockon-audit-results');
  useAuditResultsStore.setState({ webExposure: {}, ssl: null });   // what a reload starts from
  session.set('lockon-audit-results', kept);
  await useAuditResultsStore.persist.rehydrate();
  const r = useAuditResultsStore.getState();
  assert.deepEqual(Object.keys(r.webExposure), ['192.168.1.20:80'], 'the run that died with the engine is not kept');
  assert.equal(r.ssl.owner, '192.168.1.20');
  assert.deepEqual(Object.keys(finishedWebExposure({ a: { state: 'ERROR' }, b: { state: 'SCANNING' } })), ['a']);
});

