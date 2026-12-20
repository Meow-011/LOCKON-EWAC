/**
 * One question, one answer: is this access point the one to look at first?
 *
 *     npm run test:aprisk
 *
 * Why this exists.
 *
 * A red dot on a map is an answer to that question, and there were two of them.
 *
 * The report's map derived it from the rule set -- `assessAccessPoint` then
 * `worstOf`, HIGH or above -- under a comment saying "so a marker's colour and
 * its row's severity cannot disagree". The live map asked
 * `is_vulnerable || encryption === 'OPEN'`. Those are not the same question, and
 * the gap between them is not a corner case: it is every access point the rule
 * set judges on evidence the engine never set a boolean for.
 *
 * So one mission produced two pictures again. The dot was green on the screen the
 * operator surveys from and red in the document made from the same data, and MAP
 * FILTER -> RISK kept different sets on the two maps.
 *
 * These tests are mostly about the rows where the two definitions disagree,
 * because a test built from rows where they agree would have passed throughout.
 */
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  isHighRiskAp,
  toApInput,
  worstOf,
  assessAccessPoint,
  SEVERITY_ORDER,
  apMark,
  markOfFindings,
  markBySubject,
  findingShape,
  isHighRiskSeverity,
  markHex,
  AP_SHAPES,
  AP_MARK_COLOURS,
  MARK_NEUTRAL_HEX,
  NO_FINDING_MARK,
  SEVERITY_HEX,
  HIGH_RISK_RULES_VERSION,
  ENCRYPTION_RULES,
} from '../.test-build/apRisk.mjs';
import { createHash } from 'node:crypto';

/** What the live map used to ask. Kept so the disagreement can be asserted. */
const theOldWay = (ap) => Boolean(ap.is_vulnerable) || ap.encryption === 'OPEN';

const ap = (over = {}) => ({ bssid: 'AA:BB:CC:DD:EE:01', ssid: 'TEST', encryption: 'WPA2', ...over });

test('an open network is high risk under both, which is why this went unnoticed', () => {
  const open = ap({ encryption: 'OPEN' });
  assert.equal(isHighRiskAp(open), true);
  assert.equal(theOldWay(open), true);
});

test('WEP is high risk although no boolean says so', () => {
  /*
    The shape of the defect. WEP is broken and the rule set says so on the
    encryption alone; `is_vulnerable` is a field the engine sets from its own
    checks and need not be set here at all. Under the old test this was a green
    dot on the live map and a red one in the report.
  */
  const wep = ap({ encryption: 'WEP' });
  assert.equal(isHighRiskAp(wep), true, 'the rule set does not call WEP high risk');
  assert.equal(theOldWay(wep), false, 'the fixture no longer models the disagreement');
});

test('the two definitions are not merely different, they disagree on real rows', () => {
  /*
    Driven over a spread of records rather than one, because the point is not that
    a particular access point was mis-coloured -- it is that the live map was
    answering a question of its own on every row, and nothing compared them.
  */
  const rows = [
    ap({ encryption: 'WEP' }),
    ap({ encryption: 'OPEN', is_vulnerable: false }),
    ap({ encryption: 'WPA2', is_vulnerable: true }),
    ap({ encryption: 'WPA3' }),
    ap({ encryption: 'WPA2', wps_enabled: 1, wps_scanned_at: '2026-01-01T00:00:00Z' }),
    ap({ encryption: 'WPA2', rogue_verdict: 'CONFIRMED', rogue_score: 90 }),
    ap({ encryption: 'WPA', is_evil_twin: true }),
  ];
  const disagreements = rows.filter(r => isHighRiskAp(r) !== theOldWay(r));
  assert.ok(
    disagreements.length > 0,
    'no row distinguishes the two definitions, so this file proves nothing'
  );
});

test('the answer is the rule set\'s, not a second opinion about it', () => {
  // Stated as the identity it is, so a future shortcut here fails rather than
  // quietly reintroducing a parallel threshold.
  for (const row of [
    ap({ encryption: 'WEP' }),
    ap({ encryption: 'OPEN' }),
    ap({ encryption: 'WPA3' }),
    ap({ encryption: 'WPA2', rogue_verdict: 'CONFIRMED', rogue_score: 90 }),
  ]) {
    const expected =
      SEVERITY_ORDER[worstOf(assessAccessPoint(toApInput(row, false))).severity]
      >= SEVERITY_ORDER.HIGH;
    assert.equal(isHighRiskAp(row), expected, row.encryption);
  }
});

test('a simulated sighting is still assessed, and says it was simulated', () => {
  /*
    `simulated` is passed rather than read off the record because a live sighting
    carries it per-row while an archived one inherits it from the report. It must
    not change the verdict -- a rehearsal of a WEP network is still a WEP network
    -- only the provenance the findings carry.
  */
  const wep = ap({ encryption: 'WEP' });
  assert.equal(isHighRiskAp(wep, true), isHighRiskAp(wep, false));
  const findings = assessAccessPoint(toApInput(wep, true));
  assert.ok(findings.length > 0);
  assert.ok(findings.every(f => f.is_simulated === true), 'provenance was dropped');
});

test('a record with nothing in it is not high risk, and does not throw', () => {
  // The live map calls this on every row of every batch, including the first
  // sighting of an access point the engine has barely described.
  for (const thin of [{}, { bssid: '' }, ap({ encryption: undefined })]) {
    assert.equal(typeof isHighRiskAp(thin), 'boolean');
  }
});

// ── The version the archive list stores its counts under ────────────────────
/*
  The archive list keeps each mission's HIGH RISK count in the database
  (migration 032) and uses it only while `HIGH_RISK_RULES_VERSION` is the one it
  was counted under. A change to the answers that leaves the version alone
  would leave every stored count wrong, with nothing to say so.

  So the answers over a grid of records are held here by digest, one per
  version. When this fails, the answers moved: raise `HIGH_RISK_REVISION` in
  `apRisk.ts` (a new rule set raises the version by itself), then record the new
  digest under the new version. Recording it under the old one is the mistake
  this exists to stop.

  The grid is every security reading the rule set tells apart, crossed in full,
  each against a few WPS and rogue states, and every WPS and rogue state crossed
  in full against a few security readings; then a seeded sample across all of
  it, for the combinations neither covers. The records are rows as the archive
  list reads them.
*/
const HIGH_RISK_DIGESTS = {
  '10.1': '4c2d8b40713a0ff3',
  // Rule set 11 added web rules only: the access-point answers are the same.
  '11.1': '4c2d8b40713a0ff3',
  // So did rule set 12.
  '12.1': '4c2d8b40713a0ff3',
  // Rule set 13 changed LAN scoring and wording only.
  '13.1': '4c2d8b40713a0ff3',
};

function highRiskAnswers() {
  const encryption = [...Object.keys(ENCRYPTION_RULES), 'UNKNOWN', '', null, 'wpa2-psk', 'WPA3 SAE', 'Open', 'NOT-A-MODE'];
  const authType = [null, '', 'Open', 'OWE', 'WPA-Personal', 'WPA2-Personal', 'WPA/WPA2-Personal', 'WPA2-Enterprise',
    'WPA3-Personal', 'WPA3-Personal (WPA2 transition)', 'SAE'];
  const cipher = [null, 'None', 'WEP', 'CCMP', 'TKIP', 'CCMP+TKIP', 'TKIP+CCMP', 'GCMP-256', 'CCMP-256'];
  const owe = [null, '', 'AA:BB:CC:DD:EE:02'];
  const wpsStates = [];
  for (const wps_enabled of [0, 1]) for (const wps_locked of [0, 1])
    for (const wps_version of [null, '1.0', '2.0', '2', 'x'])
      for (const wps_scanned_at of [null, '2026-12-01 10:00:00']) wpsStates.push({ wps_enabled, wps_locked, wps_version, wps_scanned_at });
  const rogueStates = [];
  for (const is_evil_twin of [0, 1]) for (const rogue_verdict of [null, '', 'CLEAR', 'SUSPECTED', 'LIKELY', 'CONFIRMED', 'likely'])
    for (const rogue_score of [0, 90]) for (const connected_stations of [null, 0, 3])
      rogueStates.push({ is_evil_twin, rogue_verdict, rogue_score, connected_stations });
  const security = [];
  for (const e of encryption) for (const a of authType) for (const c of cipher) for (const o of owe)
    security.push({ encryption: e, auth_type: a, cipher: c, owe_transition_bssid: o });

  const row = (s, w, r) => ({ mission_id: 'M', bssid: 'AA:BB:CC:DD:EE:01', ssid: 'NET', vendor: 'V', channel: 6, band: '2.4G', ...s, ...w, ...r });
  const bits = [];
  const few = (list, n) => list.filter((_, i) => i % Math.ceil(list.length / n) === 0);
  for (const s of security) for (const w of few(wpsStates, 4)) for (const r of few(rogueStates, 4)) bits.push(isHighRiskAp(row(s, w, r)) ? 1 : 0);
  for (const s of few(security, 8)) for (const w of wpsStates) for (const r of rogueStates) bits.push(isHighRiskAp(row(s, w, r)) ? 1 : 0);
  let seed = 20261216;
  const next = (n) => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) % n;
  for (let i = 0; i < 50000; i++) {
    bits.push(isHighRiskAp(row(security[next(security.length)], wpsStates[next(wpsStates.length)], rogueStates[next(rogueStates.length)])) ? 1 : 0);
  }
  return { count: bits.length, high: bits.reduce((a, b) => a + b, 0), digest: createHash('sha256').update(bits.join('')).digest('hex').slice(0, 16) };
}

test('the HIGH RISK answers have not moved without the version the archive stores counts under', () => {
  const { count, high, digest } = highRiskAnswers();
  assert.ok(high > 0 && high < count, 'the grid has to have answers both ways to say anything');
  const recorded = HIGH_RISK_DIGESTS[HIGH_RISK_RULES_VERSION];
  assert.ok(recorded, `no digest recorded for version ${HIGH_RISK_RULES_VERSION}: record '${digest}' for it`);
  assert.equal(digest, recorded,
    `isHighRiskAp answers differently under version ${HIGH_RISK_RULES_VERSION}: raise HIGH_RISK_REVISION in apRisk.ts, `
    + `so every stored count is recounted, and record '${digest}' under the new version`);
});

// ── The mark on the map: shape for the problem, colour for the severity ────────
/*
  Every map draws an access point as one mark whose colour is the severity of its
  worst finding and whose shape is that finding's kind. Both are asked of the rule
  set, never of the record, so the expected values below are read from
  `assessAccessPoint` wherever a score could change between rule sets: WPS without
  lockout is HIGH here and MEDIUM under rule set 9, and the shape rule must hold
  either way.
*/

/** The worst severity the rule set gives this record, read rather than assumed. */
const worstSeverity = (row) => worstOf(assessAccessPoint(toApInput(row, false))).severity;
/** WPS read from the beacon and found on, unlocked unless `locked`. */
const wps = (over = {}, locked = false) => ap({ wps_scanned_at: '2026-12-01 10:00:00', wps_enabled: 1, wps_locked: locked ? 1 : 0, ...over });

test('four shapes, in the order that breaks a tie, and five colours ending in the neutral', () => {
  assert.deepEqual(AP_SHAPES.map(r => r.shape), ['diamond', 'triangle', 'square', 'circle']);
  for (const row of AP_SHAPES) {
    assert.ok(row.label && row.meaning && row.glyph, `${row.shape} has no key text`);
    assert.ok(!row.meaning.includes('\n'), 'a meaning is one line');
  }
  assert.deepEqual(AP_MARK_COLOURS.map(c => c.severity), ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
  // The badges' colours, so a CRITICAL mark is the red of a CRITICAL badge.
  for (const c of AP_MARK_COLOURS.slice(0, 4)) assert.equal(c.hex, SEVERITY_HEX[c.severity]);
  // No finding is quiet, and is not the INFO badge's blue nor any level's colour.
  assert.equal(AP_MARK_COLOURS[4].hex, MARK_NEUTRAL_HEX);
  assert.ok(!Object.values(SEVERITY_HEX).includes(MARK_NEUTRAL_HEX));
  assert.equal(new Set(AP_MARK_COLOURS.map(c => c.hex)).size, 5, 'two levels share a colour');
  assert.equal(markHex('critical'), SEVERITY_HEX.CRITICAL);
  assert.equal(markHex('nonsense'), MARK_NEUTRAL_HEX);
});

test('an open network is a triangle, at the severity the rule set gives it', () => {
  const open = ap({ encryption: 'OPEN' });
  assert.deepEqual(apMark(open), { severity: worstSeverity(open), shape: 'triangle' });
  assert.equal(apMark(open).severity, 'CRITICAL');
});

test('a possible rogue is a diamond, from a verdict or from the bare evil-twin flag', () => {
  for (const verdict of ['SUSPECTED', 'LIKELY', 'CONFIRMED']) {
    const row = ap({ rogue_verdict: verdict });
    assert.deepEqual(apMark(row), { severity: worstSeverity(row), shape: 'diamond' }, verdict);
  }
  const twin = ap({ is_evil_twin: true });
  assert.equal(apMark(twin).shape, 'diamond');
  // A CLEAR verdict raises nothing, so there is no rogue to draw.
  assert.deepEqual(apMark(ap({ rogue_verdict: 'CLEAR' })), NO_FINDING_MARK);
});

test('WPS is a square, locked or not, at whatever severity the rule set scores it', () => {
  for (const locked of [false, true]) {
    const row = wps({}, locked);
    assert.deepEqual(apMark(row), { severity: worstSeverity(row), shape: 'square' }, `locked=${locked}`);
  }
  // A zero in a column nobody measured is not WPS.
  assert.deepEqual(apMark(ap({ wps_enabled: 0 })), NO_FINDING_MARK);
});

test('everything else is a circle, and its colour carries the severity', () => {
  for (const encryption of ['WEP', 'WPA', 'OWE', 'SOMETHING-NEW']) {
    const row = ap({ encryption });
    const mark = apMark(row);
    assert.equal(mark.shape, 'circle', encryption);
    assert.equal(mark.severity, worstSeverity(row), encryption);
  }
  // WPA2 with TKIP, read from the beacon.
  const tkip = ap({ encryption: 'WPA2', cipher: 'TKIP' });
  assert.equal(apMark(tkip).shape, 'circle');
  assert.equal(apMark(tkip).severity, worstSeverity(tkip));
});

test('no finding is the neutral circle, not a level', () => {
  assert.deepEqual(apMark(ap({ encryption: 'WPA2' })), { severity: 'INFO', shape: 'circle' });
  assert.deepEqual(apMark(ap({ encryption: 'WPA3' })), { severity: 'INFO', shape: 'circle' });
  assert.deepEqual(apMark({}), NO_FINDING_MARK);
  assert.deepEqual(markOfFindings([]), NO_FINDING_MARK);
});

test('several findings: the shape is the worst one\'s', () => {
  // OPEN (CRITICAL) beside WPS and a suspected rogue: the open network decides.
  const open = wps({ encryption: 'OPEN', rogue_verdict: 'SUSPECTED' });
  assert.deepEqual(apMark(open), { severity: 'CRITICAL', shape: 'triangle' });
  // A locked WPS (LOW) beside WPA1 (HIGH): the encryption decides, as a circle.
  const wpa1 = wps({ encryption: 'WPA' }, true);
  assert.equal(apMark(wpa1).shape, 'circle');
  assert.equal(apMark(wpa1).severity, worstSeverity(wpa1));
});

test('a tie at the worst severity goes to rogue, then open, then WPS', () => {
  // OPEN and a confirmed rogue are both CRITICAL.
  const both = ap({ encryption: 'OPEN', rogue_verdict: 'CONFIRMED' });
  const severities = assessAccessPoint(toApInput(both, false)).map(f => f.severity);
  assert.deepEqual([...new Set(severities)], ['CRITICAL'], 'the premise of this test moved');
  assert.deepEqual(apMark(both), { severity: 'CRITICAL', shape: 'diamond' });

  // Built from findings, so the order holds whatever the scores become.
  const f = (category, severity, key = '') => ({
    subject_type: 'AP', subject_id: 'AA', category, severity, risk_score: 0,
    fingerprint: ['AP', 'AA', category, key].filter(Boolean).join('|'),
  });
  assert.equal(markOfFindings([f('wps', 'HIGH'), f('encryption', 'HIGH', 'OPEN')]).shape, 'triangle');
  assert.equal(markOfFindings([f('encryption', 'HIGH', 'WPA'), f('wps', 'HIGH')]).shape, 'square');
  assert.equal(markOfFindings([f('wps', 'HIGH'), f('rogue_ap', 'HIGH'), f('encryption', 'HIGH', 'OPEN')]).shape, 'diamond');
  // A tie is decided by severity, not by a score the reader cannot see.
  assert.equal(markOfFindings([{ ...f('wps', 'HIGH'), risk_score: 99 }, { ...f('rogue_ap', 'HIGH'), risk_score: 70 }]).shape, 'diamond');
});

test('WPS unlocked beside WPA1: a square when the rule set ties them, the worse one otherwise', () => {
  // HIGH and HIGH under rule set 8; rule set 9 makes unlocked WPS MEDIUM. Either way.
  const row = wps({ encryption: 'WPA' });
  const findings = assessAccessPoint(toApInput(row, false));
  const wpsSev = findings.find(x => x.category === 'wps').severity;
  const encSev = findings.find(x => x.category === 'encryption').severity;
  const expected = SEVERITY_ORDER[wpsSev] >= SEVERITY_ORDER[encSev] ? 'square' : 'circle';
  assert.equal(apMark(row).shape, expected);
});

test('an open network is told apart by the rule key in its fingerprint, not by the column', () => {
  const [open] = assessAccessPoint(toApInput(ap({ encryption: 'open' }), false));
  assert.equal(findingShape(open), 'triangle');
  const [wep] = assessAccessPoint(toApInput(ap({ encryption: 'WEP' }), false));
  assert.equal(findingShape(wep), 'circle');
  const [owe] = assessAccessPoint(toApInput(ap({ encryption: 'OPEN', auth_type: 'OWE' }), false));
  assert.equal(findingShape(owe), owe.category === 'encryption' && owe.fingerprint.endsWith('|OPEN') ? 'triangle' : 'circle');
});

test('the mark agrees with the RISK filter on every row', () => {
  const rows = [
    ap({ encryption: 'OPEN' }), ap({ encryption: 'WEP' }), ap({ encryption: 'WPA' }), ap({ encryption: 'WPA2' }),
    ap({ is_evil_twin: true }), ap({ rogue_verdict: 'LIKELY' }), wps(), wps({}, true), ap({ encryption: 'OWE' }), {},
  ];
  for (const row of rows) {
    const mark = apMark(row);
    assert.equal(isHighRiskSeverity(mark.severity), isHighRiskAp(row), JSON.stringify(row));
    assert.equal(mark.severity, worstSeverity(row), JSON.stringify(row));
  }
});

test('marks by subject come from the findings given, by BSSID in any case, and ignore hosts', () => {
  const findings = [
    ...assessAccessPoint(toApInput(ap({ bssid: 'aa:bb:cc:00:00:01', encryption: 'OPEN' }), false)),
    ...assessAccessPoint(toApInput(wps({ bssid: 'AA:BB:CC:00:00:02' }), false)),
    { subject_type: 'HOST', subject_id: 'AA:BB:CC:00:00:03', category: 'exposed_service', severity: 'CRITICAL', risk_score: 95, fingerprint: 'HOST|x' },
  ];
  const markFor = markBySubject(findings);
  assert.equal(markFor('AA:BB:CC:00:00:01').shape, 'triangle');
  assert.equal(markFor('aa:bb:cc:00:00:02').shape, 'square');
  assert.deepEqual(markFor('AA:BB:CC:00:00:03'), NO_FINDING_MARK);
  assert.deepEqual(markFor(undefined), NO_FINDING_MARK);
});
