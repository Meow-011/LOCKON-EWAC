/**
 * Tests for the report-archive helpers.
 *
 *     npm run test:archive
 *
 * Why this exists.
 *
 * `src/lib/report/archive.ts` is 777 lines and 51 exports, and it was extracted
 * out of `ReportsPage.tsx` precisely so it could be reached from a test — the
 * file's own header says so. The extraction landed; the tests did not. It sat
 * untested for three days while being the layer that decides what every export
 * says: which rows an archive yields, whether a measurement was taken at all,
 * and how an uncertain position is worded.
 *
 * That matters more here than line count suggests. Nearly every function in this
 * module encodes a distinction the project has already been burned by, and the
 * distinctions are all of the same shape: **absent is not zero, and unmeasured is
 * not negative.** A NULL mirror coordinate read as `0, 0` drew 189 access points
 * into the Gulf of Guinea. A `wps_enabled` column default read as an observation
 * printed a beacon parse that never ran. A missing error radius printed as
 * "+/- 0 m" — a perfect fix. Each of those was a one-character coercion, and each
 * one reached a document somebody was meant to act on.
 *
 * So these tests are mostly about the null and empty cases, not the happy path.
 * Where a function has a "this was not measured" branch, the test states what the
 * report would claim if the branch broke, because that sentence is the actual
 * regression — not the assertion.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AMBIGUOUS_FLAG,
  HEURISTIC_ONLY_INDICATOR,
  LOCATION_METHOD_LABEL,
  LOCATION_METHOD_NOTE,
  PATH_LOSS_EXPONENT,
  SEVERITY_RGB,
  apMirror,
  apsOf,
  ascii,
  assessReport,
  circlePolygon,
  dirbusterOf,
  errText,
  formatCoord,
  formatErrorRadius,
  formatLocationConfidence,
  formatMetres,
  hostsOf,
  isMirrorAmbiguous,
  isWirelessReport,
  locationMethodLabel,
  locationMethodNote,
  locationNotesOf,
  medianOf,
  missionIdOf,
  positionCaveats,
  rogueIndicatorsOf,
  rogueVerdictOf,
  serviceObservationsOf,
  smbEnumOf,
  smbEnumsOf,
  tlsInspectionsOf,
  traceroutePathsOf,
  stableSelectionId,
  summarisePositions,
  positionCell,
  isMovingWithRig,
  MOVING_FLAG,
  MOVING_CAVEAT,
  MOVING_LABEL,
  isHeardApart,
  isHeardFromTwoPlaces,
  UNRESOLVED_CAVEAT,
  TWO_PLACES_CAVEAT,
  movingLabelOf,
  APART_FLAG,
  APART_CAVEAT,
  APART_LABEL,
  isHeardAtTwoGroups,
  TWO_GROUPS_CAVEAT,
  TWO_GROUPS_LABEL,
  sweepScopesOf,
  toApInput,
  toHostInput,
  traceroutePathOf,
  worstBySubject,
  worstOf,
  wpsLabel,
  wpsMeasured,
  wpsObserved,
  xmlEscape,
  dedupeApsByBssid,
  featuresFor,
  plottedCount,
  routeSummary,
  describeRoute,
  basemapNote,
  splitAtGaps,
  untimedPath,
  surveyTracksFor,
} from '../.test-build/archive.mjs';

/** Values that are all falsy or all `Number()`-coercible to 0, in one place. */
const EMPTY_ISH = [null, undefined, '', 0, false, NaN, [], {}];
const ap = (over = {}) => ({ bssid: 'AA:BB:CC:DD:EE:FF', ...over });
const report = (over = {}) => ({ id: 'R1', type: 'WIFI_WARDRIVE', rawData: {}, ...over });
const finding = (over = {}) => ({
  subject_type: 'AP', subject_id: 'AA:BB:CC:DD:EE:FF', category: 'encryption',
  title: 't', severity: 'LOW', risk_score: 20, confidence: 'CONFIRMED',
  rationale: 'r', methodology: 'm', fingerprint: 'f', ...over,
});

// ── Text that has to survive a PDF font and an XML parser ───────────────────

test('ascii() folds the punctuation a field capture actually contains', () => {
  assert.equal(ascii('‘q’ “q” – • … →'), "'q' \"q\" - - ... ->");
});

test('ascii() tells apart two names that differ only in an emoji or an invisible character', () => {
  // Both printed "??Home": two networks the report could not tell apart.
  assert.equal(ascii('\u{1F337}Home'), '<U+1F337>Home');
  assert.equal(ascii('\u{1F33B}Home'), '<U+1F33B>Home');
  assert.notEqual(ascii('\u{1F337}Home'), ascii('\u{1F33B}Home'));
  // One marker per emoji, not one per half of its surrogate pair.
  assert.equal(ascii('\u{1F43A}'), '<U+1F43A>');
  // The presentation selector changes how the emoji is drawn, not which it is.
  assert.equal(ascii('\u2728\uFE0F Star'), '<U+2728> Star');
  // After anything else it is one more invisible character, and was dropped.
  assert.equal(ascii('KESTREL\uFE0F'), 'KESTREL<U+FE0F>');
  // An invisible format character gets the code point the screens show for it.
  assert.equal(ascii('Free\u200BWiFi'), 'Free<U+200B>WiFi');
  assert.equal(ascii('\u202ETSEUG'), '<U+202E>TSEUG');
  // A lone surrogate, as a malformed capture can carry, is a marker too.
  assert.equal(ascii('a\uD800b'), 'a<U+D800>b');
});

test('ascii() keeps Thai and accented Latin, and prints anything else as its code point rather than dropping it', () => {
  // jsPDF's standard fonts are WinAnsi: an un-mapped glyph is silently lost, so a
  // Cyrillic or Chinese SSID would leave a blank cell that reads as "no SSID".
  // It reaches the page as the characters' code points instead -- an empty cell
  // reads as "this network has no name". (It was a run of question marks.)
  // Thai is the exception: the report carries a Thai font and draws it, every
  // vowel and tone mark included (it printed '??????' here before that).
  assert.equal(ascii('สวัสดี'), 'สวัสดี');
  assert.equal(ascii('ผู้ใช้ น้ำ ที่นี่ ปั๊ม ฿๑๒'), 'ผู้ใช้ น้ำ ที่นี่ ปั๊ม ฿๑๒');
  // Code points in the Thai block that no font assigns a glyph to are not Thai.
  assert.equal(ascii('\u0E00\u0E3B\u0E5C\u0E7F'), '<U+0E00><U+0E3B><U+0E5C><U+0E7F>');
  assert.equal(ascii('Привет 你好'), '<U+041F><U+0440><U+0438><U+0432><U+0435><U+0442> <U+4F60><U+597D>');
  // Accented Latin and Vietnamese are drawn in the same font as Thai.
  assert.equal(ascii('Café Müller Señor Łódź Đà Nẵng Phở Ţară €5™'), 'Café Müller Señor Łódź Đà Nẵng Phở Ţară €5™');
  // Composed first: "e" + combining acute is the one "é" the font has.
  assert.equal(ascii('Café'), 'Café');
  // Greek and Cyrillic look Latin-adjacent but the font has neither.
  assert.equal(ascii('Ωmega Ж'), '<U+03A9>mega <U+0416>');
  assert.equal(ascii(null), '');
  assert.equal(ascii(0), '0', 'a zero is a value, not an absent string');
});

test('ascii() keeps tabs and newlines, which carry table layout', () => {
  assert.equal(ascii('a\tb\nc'), 'a\tb\nc');
});

test('xmlEscape() escapes the ampersand first, so an entity cannot be double-built', () => {
  // `&` last would turn `<` into `&lt;` and then into `&amp;lt;`.
  assert.equal(xmlEscape('<a href="x">&\'</a>'), '&lt;a href=&quot;x&quot;&gt;&amp;&apos;&lt;/a&gt;');
});

test('xmlEscape() marks control characters, which are illegal in XML 1.0', () => {
  // An SSID is chosen by whoever owns the access point, including the one being
  // investigated. A raw 0x01 makes the whole KML unparseable.
  // They were dropped, and "KESTREL" plus 0x01 was the pin "KESTREL".
  assert.equal(xmlEscape('a\x00\x01\x08\x0b\x0c\x1fb'), 'a⟨U+0000⟩⟨U+0001⟩⟨U+0008⟩⟨U+000B⟩⟨U+000C⟩⟨U+001F⟩b');
  assert.equal(xmlEscape('KESTREL\u3164'), 'KESTREL⟨U+3164⟩');
  assert.equal(xmlEscape('keep\ttab\nand\rreturn'), 'keep\ttab\nand\rreturn');
});

test('an SSID cannot close a KML tag', () => {
  const hostile = ']]></name><Placemark><name>injected';
  assert.doesNotMatch(xmlEscape(hostile), /[<>]/);
});

test('errText() prefers the message but never returns "[object Object]" silently', () => {
  assert.equal(errText(new Error('boom')), 'boom');
  assert.equal(errText('plain'), 'plain');
  assert.equal(errText(null), 'null');
  assert.equal(errText({ code: 5 }), '[object Object]');
});

// ── Numbers that must not be invented ───────────────────────────────────────

test('a coordinate that is not a finite pair reads "no fix", never 0.00000', () => {
  assert.equal(formatCoord(13.7, 100.5), '13.70000, 100.50000');
  for (const v of [null, undefined, NaN, Infinity, '13.7']) {
    assert.equal(formatCoord(v, 100.5), 'no fix', `lat ${String(v)}`);
    assert.equal(formatCoord(13.7, v), 'no fix', `lon ${String(v)}`);
  }
});

test('an absent error radius is "no stated radius", not a perfect fix', () => {
  // `+/- 0 m` claims the transmitter was located exactly. That is what a
  // `Number(null)`-based read printed for every unpositioned access point.
  assert.equal(formatErrorRadius(null), 'no stated radius');
  assert.equal(formatErrorRadius(undefined), 'no stated radius');
  assert.equal(formatErrorRadius(NaN), 'no stated radius');
  assert.equal(formatErrorRadius(-1), 'no stated radius');
  assert.equal(formatErrorRadius(0), '+/- 0.0 m', 'a measured zero is still a measurement');
});

test('a radius is printed whole above 10 m and to a decimal below it', () => {
  assert.equal(formatErrorRadius(42.4), '+/- 42 m');
  assert.equal(formatErrorRadius(10), '+/- 10 m');
  assert.equal(formatErrorRadius(9.94), '+/- 9.9 m');
});

test('formatMetres() reports an absent separation as n/r', () => {
  assert.equal(formatMetres(null), 'n/r');
  assert.equal(formatMetres(-5), 'n/r');
  assert.equal(formatMetres(0), '0.0 m');
  assert.equal(formatMetres(123.6), '124 m');
});

test('a localization confidence of 1 is the worst case, not 100%', () => {
  /*
    The regression this locks. Both producers clamp to a whole 1..99
    (`radiusToConfidence`, and the GPR engine of earlier versions), so `1` is the floor — reached by any
    error radius past roughly 295 m. An earlier implementation multiplied
    anything `<= 1` by 100 and printed that single worst case as "100%": the
    least certain position in the survey, presented as the most certain.
  */
  assert.equal(formatLocationConfidence(1), '1%');
  assert.equal(formatLocationConfidence(0.9), '1%', 'rounds into the domain');
  assert.equal(formatLocationConfidence(99), '99%');
});

test('a confidence outside the scale is unavailable rather than coerced', () => {
  for (const v of [null, undefined, NaN, Infinity, 0, 0.4, 101, -5, '50']) {
    assert.equal(formatLocationConfidence(v), 'n/r', `confidence ${String(v)}`);
  }
});

test('medianOf() returns null for an empty set rather than 0', () => {
  // A median of 0 m would appear in the report as a survey that located
  // everything perfectly.
  assert.equal(medianOf([]), null);
  assert.equal(medianOf([5]), 5);
  assert.equal(medianOf([1, 3]), 2);
  assert.equal(medianOf([3, 1, 2]), 2);
});

test('medianOf() does not sort lexicographically and does not mutate its input', () => {
  const input = [10, 9, 100];
  assert.equal(medianOf(input), 10, 'default Array.sort() would answer 100 here');
  assert.deepEqual(input, [10, 9, 100]);
});

// ── The mirror candidate: the bug that drew a line to the Gulf of Guinea ─────

test('an access point with no mirror candidate has no mirror', () => {
  /*
    The premise, stated so this file cannot quietly become about a problem that
    no longer exists: `Number(null)` is 0, and 0 is finite. A `finiteNumber`
    helper built on `Number()` therefore turned two NULL columns into the
    coordinate `0, 0`, and the archive map drew a dashed line from Thailand to
    the Gulf of Guinea for 189 of 196 access points, each labelled as the second
    equally good position for that network.
  */
  assert.equal(Number(null), 0);
  assert.ok(Number.isFinite(Number(null)));

  for (const v of EMPTY_ISH) {
    assert.equal(apMirror(ap({ location_mirror_lat: v, location_mirror_lon: v })), null,
      `mirror from ${JSON.stringify(v)} must not be a position`);
  }
  assert.equal(apMirror(ap()), null);
  assert.equal(apMirror(null), null);
});

test('a real mirror candidate survives, with its separation', () => {
  const m = apMirror(ap({
    location_mirror_lat: 13.7, location_mirror_lon: 100.5, location_mirror_distance_m: 80,
  }));
  assert.deepEqual(m, { lat: 13.7, lon: 100.5, distanceM: 80 });
});

test('a mirror candidate with no recorded separation is still a candidate', () => {
  // Losing the whole alternative position because one number was missing would
  // turn an ambiguous fix back into a confident one.
  const m = apMirror(ap({ location_mirror_lat: 13.7, location_mirror_lon: 100.5 }));
  assert.equal(m.distanceM, null);
});

test('either signal alone makes a position mirror-ambiguous', () => {
  // The flag is the estimator's verdict on the route; a stored candidate means it
  // produced one. Requiring both would let a null flag column present an
  // ambiguous fix as decided.
  assert.equal(isMirrorAmbiguous(ap({ geometry_ambiguous: 1 })), true);
  assert.equal(isMirrorAmbiguous(ap({ location_mirror_lat: 13.7, location_mirror_lon: 100.5 })), true);
  assert.equal(isMirrorAmbiguous(ap()), false);
});

test('the mirror warning names the alternative position and how to resolve it', () => {
  const caveats = positionCaveats(ap({
    location_mirror_lat: 13.7, location_mirror_lon: 100.5, location_mirror_distance_m: 80,
  }));
  assert.equal(caveats.length, 1);
  assert.match(caveats[0], /MIRROR-AMBIGUOUS/);
  assert.match(caveats[0], /13\.70000, 100\.50000/);
  assert.match(caveats[0], /about 80 m away/);
  assert.match(caveats[0], /at least one turn/, 'a caveat the reader cannot act on is half a caveat');
});

test('an ambiguous position with no recorded candidate still warns', () => {
  const caveats = positionCaveats(ap({ geometry_ambiguous: 1 }));
  assert.equal(caveats.length, 1);
  assert.match(caveats[0], /alternative position was not recorded/);
});

test('the warning is not duplicated when the estimator already wrote one', () => {
  const caveats = positionCaveats(ap({
    geometry_ambiguous: 1,
    location_notes: JSON.stringify(['Mirror candidate present; side of track undetermined.']),
  }));
  assert.equal(caveats.length, 1);
  assert.match(caveats[0], /^Mirror candidate present/);
});

test('a confident position carries only the estimator notes', () => {
  assert.deepEqual(positionCaveats(ap({ location_notes: '["fewer than 5 sightings"]' })),
    ['fewer than 5 sightings']);
  assert.deepEqual(positionCaveats(ap()), []);
});

// ── Caveats arrive from a database column and from imported files ───────────

test('location notes are read from a JSON array, an array, or neither', () => {
  assert.deepEqual(locationNotesOf(ap({ location_notes: '["a","b"]' })), ['a', 'b']);
  assert.deepEqual(locationNotesOf(ap({ location_notes: ['a', 'b'] })), ['a', 'b']);
  assert.deepEqual(locationNotesOf(ap({ location_notes: null })), []);
  assert.deepEqual(locationNotesOf(ap({ location_notes: '' })), []);
  assert.deepEqual(locationNotesOf(ap({ location_notes: '   ' })), []);
  assert.deepEqual(locationNotesOf(ap()), []);
});

test('blank and non-string entries are dropped, and the rest are trimmed', () => {
  assert.deepEqual(locationNotesOf(ap({ location_notes: ['  a  ', '', '   ', 7, null, 'b'] })), ['a', 'b']);
});

test('an unparseable caveat is shown rather than lost', () => {
  // A caveat is the last thing that should disappear into a catch block: the
  // reader ends up with a position and no statement of its limits.
  assert.deepEqual(locationNotesOf(ap({ location_notes: 'not json at all' })), ['not json at all']);
  assert.deepEqual(locationNotesOf(ap({ location_notes: '"just a string"' })), ['just a string']);
});

test('an unparseable caveat is capped so one bad column cannot flood a page', () => {
  const notes = locationNotesOf(ap({ location_notes: 'x'.repeat(5000) }));
  assert.equal(notes[0].length, 500);
});

// ── WPS: the three states that must never collapse into two ─────────────────

test('an unscanned access point is "not measured", not "not advertised"', () => {
  /*
    `wps_enabled` is INTEGER NOT NULL DEFAULT 0 (migration 008), so a zero is the
    column default for every row ever inserted. Reading it as an observation made
    the report state that no access point advertised WPS "in its beacon" —
    describing a beacon parse that had never run, hedged in language that read as
    rigour. `wps_scanned_at` (migration 013) is what tells the two apart.
  */
  assert.equal(wpsMeasured(ap({ wps_enabled: 0 })), false);
  assert.equal(wpsLabel(ap({ wps_enabled: 0 })), 'not measured');
  assert.equal(wpsLabel(ap()), 'not measured');
});

test('a scan that found no WPS is a real negative result', () => {
  const scanned = ap({ wps_enabled: 0, wps_scanned_at: '2026-09-29T10:00:00Z' });
  assert.equal(wpsMeasured(scanned), true);
  assert.equal(wpsObserved(scanned), false);
  assert.equal(wpsLabel(scanned), 'not advertised');
});

test('a blank scan timestamp does not count as a scan', () => {
  assert.equal(wpsMeasured(ap({ wps_enabled: 0, wps_scanned_at: '   ' })), false);
});

test('a positive WPS flag is trusted on its own, for archives predating migration 013', () => {
  // A true there could only have come from a real beacon parse.
  assert.equal(wpsMeasured(ap({ wps_enabled: 1 })), true);
  assert.equal(wpsObserved(ap({ wps_enabled: true })), true);
  assert.equal(wpsLabel(ap({ wps_enabled: 1 })), 'ENABLED (unlocked)');
  assert.equal(wpsLabel(ap({ wps_enabled: 1, wps_locked: 1 })), 'ENABLED (rate-limited)');
});

test('only a positive observation reaches the rule set as WPS', () => {
  assert.equal(toApInput(ap({ wps_enabled: 0 }), false).wps_enabled, false);
  assert.equal(toApInput(ap({ wps_enabled: 1 }), false).wps_enabled, true);
});

test('the advertised WPS version reaches the rule set, which scores by it', () => {
  // Rule set 9: unlocked WPS 2.0 is MEDIUM, 1.0 or no version HIGH. Dropping
  // the version here would score every archived 2.0 access point as HIGH.
  assert.equal(toApInput(ap({ wps_enabled: 1, wps_version: '2.0' }), false).wps_version, '2.0');
  assert.equal(toApInput(ap({ wps_enabled: 1 }), false).wps_version, undefined);
  assert.equal(toApInput(ap({ wps_enabled: 1, wps_version: null }), false).wps_version, undefined);
  const wps = row => worstOf(assessReport(report({ rawData: { aps: [ap(row)] } }))).severity;
  assert.equal(wps({ wps_enabled: 1, wps_version: '2.0' }), 'MEDIUM');
  assert.equal(wps({ wps_enabled: 1, wps_version: '1.0' }), 'HIGH');
});

// ── A bare boolean is not a verdict ────────────────────────────────────────

test('an engine verdict is carried through, upper-cased', () => {
  const r = rogueVerdictOf(ap({ rogue_verdict: 'confirmed', rogue_indicators: [{ code: 'c', weight: 50, detail: 'd' }] }));
  assert.equal(r.verdict, 'CONFIRMED');
  assert.equal(r.heuristicOnly, false);
  assert.deepEqual(r.indicators, [{ code: 'c', weight: 50, detail: 'd' }]);
});

test('a legacy is_evil_twin boolean becomes SUSPECTED with the reason spelled out', () => {
  /*
    The old same-SSID/different-encryption rule labelled every WPA2/WPA3
    transition deployment an evil twin and accused the legitimate access point
    alongside the impostor. Presenting that as CONFIRMED would put an accusation
    in a report with a heuristic behind it.
  */
  const r = rogueVerdictOf(ap({ is_evil_twin: 1 }));
  assert.equal(r.verdict, 'SUSPECTED');
  assert.equal(r.heuristicOnly, true);
  assert.deepEqual(r.indicators, [HEURISTIC_ONLY_INDICATOR]);
  assert.match(HEURISTIC_ONLY_INDICATOR.detail, /equally the pattern of a legitimate/);
});

test('no verdict and no flag yields no verdict, not CLEAR', () => {
  // CLEAR is a statement that the scorer ran and found nothing. Undefined means
  // it did not run, and the caller is the one that decides how to word that.
  const r = rogueVerdictOf(ap());
  assert.equal(r.verdict, undefined);
  assert.deepEqual(r.indicators, []);
  assert.equal(rogueVerdictOf(ap({ rogue_verdict: '   ' })).verdict, undefined);
});

test('malformed indicators are dropped rather than rendered as blank rows', () => {
  const got = rogueIndicatorsOf(ap({
    rogue_indicators: [{ detail: 'kept' }, { code: 'x' }, null, 'string', { detail: 7 }],
  }));
  assert.deepEqual(got, [{ code: 'indicator', weight: 0, detail: 'kept' }]);
  assert.deepEqual(rogueIndicatorsOf(ap({ rogue_indicators: 'not an array' })), []);
});

// ── Reading an archive ─────────────────────────────────────────────────────

test('AP rows are found under either key the engine has used', () => {
  assert.deepEqual(apsOf(report({ rawData: { accessPoints: [{ bssid: 'A' }] } })), [{ bssid: 'A' }]);
  assert.deepEqual(apsOf(report({ rawData: { aps: [{ bssid: 'B' }] } })), [{ bssid: 'B' }]);
  assert.deepEqual(apsOf(report({ rawData: {} })), []);
  assert.deepEqual(apsOf(report({ rawData: { accessPoints: 'nope' } })), []);
  assert.deepEqual(apsOf(report({ rawData: null })), []);
});

test('a row that is not an object is not an access point or a host', () => {
  // The table read `ap.bssid` off each row, so `accessPoints: [null]` in an
  // archive stored before imports were checked threw on every visit to Reports.
  assert.deepEqual(apsOf(report({ rawData: { accessPoints: [null, 7, 'x', [1], { bssid: 'A' }] } })), [{ bssid: 'A' }]);
  assert.deepEqual(hostsOf(report({ type: 'INTRUSION', rawData: { hosts: [null, { ip: '10.0.0.1' }] } })), [{ ip: '10.0.0.1' }]);
});

test('every archive that is not an INTRUSION sweep is a wireless survey', () => {
  // Testing for WIFI_WARDRIVE exactly meant a WIFI_SCAN archive was rendered
  // through the LAN-host path and came out empty.
  assert.equal(isWirelessReport(report({ type: 'WIFI_WARDRIVE' })), true);
  assert.equal(isWirelessReport(report({ type: 'WIFI_SCAN' })), true);
  assert.equal(isWirelessReport(report({ type: 'INTRUSION' })), false);
});

test('the optional archive sections are absent rather than empty when unrecorded', () => {
  const bare = report({ type: 'INTRUSION' });
  assert.deepEqual(hostsOf(bare), []);
  assert.deepEqual(sweepScopesOf(bare), []);
  assert.deepEqual(serviceObservationsOf(bare), []);
  assert.equal(smbEnumOf(bare), null);
  assert.equal(traceroutePathOf(bare), null);
  assert.equal(missionIdOf(bare), null);
});

test('an SMB or traceroute payload must be an object, not an array', () => {
  assert.equal(smbEnumOf(report({ rawData: { smbEnum: [] } })), null);
  assert.deepEqual(smbEnumOf(report({ rawData: { smbEnum: { target: 'x' } } })), { target: 'x' });
  assert.equal(traceroutePathOf(report({ rawData: { traceroutePath: [] } })), null);
});

test('a dirbuster run that did not record completeness is null, not false', () => {
  /*
    Three distinct states, kept distinct all the way to the page: only an
    exhausted wordlist licenses a statement about the paths that did *not*
    respond. `false` would let the report say the enumeration finished.
  */
  assert.deepEqual(dirbusterOf(report()), { hits: [], complete: null });
  assert.deepEqual(dirbusterOf(report({ rawData: { dirbuster: { hits: [1] } } })), { hits: [1], complete: null });
  assert.equal(dirbusterOf(report({ rawData: { dirbuster: { complete: false } } })).complete, false);
  assert.equal(dirbusterOf(report({ rawData: { dirbuster: { complete: true } } })).complete, true);
  assert.equal(dirbusterOf(report({ rawData: { dirbuster: { complete: 'yes' } } })).complete, null);
});

test('a mission id is read under any of the three keys, and blank is none', () => {
  assert.equal(missionIdOf(report({ rawData: { missionId: 'm1' } })), 'm1');
  assert.equal(missionIdOf(report({ rawData: { mission_id: 'm2' } })), 'm2');
  assert.equal(missionIdOf(report({ rawData: { mission: { id: 'm3' } } })), 'm3');
  assert.equal(missionIdOf(report({ rawData: { missionId: '  ' } })), null);
});

// ── One label per subject, everywhere ──────────────────────────────────────

test('the worst finding wins, and ties break on score rather than arrival order', () => {
  const worst = worstOf([
    finding({ severity: 'LOW', risk_score: 20 }),
    finding({ severity: 'CRITICAL', risk_score: 95, confidence: 'SUSPECTED' }),
    finding({ severity: 'CRITICAL', risk_score: 92, confidence: 'CONFIRMED' }),
  ]);
  assert.deepEqual(worst, { severity: 'CRITICAL', confidence: 'SUSPECTED' });
});

test('no findings is INFO with no confidence, not CRITICAL and not a crash', () => {
  assert.deepEqual(worstOf([]), { severity: 'INFO', confidence: null });
});

test('worstBySubject matches a BSSID regardless of case', () => {
  // The engine emits BSSIDs with a trailing colon and mixed case; a lookup that
  // missed would silently label a vulnerable access point INFO.
  const lookup = worstBySubject([finding({ subject_id: 'aa:bb:cc:dd:ee:ff', severity: 'CRITICAL', risk_score: 95 })]);
  assert.equal(lookup('AA:BB:CC:DD:EE:FF').severity, 'CRITICAL');
  assert.equal(lookup('aa:BB:cc:DD:ee:FF').severity, 'CRITICAL');
  assert.equal(lookup('99:99:99:99:99:99').severity, 'INFO');
  assert.equal(lookup(null).severity, 'INFO');
});

// ── A selection id that means something ────────────────────────────────────

test('the same selection always produces the same id, in any order', () => {
  // `MULTI-${Date.now()}` was a fresh number on every export of identical
  // content, recorded nowhere, so a reader could not tie two copies together.
  assert.equal(stableSelectionId(['a', 'b']), stableSelectionId(['b', 'a']));
  assert.notEqual(stableSelectionId(['a', 'b']), stableSelectionId(['a', 'c']));
  assert.match(stableSelectionId(['a']), /^[0-9A-F]{8}$/);
  assert.match(stableSelectionId([]), /^[0-9A-F]{8}$/);
});

// ── Position quality across a survey ───────────────────────────────────────

test('an access point with no fix is not counted as positioned', () => {
  const q = summarisePositions([
    ap({ latitude: 13.7, longitude: 100.5, location_error_m: 40 }),
    ap({ latitude: null, longitude: null }),
    ap({}),
  ]);
  assert.equal(q.total, 3);
  assert.equal(q.positioned, 1);
  assert.equal(q.medianErrorM, 40);
});

test('exactly 0, 0 is rejected, because no survey here produces it', () => {
  assert.equal(summarisePositions([ap({ latitude: 0, longitude: 0 })]).positioned, 0);
  assert.equal(summarisePositions([ap({ latitude: 0, longitude: 100.5 })]).positioned, 1,
    'a single zero component is still a real place');
});

test('a positioned access point with no radius is counted as missing one, not as zero', () => {
  const q = summarisePositions([
    ap({ latitude: 13.7, longitude: 100.5 }),
    ap({ latitude: 13.8, longitude: 100.6, location_error_m: 20 }),
  ]);
  assert.equal(q.positioned, 2);
  assert.equal(q.radiusStated, 1);
  assert.equal(q.radiusMissing, 1);
  assert.equal(q.medianErrorM, 20, 'the missing radius must not drag the median toward 0');
  assert.equal(q.worstErrorM, 20);
});

test('well constrained means one side of the road was determined, and is counted apart', () => {
  const q = summarisePositions([
    ap({ latitude: 13.7, longitude: 100.5, location_error_m: 10 }),
    ap({ latitude: 13.8, longitude: 100.6, location_error_m: 90, geometry_ambiguous: 1 }),
  ]);
  assert.equal(q.ambiguous, 1);
  assert.equal(q.wellConstrained, 1);
  assert.equal(q.medianErrorM, 50);
  assert.equal(q.medianWellConstrainedM, 10);
  assert.equal(q.ambiguousAps.length, 1);
});

test('an unresolved position is counted apart, and is not well constrained', () => {
  // `isMirrorAmbiguous` is false for an unresolved estimate, so "positioned and
  // not ambiguous" put the operator's standing point among the well-constrained
  // positions -- and its radius into their median.
  const q = summarisePositions([
    ap({ latitude: 13.7, longitude: 100.5, location_error_m: 10 }),
    ap({ latitude: 13.8, longitude: 100.6, location_error_m: 80, geometry_ambiguous: 1, location_resolved: false }),
  ]);
  assert.equal(q.positioned, 2);
  assert.equal(q.unresolved, 1);
  assert.equal(q.ambiguous, 0);
  assert.equal(q.wellConstrained, 1);
  assert.equal(q.medianWellConstrainedM, 10);
  assert.equal(q.unresolvedAps.length, 1);
});

test('an access point that moved with the rig is in none of the position figures', () => {
  // A hotspot in the car carries the receiver's position and no estimate. It
  // was counted as positioned and resolved within 70 m.
  const tether = ap({ latitude: 13.75, longitude: 100.55, location_resolved: false, location_moving: true,
                      location_error_m: null, location_notes: JSON.stringify(['Moves with the rig: heard at -60 dBm or stronger from places 1389 m apart (40 strong points).']) });
  const q = summarisePositions([
    ap({ latitude: 13.7, longitude: 100.5, location_error_m: 10 }),
    ap({ latitude: 13.8, longitude: 100.6, location_error_m: 80, location_resolved: false }),
    tether,
  ]);
  assert.equal(q.total, 3);
  assert.equal(q.positioned, 2);
  assert.equal(q.unresolved, 1, 'not counted as a survey that did not move far enough');
  assert.equal(q.moving, 1);
  assert.equal(q.movingAps.length, 1);
  assert.equal(q.wellConstrained, 1);
  assert.equal(q.radiusMissing, 0);

  assert.equal(isMovingWithRig(tether), true);
  assert.equal(isMovingWithRig({ ...tether, location_resolved: true }), false, 'the flag alone, on a resolved row, is not trusted');
  assert.equal(positionCell(tether), `${MOVING_FLAG}\nmoved with the survey vehicle; not placed`, 'no coordinate is printed for it');
  const caveats = positionCaveats(tether);
  assert.equal(caveats[0], MOVING_CAVEAT);
  assert.ok(!caveats.some(c => /did not move far enough/.test(c)));
  assert.equal(caveats.length, 1, 'the estimator note says the same thing and is not repeated');
});

test('an access point heard too far apart is named as such, not as a hotspot in the car', () => {
  // v2.1.0: no position, like one that moved with the rig, but not "in the
  // vehicle": a radio carried between two places, or two with one address.
  const apart = ap({ latitude: 19.8421, longitude: -141.2367, location_resolved: false, location_moving: true,
                     location_apart: true, location_error_m: null,
                     location_notes: JSON.stringify(['Heard at places too far apart for one fixed transmitter: two groups of places 1712 m apart at the nearest.']) });
  const tether = { ...apart, location_apart: false,
                   location_notes: JSON.stringify(['Moves with the rig: heard at -60 dBm or stronger from places 1389 m apart (40 strong points).']) };
  const q = summarisePositions([ap({ latitude: 19.843, longitude: -141.236, location_error_m: 10 }), apart]);
  assert.equal(q.positioned, 1, 'not positioned');
  assert.equal(q.unresolved, 0, 'not a survey that did not move far enough either');
  assert.equal(q.moving, 1);

  assert.equal(isHeardApart(apart), true);
  assert.equal(isHeardApart(tether), false);
  assert.equal(isHeardApart({ ...apart, location_resolved: true }), false, 'the flag alone, on a resolved row, is not trusted');
  assert.equal(movingLabelOf(apart), APART_LABEL);
  assert.equal(movingLabelOf(tether), MOVING_LABEL);
  assert.equal(positionCell(apart), `${APART_FLAG}\ndoes not fit one fixed transmitter; not placed`, 'no coordinate is printed for it');
  assert.equal(positionCell(tether), `${MOVING_FLAG}\nmoved with the survey vehicle; not placed`);
  assert.deepEqual(positionCaveats(apart), [APART_CAVEAT], 'the estimator note says the same thing and is not repeated');
  assert.doesNotMatch(APART_CAVEAT, /vehicle|rig|hotspot/i);
  // v2.1.1: what would explain the readings, a loud fixed access point among
  // them, and not a verdict on which.
  assert.match(APART_CAVEAT, /the readings do not fit one fixed transmitter: a radio carried between the places, two radios with this address, or a long-range or elevated access point/);
  assert.doesNotMatch(APART_CAVEAT, /more than one radio|so it is a radio/);
});

test('one heard at two groups of places keeps its position, is said to be in doubt, and is not well constrained', () => {
  // v2.1.4 (the v2.1.3 review's idea 1): placed, because one fixed access
  // point could be heard at both groups, but two radios with one address, or
  // one carried, explain the readings better.
  const note = 'Heard at two groups of places 560 m apart, at -48 dBm and -51 dBm at best, and the readings of each fall off towards a transmitter of its own, the two about 499 m apart: one position fits both groups far worse than one each. One fixed access point of up to 1 W could still be heard at both, so it is placed, but the position and its radius may be neither radio\'s: two radios with this address, or one carried between the places, would explain the readings.';
  const at = { latitude: 19.8421, longitude: -141.2367 };
  const two = ap({ ...at, location_error_m: 180, location_two_groups: true, location_notes: JSON.stringify([note]) });
  const q = summarisePositions([ap({ ...at, location_error_m: 20 }), two]);
  assert.equal(q.positioned, 2, 'it keeps its position');
  assert.equal(q.wellConstrained, 1, 'counted well constrained');
  assert.equal(q.medianWellConstrainedM, 20, 'its radius is in the well-constrained median');
  assert.equal(q.moving, 0);

  assert.equal(isHeardAtTwoGroups(two), true);
  // The note alone is enough (a record that lost the flag), and the flag alone.
  assert.equal(isHeardAtTwoGroups({ ...two, location_two_groups: undefined }), true);
  assert.equal(isHeardAtTwoGroups({ ...two, location_notes: null }), true);
  assert.equal(isHeardAtTwoGroups(ap({ ...at, location_error_m: 20 })), false);
  // Neither on a record with no position.
  assert.equal(isHeardAtTwoGroups({ ...two, location_resolved: false }), false);
  assert.equal(TWO_GROUPS_LABEL, 'heard at two groups of places');
  // The estimator's note says it with its figures, so the caveat is not added again.
  assert.deepEqual(positionCaveats(two), [note]);
  assert.deepEqual(positionCaveats({ ...two, location_notes: null }), [TWO_GROUPS_CAVEAT]);
  assert.match(TWO_GROUPS_CAVEAT, /^HEARD AT TWO GROUPS OF PLACES: /);
  // It never claims to know which: a fixed access point is still possible.
  assert.match(TWO_GROUPS_CAVEAT, /One fixed access point of up to 1 W could still be heard at both, so it is placed/);
});

test('one heard from only two places is not said to be where a receiver that did not move stood', () => {
  /*
    The caveat put first on every unresolved position said the receiver did not
    move far enough and the coordinate was where the sightings were taken; the
    note under it said the network was heard from two places 30 m apart and
    marked at the middle of them.
  */
  const at = { latitude: 19.8421, longitude: -141.2367, location_resolved: false, location_error_m: 31.4 };
  const two = ap({ ...at, location_notes: JSON.stringify(['Heard from only two places, 30.0 m apart: too few to locate this transmitter.']) });
  const parked = ap({ ...at, location_notes: JSON.stringify(['The receiver did not move far enough to locate this transmitter: 4.0 m of travel against the 25 m needed.']) });
  assert.equal(isHeardFromTwoPlaces(two), true);
  assert.equal(isHeardFromTwoPlaces(parked), false);
  assert.equal(isHeardFromTwoPlaces({ ...two, location_resolved: true }), false, 'only an unresolved position is the middle of two places');
  const caveats = positionCaveats(two);
  assert.equal(caveats[0], TWO_PLACES_CAVEAT);
  assert.match(caveats[0], /heard from only two places.*the middle of the two/);
  assert.doesNotMatch(caveats.join(' '), /did not move far enough|where the sightings were taken/);
  assert.equal(caveats.length, 2, 'the note itself is kept, with its distance');
  // A receiver that did not move keeps the caveat it had.
  assert.equal(positionCaveats(parked)[0], UNRESOLVED_CAVEAT);
  // An archive with no notes, or from before notes, reads as before.
  assert.deepEqual(positionCaveats({ ...at, latitude: 19.8421 }), [UNRESOLVED_CAVEAT]);
});

test('an empty survey reports nulls, not zeroes', () => {
  const q = summarisePositions([]);
  assert.equal(q.medianErrorM, null);
  assert.equal(q.medianWellConstrainedM, null);
  assert.equal(q.worstErrorM, null);
  assert.equal(q.positioned, 0);
});

test('an unrecorded estimator is grouped as "not recorded" rather than dropped', () => {
  const q = summarisePositions([
    ap({ latitude: 13.7, longitude: 100.5, location_method: 'bayesian_grid' }),
    ap({ latitude: 13.8, longitude: 100.6 }),
    ap({ latitude: 13.9, longitude: 100.7, location_method: '' }),
  ]);
  assert.equal(q.methods.get('bayesian_grid'), 1);
  assert.equal(q.methods.get('not recorded'), 2);
});

// ── The estimator has to be named next to its coordinate ───────────────────

test('every estimator the app can select has a label and a note', () => {
  // A latitude with no method attached invites a reader to treat an
  // RSSI-weighted guess as a surveyed position.
  for (const key of ['gpr', 'bayesian_grid', 'trilateration', 'weighted_centroid', 'peak_rssi']) {
    assert.equal(typeof LOCATION_METHOD_LABEL[key], 'string');
    assert.ok(locationMethodNote(key).length > 40, `${key} needs a real note`);
  }
});

test('the printed method description is not the one the documentation retracted', () => {
  /*
    These notes are what the PDF, the CSV and the KML print beside a coordinate,
    and two of them described an implementation the code does not have.

    `docs/AP_LOCATION_METHODS.md` §3 retracted both in writing — "this section
    previously described two things the code does not do: an FSPL formula, which
    appears nowhere in the codebase, and taking the 3 strongest observations and
    intersecting circles" — and the table that the reader actually holds was not
    changed with it. The correction reached whoever went looking and not whoever
    was handed the document.

    The direction matters. "The three strongest observations intersected" is not a
    loose paraphrase of a least-squares fit over every sighting; it is the exact
    mistake §2 of that document warns about, because the weak distant readings are
    what carry the range information. A reader weighing a position was told the
    tool did the naive thing.
  */
  const note = LOCATION_METHOD_NOTE.trilateration;
  assert.doesNotMatch(note, /free[- ]space path loss|FSPL/i,
    'the FSPL formula appears nowhere in the estimator');
  assert.doesNotMatch(note, /three strongest|3 strongest/i,
    'the solver fits every sighting, and using only the strongest is the documented mistake');
  assert.match(note, /least squares/i, 'the note should say what the solver does');

  // Tied to the constant, so changing the model fails here rather than leaving
  // the document quoting an exponent nothing uses any more.
  assert.ok(note.includes(`exponent ${PATH_LOSS_EXPONENT}`),
    `the note quotes an exponent that is not PATH_LOSS_EXPONENT (${PATH_LOSS_EXPONENT})`);
});

test('the track position does not describe itself as merely biased', () => {
  /*
    "Biased toward the route travelled" invites a reader to picture a position
    that leans toward the road. It cannot leave it: a weighted average of the
    sighting positions is a convex combination of them, so with the transmitter
    40 m from a single road the measured off-track displacement was 0.0 m in
    every trial. That is a different claim and a reader is entitled to it.
  */
  const note = LOCATION_METHOD_NOTE.weighted_centroid;
  assert.match(note, /cannot report a position off the route|0\.0 m/i,
    'the note understates a hard limit as a bias');
  assert.doesNotMatch(note, /signal-strength-weighted/i,
    'the weight is inverse modelled range, not signal strength');
});

test('the estimator is named the same in the report as in the app', () => {
  // The operator selects MULTILATERATION or TRACK POSITION in Settings; the
  // report called them "FSPL trilateration" and "RSSI-weighted centroid", which
  // is two names for one method and one of them for a method that does not exist.
  assert.match(LOCATION_METHOD_LABEL.trilateration, /multilateration/i);
  assert.match(LOCATION_METHOD_LABEL.weighted_centroid, /track position/i);
});

test('an unknown or absent estimator says so instead of guessing', () => {
  assert.equal(locationMethodLabel(null), 'not recorded');
  assert.equal(locationMethodLabel('future_method'), 'future_method');
  assert.match(locationMethodNote(null), /was not recorded/);
  assert.match(locationMethodNote('future_method'), /not described in this build/);
});

// ── Drawing an uncertainty circle ──────────────────────────────────────────

test('an error circle is closed and is a circle rather than an ellipse', () => {
  const ring = circlePolygon(100.5, 13.7, 100);
  assert.equal(ring.length, 65, '64 steps plus the closing point');
  assert.deepEqual(ring[0], ring[64]);

  // A degree of longitude is shorter than a degree of latitude by cos(lat), so
  // one scale for both axes draws the wrong shape at the wrong size.
  const north = ring[16];
  const east = ring[0];
  const dLat = Math.abs(north[1] - 13.7) * 111320;
  const dLon = Math.abs(east[0] - 100.5) * 111320 * Math.cos((13.7 * Math.PI) / 180);
  assert.ok(Math.abs(dLat - 100) < 1, `north radius ${dLat}`);
  assert.ok(Math.abs(dLon - 100) < 1, `east radius ${dLon}`);
});

test('a circle near the pole does not divide by zero', () => {
  const ring = circlePolygon(0, 90, 100);
  assert.ok(ring.every(([lon, lat]) => Number.isFinite(lon) && Number.isFinite(lat)));
});

// ── Assessing a whole archive ──────────────────────────────────────────────

test('a wireless archive is assessed through the AP path', () => {
  const findings = assessReport(report({
    rawData: { accessPoints: [{ bssid: 'AA:BB:CC:DD:EE:FF', encryption: 'OPEN' }] },
  }));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'CRITICAL');
  assert.equal(findings[0].is_simulated, false);
});

test("an archive's simulated flag reaches every finding it produces", () => {
  // Simulated data stored unflagged beside real data is the failure this project
  // treats as blocking, so the flag has to survive the whole chain.
  const findings = assessReport(report({
    simulated: true,
    rawData: { accessPoints: [{ bssid: 'AA:BB:CC:DD:EE:FF', encryption: 'OPEN' }] },
  }));
  assert.equal(findings[0].is_simulated, true);
});

test('an empty archive raises nothing and does not throw', () => {
  assert.deepEqual(assessReport(report()), []);
  assert.deepEqual(assessReport(report({ type: 'INTRUSION' })), []);
});

test('the machine that ran a sweep stays out of its archive\'s findings', () => {
  const smb = { open_ports: [{ port: 445, service: 'SMB' }] };
  const findings = assessReport(report({
    type: 'INTRUSION',
    rawData: { hosts: [{ ip: '10.0.0.37', ...smb, isSelf: true }, { ip: '10.0.0.45', ...smb }] },
  }));
  assert.ok(findings.length > 0);
  assert.ok(findings.every(f => f.subject_id !== '10.0.0.37'), JSON.stringify(findings.map(f => f.subject_id)));
});

test('a per-AP simulated flag is enough on its own', () => {
  const findings = assessReport(report({
    rawData: { accessPoints: [{ bssid: 'AA:BB:CC:DD:EE:FF', encryption: 'OPEN', simulated: true }] },
  }));
  assert.equal(findings[0].is_simulated, true);
});

// ── Constants the document's layout and wording depend on ──────────────────

test('every severity level has a print colour', () => {
  for (const level of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']) {
    const rgb = SEVERITY_RGB[level];
    assert.equal(rgb.length, 3, `${level} needs an RGB triple`);
    assert.ok(rgb.every(c => Number.isInteger(c) && c >= 0 && c <= 255), `${level} out of range`);
  }
});

test('the ambiguity flag is the word the report prints', () => {
  assert.equal(AMBIGUOUS_FLAG, 'AMBIGUOUS');
});

// ── Host input ─────────────────────────────────────────────────────────────

test('the engine\'s list of accepted factory logins reaches the rule set', () => {
  /*
    The engine sends `default_creds` as a list, one entry per service that
    accepted a factory login. The frontend read it as a single object, so
    `default_creds.username` was undefined on the real payload and the finding
    never reached the report.
  */
  const input = toHostInput({ ip: '10.0.0.5', default_creds: [
    { username: 'admin', password: 'admin', port: 22, service: 'SSH' },
    { username: 'root', password: '', port: 21, service: 'FTP' },
  ] }, false);
  assert.deepEqual(input.default_creds, [
    { username: 'admin', password: 'admin', port: 22, service: 'SSH' },
    { username: 'root', password: '', port: 21, service: 'FTP' },
  ]);
});

test('an archive written with the old single-object shape still reads', () => {
  const input = toHostInput({ ip: '10.0.0.5', default_creds: { username: 'admin', password: 'admin' } }, false);
  assert.deepEqual(input.default_creds, [{ username: 'admin', password: 'admin', port: undefined, service: undefined }]);
});

test('a host with no accepted login has no default credentials', () => {
  assert.equal(toHostInput({ ip: '10.0.0.9' }, false).default_creds, undefined);
  assert.equal(toHostInput({ ip: '10.0.0.9', default_creds: [] }, false).default_creds, undefined);
});

test('a port with no number is dropped rather than becoming port 0', () => {
  // `Number(undefined)` is NaN and `Number(null)` is 0; either one reaches the
  // rule set as a service on a port nobody scanned.
  const input = toHostInput({
    ip: '10.0.0.5',
    open_ports: [{ port: 22, service: 'ssh' }, { port: null }, { port: undefined }, null],
  }, false);
  assert.equal(input.open_ports.length, 1);
  assert.equal(input.open_ports[0].port, 22);
});

test('a host in a simulated archive is flagged even when the row is not', () => {
  assert.equal(toHostInput({ ip: '10.0.0.5' }, true).simulated, true);
  assert.equal(toHostInput({ ip: '10.0.0.5', simulated: true }, false).simulated, true);
  assert.equal(toHostInput({ ip: '10.0.0.5' }, false).simulated, false);
});

test('a host-record credential with no username is not a finding', () => {
  const input = toHostInput({ ip: '10.0.0.5', default_creds: [{ password: 'x' }] }, false);
  assert.equal(input.default_creds, undefined);
});

/*
  ── Population figures, and the figure that disagreed with its own caption ────

  Every count in the document deduplicates by BSSID, because two archives of one
  estate are still one estate. `totalAPs` in `assemble.ts` sets the rule and
  `allFindings`, `wpsEntries`, `rogueEntries` and POSITION QUALITY all follow it.

  Two places did not, and one of them mattered more than a doubled count: the WPS
  denominator was a plain flatMap while `wpsEntries` *was* deduplicated, so merging
  two archives of the same 50 radios printed "Of the 100 access point(s) in this
  archive" beside an ACCESS POINTS tile reading 50 — and halved the stated coverage
  rate, which is the number a reader acts on.
*/

test('one radio seen in two archives is one radio', () => {
  const aps = [
    { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'A' },
    { bssid: 'aa:bb:cc:dd:ee:01', ssid: 'A' },
    { bssid: 'AA:BB:CC:DD:EE:02', ssid: 'B' },
  ];
  // Case-insensitive, because the ARP table and the scanner disagree on case and
  // the same radio must not count twice over it.
  assert.equal(dedupeApsByBssid(aps).length, 2);
});

test('the first sighting is the one kept', () => {
  const out = dedupeApsByBssid([
    { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'first' },
    { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'second' },
  ]);
  assert.equal(out.length, 1);
  assert.equal(out[0].ssid, 'first');
});

test('a radio is WPS-measured if any sighting was, with the measured values', () => {
  // The first sighting was kept whole, so a WPS scan in a later archive was lost
  // and the WPS section said WPS was never assessed.
  const out = dedupeApsByBssid([
    { bssid: 'AA:BB:CC:00:00:01', ssid: 'survey', wps_enabled: 0, wps_locked: 0 },
    { bssid: 'AA:BB:CC:00:00:01', ssid: 'wps pass', wps_enabled: true, wps_scanned_at: '2026-12-01 10:00:00', wps_version: '2.0' },
    { bssid: 'AA:BB:CC:00:00:01', ssid: 'third', wps_enabled: 0, wps_scanned_at: '2026-12-02 10:00:00' },
  ]);
  assert.equal(out.length, 1);
  assert.equal(out[0].ssid, 'survey', 'everything else still comes from the first sighting');
  assert.equal(wpsMeasured(out[0]), true);
  assert.equal(out[0].wps_enabled, true);
  assert.equal(out[0].wps_version, '2.0');
  assert.equal('wps_locked' in out[0], false, 'an unscanned default does not outlive the measurement');
});

test('an access point with no BSSID is its own entry, not collapsed', () => {
  // Matching `totalAPs`: blanks cannot be deduplicated, and silently merging them
  // would erase real radios from the count.
  const out = dedupeApsByBssid([
    { bssid: '', ssid: 'one' },
    { bssid: null, ssid: 'two' },
    { ssid: 'three' },
  ]);
  assert.equal(out.length, 3);
});

test('an empty list stays empty', () => {
  assert.deepEqual(dedupeApsByBssid([]), []);
});

// ── The survey figure's own census ──────────────────────────────────────────

const sevInfo = () => 'INFO';

test('every mark that stands for a radio is counted as plotted', () => {
  /*
    `mirror` was overloaded: it meant "draw this hollow" and also "this is a second
    answer". An unresolved AP got `mirror: true` for the paint, and `plotted` was
    `points.filter(p => !p.properties.mirror)` — so it was left out of the plotted
    count while `counts[sev]` had already included it. The KEY summed higher than the
    "N plotted" sentence printed directly underneath, for dots that are on the map.
  */
  const aps = [
    { bssid: 'AA:BB:CC:DD:EE:01', latitude: 13.75, longitude: 100.5 },
    { bssid: 'AA:BB:CC:DD:EE:02', latitude: 13.76, longitude: 100.5, location_resolved: false },
  ];
  const f = featuresFor(aps, [], sevInfo);
  const keyTotal = Object.values(f.counts).reduce((a, b) => a + b, 0);
  // The production rule itself, not a copy: a mirror of it in this file would
  // have kept passing while `plotted` went back to excluding unresolved marks.
  const plotted = plottedCount(f.points);
  assert.equal(plotted, keyTotal, 'the KEY and the plotted count disagree');
});

test('an unresolved access point is still drawn hollow', () => {
  // The paint behaviour has to survive the split, or the caveat stops being visible.
  const f = featuresFor(
    [{ bssid: 'AA:BB:CC:DD:EE:02', latitude: 13.76, longitude: 100.5, location_resolved: false }],
    [], sevInfo);
  assert.equal(f.points[0].properties.mirror, true);
  assert.equal(f.points[0].properties.twin, false);
  assert.equal(f.unresolvedCount, 1);
});

test('a device that moved with the rig is left off the figure and out of its counts', () => {
  /*
    It is always unresolved too, so it was drawn hollow at the receiver, counted
    in `unresolvedCount`, and the caption said the receiver "never moved far
    enough" for it. Everywhere else in the report it has no position and is
    counted apart (`summarisePositions`).
  */
  const f = featuresFor([
    { bssid: 'AA:BB:CC:DD:EE:05', latitude: 13.75, longitude: 100.5 },
    { bssid: 'AA:BB:CC:DD:EE:06', latitude: 13.75, longitude: 100.5, location_resolved: false, location_moving: true },
  ], [], sevInfo);
  assert.equal(plottedCount(f.points), 1, 'the mobile device was plotted');
  assert.equal(f.unresolvedCount, 0, 'the mobile device was counted as unresolved');
  assert.equal(Object.values(f.counts).reduce((a, b) => a + b, 0), 1, 'the KEY counted the mobile device');
  assert.equal(f.moving, 1);
});

test('the figure counts a device that moved with the rig as the tables do, coordinate or not', () => {
  // `featuresFor` counted it only after the coordinate check and
  // `summarisePositions` before it, so the caption and the tables disagreed.
  const aps = [
    { bssid: 'AA:BB:CC:DD:EE:05', latitude: 13.75, longitude: 100.5 },
    { bssid: 'AA:BB:CC:DD:EE:06', latitude: 13.75, longitude: 100.5, location_resolved: false, location_moving: true },
    { bssid: 'AA:BB:CC:DD:EE:07', latitude: null, longitude: null, location_resolved: false, location_moving: true },
  ];
  assert.equal(featuresFor(aps, [], sevInfo).moving, 2);
  assert.equal(featuresFor(aps, [], sevInfo).moving, summarisePositions(aps).moving);
});

test('a mirror twin is excluded from the plotted count', () => {
  // It is a second answer for one radio, not a second radio on the street.
  const f = featuresFor([{
    bssid: 'AA:BB:CC:DD:EE:03', latitude: 13.75, longitude: 100.5,
    geometry_ambiguous: 1, location_mirror_lat: 13.74, location_mirror_lon: 100.49,
  }], [], sevInfo);
  assert.equal(f.points.length, 2);
  assert.equal(plottedCount(f.points), 1);
  assert.equal(f.mirrorsDrawn, 1);
});

test('an ambiguous access point with no mirror coordinates draws one dot and says so', () => {
  /*
    The caption claimed every ambiguous AP "is drawn twice". `isMirrorAmbiguous`
    returns true on `geometry_ambiguous === 1` alone, while the twin is only pushed
    when both mirror coordinates are finite — the flag column and the coordinate
    columns are independent. So the stated count of double dots exceeded what was on
    the map, and a reader counting them found the figure wrong.
  */
  const f = featuresFor([{
    bssid: 'AA:BB:CC:DD:EE:04', latitude: 13.75, longitude: 100.5,
    geometry_ambiguous: 1, location_mirror_lat: null, location_mirror_lon: null,
  }], [], sevInfo);
  assert.equal(f.points.length, 1);
  assert.equal(f.ambiguous, 1);
  assert.equal(f.mirrorsDrawn, 0, 'a twin was counted that was never drawn');
});

test('the figure draws each radio in its shape, the twin in the same one, and counts the shapes like the colours', () => {
  /*
    Shape is the kind of a radio's worst finding, resolved by the caller from
    the same findings as its colour. The twin is the same radio, so the same
    shape hollow; and like the colour census, the shape census counts radios,
    not marks, so the KEY's shapes add up to the "N plotted" sentence.
  */
  const aps = [
    { bssid: 'AA:BB:CC:DD:EE:05', latitude: 13.75, longitude: 100.5,
      geometry_ambiguous: 1, location_mirror_lat: 13.74, location_mirror_lon: 100.49 },
    { bssid: 'AA:BB:CC:DD:EE:06', latitude: 13.76, longitude: 100.5 },
    { bssid: 'AA:BB:CC:DD:EE:07', latitude: 13.77, longitude: 100.5, location_resolved: false },
  ];
  const shapeOf = { 'AA:BB:CC:DD:EE:05': 'triangle', 'AA:BB:CC:DD:EE:06': 'diamond', 'AA:BB:CC:DD:EE:07': 'square' };
  const f = featuresFor(aps, [], sevInfo, ap => shapeOf[ap.bssid]);
  assert.deepEqual(f.points.map(p => [p.properties.shape, p.properties.twin]), [
    ['triangle', false], ['triangle', true], ['diamond', false], ['square', false],
  ]);
  assert.deepEqual(f.shapes, { diamond: 1, triangle: 1, square: 1, circle: 0 });
  const shapeTotal = Object.values(f.shapes).reduce((a, b) => a + b, 0);
  assert.equal(shapeTotal, plottedCount(f.points));

  // Without a resolver every mark is a circle, which is what an older caller drew.
  const plain = featuresFor(aps, [], sevInfo);
  assert.ok(plain.points.every(p => p.properties.shape === 'circle'));
  assert.equal(plain.shapes.circle, 3);
});

// ── The route: one track per archive, broken at dropouts ────────────────────

/** A receiver standing still: a few metres of jitter around one point. */
const jitter = (lat, lon) => [[lon, lat], [lon + 0.00002, lat + 0.00001], [lon - 0.00001, lat + 0.00002]];
const noTimes = async () => [];

test('two stationary surveys 3 km apart are two tracks, not a 3 km drive', async () => {
  /*
    The figure was handed every archive's path joined end to end and drew one
    line, so the last fix of one survey was joined to the first of the next. Two
    surveys from two fixed points about 3 km apart printed a 3 km "route", the
    caption said the track spanned about 3000 m, and the stationary-receiver
    explanation -- the reason most positions are mirror-ambiguous -- was dropped.
  */
  const a = report({ id: 'A', rawData: { pathCoords: jitter(13.75, 100.50) } });
  const b = report({ id: 'B', rawData: { pathCoords: jitter(13.75, 100.5277) } });
  const tracks = await surveyTracksFor([a, b], noTimes);

  const f = featuresFor([], tracks, sevInfo);
  assert.equal(f.routeLines.length, 2, 'the archives were joined into one line');
  for (const line of f.routeLines) {
    const lons = line.map(c => c[0]);
    assert.ok(Math.max(...lons) - Math.min(...lons) < 0.001, 'a line runs between the two surveys');
  }

  const r = routeSummary(tracks);
  assert.equal(r.moving, 0);
  assert.equal(r.stationary, 2);
  assert.ok(r.maxSpanM < 25, `measured ${r.maxSpanM} m, which is the gap between the surveys`);
  const sentence = describeRoute(r);
  assert.match(sentence, /No route is drawn/);
  assert.match(sentence, /did not move/);
  assert.doesNotMatch(sentence, /\b[1-9]\d{3} m\b/);
});

test('a GPS dropout breaks the line instead of being drawn across', () => {
  /*
    The coverage section says distance across a dropout "is deliberately excluded
    rather than drawn as a straight line", and the figure beside it drew exactly
    that line. The same rule now splits the track: fixes more than 30 s apart.
  */
  const t0 = Date.UTC(2026, 11, 8, 10, 0, 0);
  const fixes = [
    { lon: 100.50, lat: 13.75, t: t0 },
    { lon: 100.501, lat: 13.75, t: t0 + 10_000 },
    { lon: 100.51, lat: 13.75, t: t0 + 10_000 + 240_000 },   // four minutes lost
    { lon: 100.511, lat: 13.75, t: t0 + 10_000 + 250_000 },
  ];
  const { segments, gaps } = splitAtGaps(fixes);
  assert.equal(gaps, 1);
  assert.deepEqual(segments, [[[100.50, 13.75], [100.501, 13.75]], [[100.51, 13.75], [100.511, 13.75]]]);

  // Thirty seconds exactly is not a dropout, as in `computeAndStoreCoverage`.
  assert.equal(splitAtGaps([fixes[0], { ...fixes[1], t: t0 + 30_000 }]).gaps, 0);
});

test('the timed track is used when the mission still has one, and the archived path when not', async () => {
  const t0 = Date.UTC(2026, 11, 8, 10, 0, 0);
  const withMission = report({ id: 'M', rawData: { missionId: 'm-1', pathCoords: [[100.5, 13.75], [100.6, 13.75]] } });
  const timed = await surveyTracksFor([withMission], async id => (id === 'm-1'
    ? [{ lon: 100.5, lat: 13.75, t: t0 }, { lon: 100.6, lat: 13.75, t: t0 + 600_000 }]
    : []));
  assert.equal(timed[0].timed, true);
  assert.equal(timed[0].gaps, 1, 'ten minutes between two fixes is a dropout');

  const failed = await surveyTracksFor([withMission], async () => { throw new Error('locked'); });
  assert.equal(failed[0].timed, false);
  assert.deepEqual(failed[0].segments, [[[100.5, 13.75], [100.6, 13.75]]]);

  // A LAN sweep has no track to draw, and 0, 0 is not a fix.
  assert.deepEqual(await surveyTracksFor([report({ type: 'INTRUSION' })], noTimes), []);
  assert.deepEqual(untimedPath([[0, 0], [100.5, 13.75]]), [[100.5, 13.75]]);
});

test('the caption speaks about each track, its breaks and an untimed one', () => {
  const moving = { archiveId: 'A', timed: true, gaps: 2, segments: [[[100.50, 13.75], [100.51, 13.75]], [[100.52, 13.75], [100.53, 13.75]], [[100.54, 13.75], [100.55, 13.75]]] };
  const one = describeRoute(routeSummary([moving]));
  assert.match(one, /^The route shown is the recorded GPS track, spanning \d+ m/);
  assert.match(one, /broken at 2 GPS dropout\(s\) longer than 30s/);

  const still = { archiveId: 'B', timed: false, gaps: 0, segments: [jitter(13.80, 100.60)] };
  const untimedMoving = { archiveId: 'C', timed: false, gaps: 0, segments: [[[100.40, 13.70], [100.41, 13.70]]] };
  const two = describeRoute(routeSummary([moving, still, untimedMoving]));
  assert.match(two, /recorded GPS tracks of 2 archive\(s\), each drawn on its own/);
  assert.match(two, /1 other archive\(s\) recorded fixes spanning under 25 m/);
  assert.match(two, /carry no fix times/);
});


// ── Every inspected host, not only the last ────────────────────────────────

test('an archive carrying lists is read whole; an older single field is a list of one', () => {
  const lists = report({ type: 'INTRUSION', rawData: {
    smbEnums: [{ target: 'a' }, { target: 'b' }], tlsInspections: [{ target: 'a', port: 443 }],
    traceroutePaths: [{ target: 'a' }, { target: 'b' }],
    smbEnum: { target: 'b' },
  } });
  assert.equal(smbEnumsOf(lists).length, 2);
  assert.equal(tlsInspectionsOf(lists).length, 1);
  assert.equal(traceroutePathsOf(lists).length, 2);
  const old = report({ type: 'INTRUSION', rawData: { smbEnum: { target: 'x' }, tlsInspection: { target: 'x' } } });
  assert.deepEqual(smbEnumsOf(old), [{ target: 'x' }]);
  assert.deepEqual(tlsInspectionsOf(old), [{ target: 'x' }]);
  assert.deepEqual(traceroutePathsOf(old), []);
});

test('SMBv1 on two hosts is two findings, and segmentation and sweep TLS reach the report once', () => {
  const findings = assessReport(report({ type: 'INTRUSION', rawData: {
    subnet: '10.0.0.0/24',
    hosts: [{ ip: '10.0.0.5', open_ports: [], ssl_cert: { port: 443, expired: true } }],
    smbEnums: [{ target: '10.0.0.7', smbv1_enabled: true }, { target: '10.0.0.8', smbv1_enabled: true }],
    // The same certificate, inspected again on demand: one finding, not two.
    tlsInspections: [{ target: '10.0.0.5', port: 443, expired: true }],
    segmentation: { findings: [{ type: 'rogue_dhcp', inconclusive: false, detail: { servers: ['10.0.0.1', '10.0.0.9'] } }] },
  } }));
  assert.equal(findings.filter(f => f.title.startsWith('SMBv1')).length, 2);
  assert.equal(findings.filter(f => f.title.startsWith('TLS certificate has expired')).length, 1);
  assert.equal(findings.filter(f => f.subject_type === 'NETWORK' && f.subject_id === '10.0.0.0/24').length, 1);
});

// ── What the figure's backdrop is ───────────────────────────────────────────

test('the figure names the installed archive as its backdrop, and what lies outside it', () => {
  /*
    The figure went from the online cartography straight to the flat grid, and
    printed "BASEMAP UNAVAILABLE - THIS IS A GRID" on a machine with an offline
    basemap installed. Each backdrop now says what it is.
  */
  assert.equal(basemapNote('cartography'), null);

  const inside = basemapNote('offline-archive', { covered: 12, total: 12 });
  assert.equal(inside.title, 'BASEMAP FROM THE OFFLINE ARCHIVE ON THIS MACHINE');
  assert.match(inside.body, /offline basemap archive installed on this machine/);
  assert.doesNotMatch(inside.body, /outside/);
  assert.equal(inside.warn, false);

  const part = basemapNote('offline-archive', { covered: 9, total: 12 });
  assert.match(part.title, /OUTSIDE IT/);
  assert.match(part.body, /3 of the 12 plotted marks and route fixes lie outside the area the archive covers/);
  assert.equal(part.warn, true);

  const grid = basemapNote('offline-grid');
  assert.match(grid.title, /GRID, NOT CARTOGRAPHY/);
  assert.match(grid.body, /no offline basemap archive could be read/);
  for (const n of [inside, part, grid]) assert.match(n.body, /positions are unaffected/);
});

test('with no connection, the figure\'s note says so rather than that the online map failed', () => {
  /*
    Review of v2.1.0, item 2. With no network the figure now starts on the
    installed archive and never asks for the online basemap, so "could not be
    fetched" would describe a request that was not made.
  */
  const archive = basemapNote('offline-archive', { covered: 12, total: 12 }, true);
  assert.match(archive.body, /^There was no network connection when this document was generated, so the backdrop is drawn from the offline basemap archive installed on this machine\./);
  assert.equal(archive.title, 'BASEMAP FROM THE OFFLINE ARCHIVE ON THIS MACHINE');

  const grid = basemapNote('offline-grid', undefined, true);
  assert.match(grid.body, /^There was no network connection when this document was generated and no offline basemap archive could be read on this machine, so the backdrop is the offline grid\./);
  assert.equal(grid.warn, true);

  // With a connection that failed, the old words still apply.
  assert.match(basemapNote('offline-archive', { covered: 12, total: 12 }).body, /^The online basemap could not be fetched/);
  assert.match(basemapNote('offline-grid').body, /^The online basemap could not be fetched/);
  for (const n of [archive, grid]) assert.match(n.body, /positions are unaffected/);
});

test('a grid drawn because the installed archive would not load does not say no archive could be read', () => {
  /*
    Review of v2.1.3, retest-report LOW 1. The archive was read, the map drawn
    from it failed on the swap, and the note said no archive could be read on
    this machine: a reader would look for an archive that is there.
  */
  const online = basemapNote('offline-grid', undefined, false, true);
  assert.match(online.body, /^The online basemap could not be fetched when this document was generated and the offline basemap archive installed on this machine was read but would not load, so the backdrop is the offline grid\./);
  assert.doesNotMatch(online.body, /could be read/);
  assert.equal(online.title, 'BASEMAP UNAVAILABLE - THIS IS A GRID, NOT CARTOGRAPHY');
  assert.equal(online.warn, true);

  const offline = basemapNote('offline-grid', undefined, true, true);
  assert.match(offline.body, /^There was no network connection when this document was generated and the offline basemap archive installed on this machine was read but would not load/);
  for (const n of [online, offline]) assert.match(n.body, /positions are unaffected/);

  // It speaks only for the grid: the archive's own note is unchanged.
  assert.equal(
    basemapNote('offline-archive', { covered: 12, total: 12 }, false, true).body,
    basemapNote('offline-archive', { covered: 12, total: 12 }).body,
  );
});

test('the online map is commented on only when it may be incomplete', () => {
  assert.equal(basemapNote('cartography'), null);
  const some = basemapNote('cartography', undefined, false, false, { missing: 2, total: 40 });
  assert.equal(some.title, 'BASEMAP MAY BE INCOMPLETE');
  assert.match(some.body, /: 2 of the 40 map tiles asked for here had not arrived\. Part of the backdrop may be blank/);
  // Every tile in and still not drawn when the wait ended: no count to give.
  const none = basemapNote('cartography', undefined, false, false, { missing: 0, total: 40 });
  assert.match(none.body, /^The online basemap had not finished loading when this document was generated\. Part of/);
});
