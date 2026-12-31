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
import jsdom from 'jsdom';

import {
  apExportRows,
  positionedRows,
  exportBaseName,
  buildCsv,
  buildRetestCsv,
  RETEST_GROUPS,
  severityCell,
  buildKml,
  buildGeoJson,
  PROVENANCE_LABEL,
  provenanceOf,
} from '../.test-build/exports.mjs';

/** A strict XML 1.0 parser (saxes), which refuses a document over one bad character. */
const { JSDOM } = jsdom;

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

test('an SSID cannot pass for another network by reversing its own text', () => {
  /*
    `‮` reverses what follows it, so this SSID displays as "CORP-GUEST" in
    Google Earth and in Excel: a rogue access point named to read as the
    client's guest network. Both exports show the character instead.
  */
  const spoof = '‮TSEUG-PROC';
  const report = wirelessReport([AP({ ssid: spoof })]);
  const kml = buildKml(report);
  assert.ok(!kml.includes('‮'), 'the override reached the KML');
  assert.match(kml, /⟨U\+202E⟩TSEUG-PROC/);
  const csv = buildCsv(report);
  assert.ok(!csv.includes('‮'), 'the override reached the CSV');
  assert.match(csv, /⟨U\+202E⟩TSEUG-PROC/);
});

test('one beacon named with a character XML refuses leaves the KML a document', () => {
  /*
    U+FFFF and U+FFFE are valid UTF-8 (EF BF BF, EF BF BE), so anyone in range
    can broadcast one, and neither is an XML 1.0 character. Every KML of a
    survey that heard such a beacon was refused whole by expat-based readers
    (libkml, GDAL, QGIS; Google Earth itself was not tried) -- "not well-formed
    (invalid token)".
    A lone surrogate is refused too; an archive stored before the engine's text
    was made well-formed can still hold one. Each is marked by code point, so
    the names stay apart, and the document is checked with a strict parser.
  */
  const at = n => ({ latitude: 19.8421 + n / 1e4, longitude: -141.2367 });
  const names = ['Depot', 'Depot\uFFFF', 'Depot\uFFFE', 'Depot\uD83D', '\uDC80Depot'];
  const report = wirelessReport(
    // The vendor carries a C0 control as well, which XML refuses too.
    names.map((ssid, n) => AP({ bssid: `00:00:5E:00:53:0${n + 1}`, ssid, vendor: 'Acme\u0001\uFFFF', ...at(n) })),
    { targetName: 'Port Kestrel\uFFFE' },
  );
  const kml = buildKml(report);
  const illegal = /[^\t\n\r\x20-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u;
  const bad = illegal.exec(kml);
  assert.equal(bad, null, bad && `U+${bad[0].codePointAt(0).toString(16).toUpperCase()} reached the KML`);
  const { DOMParser } = new JSDOM('').window;
  const parsed = new DOMParser().parseFromString(kml, 'application/xml');
  const errors = parsed.getElementsByTagName('parsererror');
  assert.equal(errors.length, 0, errors[0]?.textContent);
  for (const shown of ['Depot⟨U+FFFF⟩', 'Depot⟨U+FFFE⟩', 'Depot⟨U+D83D⟩', '⟨U+DC80⟩Depot', 'Acme⟨U+0001⟩⟨U+FFFF⟩', 'Port Kestrel⟨U+FFFE⟩']) {
    assert.ok(kml.includes(shown), `${shown} is not in the KML`);
  }
  const placemarkNames = [...parsed.getElementsByTagName('Placemark')]
    .map(p => p.getElementsByTagName('name')[0]?.textContent);
  assert.equal(placemarkNames.length, names.length);
  assert.equal(new Set(placemarkNames).size, names.length, 'two networks read as one name');
});

test('a name padded with a control or blank character is marked in the CSV and the KML, and a real one is not touched', () => {
  const at = n => ({ latitude: 19.8421 + n / 1e4, longitude: -141.2367 });
  const names = ['KESTREL', 'KESTREL\u0001', 'KESTREL\u007F', 'KESTREL\u3164', 'KESTREL\u2800', 'KES\tTREL', 'KESTREL\uFE0F',
    'ร้านกาแฟ น้ำใส', 'I \u2764\uFE0F WiFi', '\u06A9\u062A\u0627\u0628\u200C\u0647\u0627'];
  const shown = ['KESTREL', 'KESTREL⟨U+0001⟩', 'KESTREL⟨U+007F⟩', 'KESTREL⟨U+3164⟩', 'KESTREL⟨U+2800⟩', 'KES⟨U+0009⟩TREL', 'KESTREL⟨U+FE0F⟩',
    ...names.slice(7)];
  const report = wirelessReport(names.map((ssid, n) => AP({ bssid: `00:00:5E:00:53:${10 + n}`, ssid, ...at(n) })));
  const rows = buildCsv(report).trim().split('\r\n').filter(l => !l.startsWith('#'));
  const col = rows[0].slice(1, -1).split('","').indexOf('SSID');
  assert.deepEqual(rows.slice(1).map(r => r.slice(1, -1).split('","')[col]).sort(), [...shown].sort());
  const { DOMParser } = new JSDOM('').window;
  const parsed = new DOMParser().parseFromString(buildKml(report), 'application/xml');
  assert.equal(parsed.getElementsByTagName('parsererror').length, 0);
  assert.deepEqual([...parsed.getElementsByTagName('Placemark')].map(p => p.getElementsByTagName('name')[0].textContent).sort(), [...shown].sort());
  // The guard against formulas is on the marked text.
  assert.ok(buildCsv(wirelessReport([AP({ ssid: '=1+1\u0001' })])).includes('"\'=1+1⟨U+0001⟩"'));
});

test('a WPA1 network that offers only AES is not said to offer TKIP, in the CSV or the KML', () => {
  const at = { latitude: 19.8421, longitude: -141.2367 };
  const report = wirelessReport([
    AP({ bssid: '00:00:5E:00:53:01', ssid: 'Kestrel A', encryption: 'WPA2', auth_type: 'WPA/WPA2-Personal', cipher: 'CCMP', wps_enabled: false, ...at }),
    AP({ bssid: '00:00:5E:00:53:02', ssid: 'Kestrel B', encryption: 'WPA', auth_type: 'WPA-Personal', cipher: 'CCMP', wps_enabled: false, ...at }),
  ]);
  for (const [text, name] of [[buildCsv(report), 'CSV'], [buildKml(report), 'KML']]) {
    assert.ok(text.includes('WPA1 still accepted, with AES') && text.includes('WPA1 encryption, AES only (deprecated)'), name);
    assert.ok(!/Legacy TKIP|WPA1\/TKIP enc/.test(text), name);
  }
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
  // Two placemarks: the first position, and the second as a hollow mark with the
  // line joining it to the first in one MultiGeometry, so the list carries one
  // entry per pair. Counted by geometry, which is what matters -- two *points*
  // is the claim.
  assert.equal((kml.match(/<Point>/g) ?? []).length, 2, 'the second candidate was not drawn');
  assert.equal((kml.match(/<LineString>/g) ?? []).length, 1, 'the two candidates were not joined');
  assert.equal((kml.match(/<Placemark>/g) ?? []).length, 2);
  assert.match(kml, /89(\.0)? m/, 'the separation was not stated');
  // The first says it is one of two, in the line under its name and in its card.
  assert.match(kml, /<Snippet maxLines="1">[^<]*1 of 2 possible positions<\/Snippet>/);
  assert.match(kml, />1 of 2 possible<\/span>/);
  assert.match(kml, /SECOND POSSIBLE POSITION[^]*>2 of 2 possible<\/span>/);
  // The second is the same shape, hollow, in a folder that is off at open.
  assert.match(kml, /icons\/mark-circle-hollow\.png/);
  const mirrorFolder = kml.slice(kml.indexOf('<name>Second possible positions'));
  assert.match(mirrorFolder, /^<name>Second possible positions · 1<\/name>\n<open>0<\/open>\n<visibility>0<\/visibility>/);
  assert.match(mirrorFolder, /<MultiGeometry>\n<Point>/);
});

test('a mirror flag with no stored candidate draws one placemark, not two', () => {
  // `geometry_ambiguous` and the coordinates are independent columns; a flag on
  // its own is not a second position and must not become one.
  const kml = buildKml(wirelessReport([AP({ geometry_ambiguous: 1 })]));
  assert.equal((kml.match(/<Point>/g) ?? []).length, 1);
  assert.doesNotMatch(kml, /<LineString>/);
});

// ── How the document is organised ───────────────────────────────────────────
//
// The first version was one flat list with every label on the map at once: a
// 510-AP survey opened as 658 entries and a wall of overlapping names, and the
// owner could not read it in Google Earth.

/** The `<name>` of every folder, in document order. */
const folderNames = kml => [...kml.matchAll(/<Folder>\n<name>([^<]*)<\/name>/g)].map(m => m[1]);
/** The XML of the folder whose name starts with `prefix`, up to its own close. */
function folderXml(kml, prefix) {
  const start = kml.indexOf(`<Folder>\n<name>${prefix}`);
  assert.ok(start >= 0, `no folder named "${prefix}..."`);
  let depth = 0;
  for (const m of kml.slice(start).matchAll(/<\/?Folder>/g)) {
    depth += m[0] === '<Folder>' ? 1 : -1;
    if (depth === 0) return kml.slice(start, start + m.index + m[0].length);
  }
  throw new Error('unclosed folder');
}
const isHidden = xml => /^<Folder>\n<name>[^<]*<\/name>\n<open>\d<\/open>\n<visibility>0<\/visibility>/.test(xml);

const MIXED = () => wirelessReport([
  AP({ bssid: 'AA:BB:CC:DD:EE:01', ssid: 'OPEN-1', encryption: 'OPEN', location_error_m: 40 }),
  AP({ bssid: 'AA:BB:CC:DD:EE:02', ssid: 'OPEN-2', encryption: 'OPEN', latitude: 13.7570 }),
  AP({ bssid: 'AA:BB:CC:DD:EE:03', ssid: 'OLD-WEP', encryption: 'WEP', longitude: 100.5030 }),
  AP({ bssid: 'AA:BB:CC:DD:EE:04', ssid: 'OFFICE', encryption: 'WPA2', location_error_m: 25 }),
  AP({ bssid: 'AA:BB:CC:DD:EE:05', ssid: '', encryption: 'WPA2', latitude: 13.7550 }),
]);

test('access points are filed by severity, then by issue, with counts', () => {
  const kml = buildKml(MIXED());
  const names = folderNames(kml);
  // OPEN and WEP are both CRITICAL in this rule set, as different issues.
  assert.ok(names.includes('CRITICAL · 3'), names.join(' | '));
  assert.ok(names.some(n => /^Unencrypted network · 2$/.test(n)), 'no issue folder for the two open networks');
  assert.ok(names.includes('No finding · 2'), names.join(' | '));
  // Worst level first.
  assert.ok(names.indexOf('CRITICAL · 3') < names.indexOf('No finding · 2'));
  const critical = folderXml(kml, 'CRITICAL');
  assert.equal((critical.match(/<Placemark>/g) ?? []).length, 3);
  assert.ok(!isHidden(critical), 'a severity folder is off at open');
});

test('no-finding access points, second positions and radius rings are off when the file opens', () => {
  /*
    Most of a survey raised nothing, and drawn at once they buried the marks
    that matter. They are in the file, one click away, and the summary says so.
  */
  const report = MIXED();
  report.rawData.accessPoints.push(AP({
    bssid: 'AA:BB:CC:DD:EE:06', ssid: 'TWO-SIDES', geometry_ambiguous: 1, location_error_m: 60,
    location_mirror_lat: 13.7571, location_mirror_lon: 100.5018, location_mirror_distance_m: 89,
  }));
  const kml = buildKml(report);
  assert.ok(isHidden(folderXml(kml, 'No finding')), 'the no-finding folder is visible at open');
  assert.ok(isHidden(folderXml(kml, 'Second possible positions')), 'the second positions are visible at open');
  const rings = folderXml(kml, 'Position uncertainty (95%)');
  assert.ok(isHidden(rings), 'the rings are visible at open');
  // One ring per access point with a radius: OPEN-1, OFFICE, TWO-SIDES.
  assert.equal((rings.match(/<Polygon>/g) ?? []).length, 3);
  assert.match(kml, /off when the file opens/, 'the summary does not say what is off');
});

test('access points that could not be placed are grouped where they were heard, not drawn one by one', () => {
  /*
    In the survey that prompted this, 386 of 510 access points had no position:
    each was drawn as its own mark where it was heard, a pile along the road
    implying a radio at each. The app's maps group them (`groupUnresolved`);
    the document does the same, one dashed ring per spot.
  */
  const unplaced = (bssid, ssid, over = {}) => AP({ bssid, ssid, location_resolved: false, ...over });
  const kml = buildKml(wirelessReport([
    AP({ bssid: 'AA:BB:CC:DD:EE:01', ssid: 'PLACED', location_resolved: true }),
    unplaced('AA:BB:CC:DD:EE:02', 'CAFE', { encryption: 'OPEN' }),
    unplaced('AA:BB:CC:DD:EE:03', 'HOME'),
    unplaced('AA:BB:CC:DD:EE:04', 'FAR', { latitude: 13.7600 }),
  ]));
  const heard = folderXml(kml, 'Heard, not placed · 3');
  assert.ok(!isHidden(heard), 'the groups are off at open');
  assert.equal((heard.match(/<Placemark>/g) ?? []).length, 2, 'not one ring per spot');
  assert.match(heard, /<name>2 heard here<\/name>\n<Snippet maxLines="1">Worst CRITICAL · 1 with a finding · position not derived<\/Snippet>/);
  assert.match(heard, /<styleUrl>#g-CRITICAL<\/styleUrl>/);
  assert.match(heard, /CRITICAL · 1<\/div>[^]*CAFE<div[^]*NO FINDING · 1<\/div>[^]*HOME<div/, 'the card does not list its members by level, worst first');
  assert.match(kml, /<Icon><href>icons\/mark-group\.png<\/href><\/Icon>/);
  // None of them is drawn as a mark of its own, in any folder.
  for (const ssid of ['CAFE', 'HOME', 'FAR']) assert.doesNotMatch(kml, new RegExp(`<name>${ssid}</name>`));
  assert.match(kml, /<name>PLACED<\/name>/);
});

test('names show under the pointer, not all at once', () => {
  const kml = buildKml(MIXED());
  const maps = [...kml.matchAll(/<StyleMap id="([^"]+)">/g)].map(m => m[1]);
  assert.ok(maps.length > 0, 'no style maps');
  for (const id of maps) {
    assert.match(kml, new RegExp(`<Style id="${id}-n">.*<LabelStyle><scale>0</scale></LabelStyle>`), `${id}: label shown without the pointer`);
    assert.match(kml, new RegExp(`<Style id="${id}-h">.*<LabelStyle><scale>1</scale></LabelStyle>`), `${id}: label not shown under the pointer`);
  }
  // Every access point placemark uses one of them.
  const used = [...kml.matchAll(/<\/description>\n<styleUrl>#(m-[^<]+)<\/styleUrl>/g)].map(m => m[1]);
  assert.equal(used.length, 5);
  for (const id of used) assert.ok(maps.includes(id), id);
});

test('a mark takes the app\'s shape and colour for its worst finding', () => {
  /*
    Colour is severity and shape is the kind of finding, as on the app's maps
    (`apMarks.ts`). The KMZ drew every access point as a circle and the second
    candidate as a diamond, which on the app's maps means "possible rogue".
  */
  const kml = buildKml(MIXED());
  const styleOf = ssid => kml.match(new RegExp(`<name>${ssid}</name>\\n<Snippet[^]*?<styleUrl>#([^<]+)</styleUrl>`))?.[1];
  assert.equal(styleOf('OPEN-1'), 'm-CRITICAL-triangle');
  assert.equal(styleOf('OLD-WEP'), 'm-CRITICAL-circle');
  assert.equal(styleOf('OFFICE'), 'm-INFO-circle');
  // #ef4444 (CRITICAL on screen) as aabbggrr.
  assert.match(kml, /<Style id="m-CRITICAL-triangle-n"><IconStyle><color>ff4444ef<\/color>/);
  assert.match(kml, /<Icon><href>icons\/mark-triangle\.png<\/href><\/Icon>/);
});

test('each access point carries a one-line summary and a card', () => {
  const kml = buildKml(MIXED());
  assert.match(kml, /<name>OPEN-1<\/name>\n<Snippet maxLines="1">CRITICAL · Unencrypted network · \+\/- 40 m<\/Snippet>/);
  assert.match(kml, /<name>OFFICE<\/name>\n<Snippet maxLines="1">No finding · WPA2 · \+\/- 25 m<\/Snippet>/);
  // Tables carry the card's font: in quirks mode they do not inherit it.
  assert.doesNotMatch(kml, /<table cellspacing="0" cellpadding="2"(?! style="font-family)/);
  // A hidden network is named by the end of its BSSID, not the whole of it.
  assert.match(kml, /<name>\(hidden\) …DD:EE:05<\/name>/);
  // The card replaces Google Earth's balloon, "Directions: To here" links and all.
  assert.match(kml, /<BalloonStyle><text>\$\[description\]<\/text><\/BalloonStyle>/);
  assert.match(kml, /<description><!\[CDATA\[<div [^\]]*NO FINDING RAISED/);
});

test('a card leads with what is wrong and what to do, then the facts, then the position', () => {
  /*
    The first card was a table of eight rows, then the findings with their fix
    in grey, then the position three times over. Someone clicking a mark asks
    what is wrong and what to do about it; the card answers in that order.
  */
  const kml = buildKml(wirelessReport([AP({
    ssid: 'CAFE', encryption: 'OPEN', wps_enabled: 1, wps_scanned_at: '2026-12-08 10:00:00',
    channel: 6, band: '2.4G', rssi: -61, location_error_m: 30,
  })]));
  const card = kml.match(/<name>CAFE<\/name>[^]*?<description><!\[CDATA\[([^]*?)\]\]><\/description>/)[1];
  assert.match(card, /^<div [^>]*><table [^>]*background:#ef4444[^>]*><tr><td [^>]*>CRITICAL · Unencrypted network<\/td>/);
  const at = s => card.indexOf(s);
  assert.ok(at('CAFE') < at('WHAT TO DO') && at('WHAT TO DO') < at('ALSO FOUND') && at('ALSO FOUND') < at('POSITION'),
    'not in the order: name, fix, other findings, position');
  // The facts are chips, the security one in the colour of its finding.
  assert.match(card, /background:#[0-9a-f]{6};color:#[0-9a-f]{6}">OPEN<\/span>/);
  assert.match(card, />WPS on, unlocked<\/span>/);
  assert.match(card, />ch 6 · 2\.4 GHz<\/span>/);
  assert.match(card, />-61 dBm<\/span>/);
  // The other finding is named by its issue, not repeated with the network's name.
  assert.doesNotMatch(card.slice(at('ALSO FOUND')), /CAFE/);
  // No row-per-fact table.
  assert.doesNotMatch(card, />SSID<\/td>|>Vendor<\/td>/);
});

test('the document line counts placed and unplaced, as the folders do', () => {
  // "45 critical" over a folder "CRITICAL · 9" read as a contradiction: the
  // first counted access points that could not be placed, the second did not.
  const kml = buildKml(wirelessReport([
    AP({ bssid: 'AA:BB:CC:DD:EE:01', location_resolved: true }),
    AP({ bssid: 'AA:BB:CC:DD:EE:02', location_resolved: false }),
    AP({ bssid: 'AA:BB:CC:DD:EE:03', location_resolved: false }),
  ]));
  assert.match(kml, /<\/name>\n {2}<open>1<\/open>\n {2}<Snippet maxLines="1">3 access points · 1 placed · 2 heard, not placed<\/Snippet>/);
});

test('a value cannot end the card it is carried in', () => {
  // The cards are CDATA. "]]>" in an SSID or vendor would end the section and
  // put the rest of the value into the document as markup.
  const kml = buildKml(wirelessReport([AP({ ssid: 'x]]><Folder>', vendor: ']]></description>' })]));
  assert.equal(kml.split('<![CDATA[').length, kml.split(']]>').length, 'a CDATA section was closed early');
  assert.doesNotMatch(kml, /<Folder>'/);
});

test('the route is drawn from the tracks, broken where the GPS dropped out', () => {
  const tracks = [{ archiveId: 'WIFI-1', timed: true, gaps: 1, segments: [
    [[100.5010, 13.7560], [100.5020, 13.7565]],
    [[100.5040, 13.7570], [100.5050, 13.7575], [100.5060, 13.7580]],
  ] }];
  const kml = buildKml(MIXED(), tracks);
  const route = folderXml(kml, 'Survey route');
  assert.equal((route.match(/<LineString>/g) ?? []).length, 2, 'the dropout was drawn across');
  assert.match(route, /Broken in 1 place where the GPS dropped out/);
  assert.match(kml, /<Style id="route"><LineStyle><color>fff8bd38<\/color>/);
  // Without tracks there is no route folder, and the summary says why.
  const bare = buildKml(MIXED());
  assert.ok(!folderNames(bare).includes('Survey route'));
  assert.match(bare, /No route was recorded with this archive/);
});

test('the file opens looking straight down at everything it draws', () => {
  const kml = buildKml(MIXED(), [{ archiveId: 'WIFI-1', timed: false, gaps: 0, segments: [[[100.50, 13.75], [100.51, 13.76]]] }]);
  const look = kml.match(/<LookAt><longitude>([\d.]+)<\/longitude><latitude>([\d.]+)<\/latitude>.*<tilt>0<\/tilt><range>(\d+)<\/range>/);
  assert.ok(look, 'no LookAt');
  const [lon, lat, range] = look.slice(1).map(Number);
  // The route reaches 100.51 / 13.76, so the centre and range cover it too.
  assert.ok(lon > 100.501 && lon < 100.51 && lat > 13.75 && lat < 13.76, `${lon}, ${lat}`);
  assert.ok(range > 1100 && range < 5000, `range ${range}`);
  assert.match(kml, /Drawn whole: this archive has no fix times/);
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
    exportBaseName({ targetName: 'Harbour Road / Lane 11', id: 'WIFI-9' }),
    'Harbour_Road_Lane_11_WIFI-9'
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

test('a LAN finding that is not filed under a host IP still reaches the CSV', () => {
  /*
    Rows were written for hosts only, matched on the IP: a rogue DHCP server
    (a NETWORK finding against the subnet) and the paths a web server answered
    (filed under the URL's host:port) were in the PDF and nowhere in the CSV.
  */
  const csv = buildCsv({
    id: 'SCAN-2', targetName: '10.0.0.0/24', type: 'INTRUSION', timestamp: 0, simulated: false,
    rawData: {
      subnet: '10.0.0.0/24',
      hosts: [{ ip: '10.0.0.7', hostname: 'web', os: 'Linux', open_ports: [] }],
      dirbuster: { hits: [{ url: 'http://10.0.0.7:8080/admin/', path: '/admin/', status: 200 }], complete: true },
      segmentation: { findings: [{ type: 'rogue_dhcp', inconclusive: false, detail: { servers: ['10.0.0.1', '10.0.0.66'] } }] },
    },
  });
  const [header, ...rows] = csv.trim().split(/\r?\n/);
  const unquote = line => line.split('","').map(c => c.replace(/^"|"$/g, ''));
  const cols = unquote(header);
  const cells = rows.map(unquote);
  const host = cells.find(c => c[cols.indexOf('IP')] === '10.0.0.7');
  assert.match(host[cols.indexOf('FINDINGS')], /\/admin\//, 'the web path did not join its host');
  const net = cells.find(c => c[cols.indexOf('IP')] === '10.0.0.0/24');
  assert.ok(net, 'the network-level finding has no row');
  assert.equal(net[cols.indexOf('HOSTNAME')], '[NETWORK]');
  assert.match(net[cols.indexOf('FINDINGS')], /DHCP servers answered/);
  assert.equal(net[cols.indexOf('RISK_SCORE')], '60');
  assert.equal(rows.length, 2, 'a host:port subject got a row of its own as well as its host');
});

// ── The retest CSV ──────────────────────────────────────────────────────────

/** A finding of a retest group, as `compareToBaseline` lists it. Addresses from RFC 5737. */
const deltaFinding = (over = {}) => ({
  fingerprint: 'HOST|192.0.2.10|exposed_service|23', subject_type: 'HOST', subject_id: '192.0.2.10',
  category: 'exposed_service', title: 'Telnet reachable', severity: 'HIGH', risk_score: 70, ...over,
});
const retestDelta = (over = {}) => ({
  still_open: [], newly_found: [], not_checked_then: [], no_longer_seen: [], not_rechecked: [],
  baseline_label: 'BEFORE THE FIX', baseline_at: '2026-12-01 10:00:00', baseline_unrecorded: false,
  baseline_gathered_at: null, baseline_gathered_from: null, baseline_sweep_mode: 'DEEP',
  baseline_cve_data: [], retest_cve_data: [], ...over,
});
/** Every cell is quoted by `csvRow`; these cells hold no `","`. */
const cellsOf = line => line.slice(1, -1).split('","').map(c => c.replace(/""/g, '"'));

test('the retest CSV holds every row of every group, past the 60 the PDF prints', () => {
  /*
    Review of v2.1.3, retest-report idea 2: the PDF printed 60 of 318 STILL
    OPEN, and the other 258 appeared nowhere.
  */
  const stillOpen = Array.from({ length: 318 }, (_, i) => deltaFinding({
    fingerprint: `HOST|192.0.2.${i % 200}|exposed_service|${1000 + i}`,
    subject_id: `192.0.2.${i % 200}`, title: `Service on port ${1000 + i} reachable`, risk_score: 400 - i,
  }));
  const csv = buildRetestCsv(retestDelta({
    still_open: stillOpen,
    newly_found: [deltaFinding({ fingerprint: 'HOST|192.0.2.20|exposed_service|6379', subject_id: '192.0.2.20', title: 'Redis reachable', severity: 'CRITICAL', risk_score: 95 })],
    not_checked_then: [deltaFinding({ fingerprint: 'HOST|192.0.2.21|service_cve|3000', subject_id: '192.0.2.21', category: 'service_cve', title: 'Web server on 3000 matches a known CVE' })],
    no_longer_seen: [deltaFinding({ fingerprint: 'AP|00:00:5E:00:53:01|encryption', subject_type: 'AP', subject_id: '00:00:5E:00:53:01', category: 'encryption', title: 'WEP encryption', severity: 'CRITICAL', risk_score: 90 })],
    not_rechecked: [deltaFinding({ fingerprint: 'HOST|198.51.100.7|default_creds|22', subject_id: '198.51.100.7', category: 'default_creds', title: 'Default login accepted' })],
  }));

  assert.ok(csv.endsWith('\r\n'));
  const [header, ...rows] = csv.slice(0, -2).split('\r\n').map(cellsOf);
  assert.deepEqual(header, [
    'RETEST', 'SEVERITY', 'SUBJECT', 'FINDING', 'RISK_SCORE',
    'SUBJECT_TYPE', 'CATEGORY', 'FINGERPRINT', 'BASELINE', 'BASELINE_RECORDED',
    'BASELINE_GATHERED', 'BASELINE_GATHERED_FROM', 'BASELINE_SWEEP_STOPPED',
    'BASELINE_CVE_DATA', 'RETEST_CVE_DATA',
  ]);
  assert.equal(rows.length, 318 + 4);
  assert.ok(rows.every(r => r.length === header.length), 'a row and the header disagree about column count');

  // The PDF's groups, in its order, and each group's rows in the order the PDF prints them.
  const groups = [...new Set(rows.map(r => r[0]))];
  assert.deepEqual(groups, ['STILL OPEN', 'NEWLY FOUND', 'NOT CHECKED IN THE BASELINE', 'NO LONGER SEEN', 'NOT RE-CHECKED']);
  assert.deepEqual(RETEST_GROUPS.map(([g]) => g), groups);
  const open = rows.filter(r => r[0] === 'STILL OPEN');
  assert.equal(open.length, 318);
  assert.deepEqual(open.map(r => r[7]), stillOpen.map(f => f.fingerprint));
  assert.deepEqual(open[317], [
    'STILL OPEN', 'HIGH', '192.0.2.117', 'Service on port 1317 reachable', '83',
    'HOST', 'exposed_service', 'HOST|192.0.2.117|exposed_service|1317', 'BEFORE THE FIX', '2026-12-01T10:00:00Z', '', '', '', '', '',
  ]);
  assert.deepEqual(rows.find(r => r[0] === 'NO LONGER SEEN').slice(0, 4), ['NO LONGER SEEN', 'CRITICAL', '00:00:5E:00:53:01', 'WEP encryption']);
  assert.deepEqual(rows.find(r => r[0] === 'NOT RE-CHECKED').slice(0, 4), ['NOT RE-CHECKED', 'HIGH', '198.51.100.7', 'Default login accepted']);
});

test("the retest CSV says when the baseline's data was gathered and that its sweep was stopped, as the PDF does", () => {
  /*
    From the review of v2.1.4: the PDF says both above its counts, and the CSV
    carried only when the baseline was recorded.
  */
  const last = over => cellsOf(buildRetestCsv(retestDelta({ still_open: [deltaFinding()], ...over })).split('\r\n')[1]).slice(-6, -2);
  assert.deepEqual(last({ baseline_gathered_at: '2026-11-03 09:00:00', baseline_gathered_from: 'sweep', baseline_stopped: { reached: 60, planned: 254 } }),
    ['2026-12-01T10:00:00Z', '2026-11-03T09:00:00Z', 'Sweep ended', 'Stopped after 60 of 254 planned addresses']);
  // An archive's save is kept in epoch ms.
  assert.deepEqual(last({ baseline_gathered_at: Date.UTC(2026, 10, 3, 9), baseline_gathered_from: 'archive', baseline_stopped: { reached: null, planned: null } }),
    ['2026-12-01T10:00:00Z', '2026-11-03T09:00:00Z', 'Archive saved', 'Stopped, addresses reached not recorded']);
  // Not told, and not stopped: empty cells.
  assert.deepEqual(last({ baseline_stopped: null }), ['2026-12-01T10:00:00Z', '', '', '']);
});

test('the retest CSV gives the date of the CVE data each side was matched against, last', () => {
  const rows = over => buildRetestCsv(retestDelta({ still_open: [deltaFinding()], ...over })).split('\r\n').map(cellsOf);
  const [header, row] = rows({
    baseline_cve_data: [{ at: Date.UTC(2026, 10, 1), entries: 5000 }],
    // Two archives matched against one data set, and one that does not say.
    retest_cve_data: [{ at: Date.UTC(2026, 11, 20), entries: 5100 }, { at: Date.UTC(2026, 11, 20), entries: 5100 }, { at: null, entries: null }],
  });
  assert.deepEqual(header.slice(-2), ['BASELINE_CVE_DATA', 'RETEST_CVE_DATA']);
  assert.deepEqual(row.slice(-2), ['2026-11-01T00:00:00Z', '2026-12-20T00:00:00Z; Not recorded']);
  assert.deepEqual(rows()[1].slice(-2), ['', '']);
});

test('the retest CSV writes its cells as the other CSVs do', () => {
  // A title and a subject come from the network under audit: quoted, and no formula.
  const csv = buildRetestCsv(retestDelta({
    newly_found: [deltaFinding({ title: '=HYPERLINK("http://203.0.113.9","x")', subject_id: '+192.0.2.10', category: null, subject_type: null })],
  }));
  const row = csv.split('\r\n')[1];
  assert.doesNotMatch(row, /(^|,)"[=+]/, 'a formula reached a cell unneutralised');
  assert.match(row, /"'=HYPERLINK\(""http:\/\/203\.0\.113\.9"",""x""\)"/);
  assert.match(row, /"'\+192\.0\.2\.10"/);
  // An absent type or category is an empty cell, not the word null.
  assert.doesNotMatch(row, /null/);
});

test('a retest with nothing in any group is the header alone', () => {
  const csv = buildRetestCsv(retestDelta({ baseline_label: null, baseline_at: null }));
  assert.equal(csv.split('\r\n').filter(Boolean).length, 1);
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
  assert.ok(kml.includes('Heard 10:00:00 – 10:05:30 UTC, 2026-12-08'), 'KML first_seen/last_seen are not UTC');
  assert.match(kml, /exported \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ</);
});

test('a stamp that is not a time is kept as written, and an absent one stays absent', () => {
  const report = wirelessReport([AP({ first_seen: 'garbled', last_seen: null })]);
  const props = buildGeoJson(report).features[0].properties;
  assert.equal(props.first_seen, 'garbled');
  assert.equal(props.last_seen, null);
  assert.ok(buildKml(report).includes('First heard garbled · last heard n/r'));
});

// ── Not scored is not clear ──────────────────────────────────────────────────
//
// An AP the rogue scorer never assessed (an older or imported archive) exported
// as ROGUE_VERDICT CLEAR in all three formats, while the PDF printed "-" for it.

test('an AP nobody scored exports as NOT SCORED in every format', () => {
  const report = wirelessReport([AP()]);
  assert.match(buildCsv(report), /"NOT SCORED"/);
  assert.match(buildKml(report), /Rogue check: not scored/);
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
  assert.doesNotMatch(kml, /ONE OF TWO/);
  assert.doesNotMatch(kml, /possible positions/);
  assert.match(kml, /NO POSITION DERIVED/);
  assert.match(kml, /position not derived<\/Snippet>/);
});

test('the GeoJSON says an unresolved position was not derived', () => {
  const props = buildGeoJson(wirelessReport([parked()])).features[0].properties;
  assert.equal(props.location_resolved, false);
  assert.equal(props.geometry_ambiguous, 0);
  assert.match(props.position_caveat, /NO POSITION DERIVED/);
  assert.doesNotMatch(props.position_caveat, /mirror_latitude/);
});

test('one heard from only two places is said to be marked at their middle, in the GeoJSON and the CSV', () => {
  /*
    Every unresolved position was said to be one the receiver did not move far
    enough past, marked where the sightings were taken, above a note saying it
    was heard from two places so many metres apart and marked at the middle.
  */
  const two = AP({ location_resolved: false, geometry_ambiguous: 1, location_error_m: 31.4,
    location_notes: JSON.stringify(['Heard from only two places, 30.0 m apart: too few to locate this transmitter.']) });
  const props = buildGeoJson(wirelessReport([two])).features[0].properties;
  assert.match(props.position_caveat, /^NO POSITION DERIVED\. Heard from only two places, too few for any estimator to place it; the point is the middle of the two/);
  assert.doesNotMatch(props.position_caveat, /did not move far enough|where the sightings were taken/);
  assert.match(props.position_notes[0], /^UNRESOLVED: heard from only two places/);
  const [header, row] = buildCsv(wirelessReport([two])).trim().split(/\r?\n/).filter(l => !l.startsWith('#'));
  const notes = csvCells(row)[csvCells(header).indexOf('POSITION_NOTES')];
  assert.match(notes, /^UNRESOLVED: heard from only two places, too few for any position to be derived\. The coordinate is the middle of the two/);
  assert.doesNotMatch(notes, /did not move far enough/);
  assert.equal(csvCells(row)[csvCells(header).indexOf('POSITION_CODES')], 'S');
  // A parked one keeps its own words.
  assert.match(buildGeoJson(wirelessReport([parked()])).features[0].properties.position_caveat, /did not move far enough past this access point/);
  // The KML groups both, and its card names both reasons.
  const kml = buildKml(wirelessReport([two, parked()]));
  assert.match(kml, /None of these could be placed: the receiver did not move far enough past them, or heard them from only two places\./);
  assert.match(kml, /<Snippet maxLines="1">1 spot\. The receiver did not move far enough past them, or heard them from only two places, to place them\.<\/Snippet>/);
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
  assert.match(row, /MOBILE DEVICE/);
});

test('one heard too far apart is placed in no export either, and its row says why', () => {
  // v2.1.0: no position, like the hotspot, but not in the vehicle.
  const report = wirelessReport([AP({ location_resolved: false, location_moving: true, location_apart: true, location_error_m: null,
    location_notes: JSON.stringify(['Heard at places too far apart for one fixed transmitter: two groups of places 1712 m apart at the nearest.']) })]);
  assert.equal(apExportRows(report)[0].fix, null);
  assert.equal(buildKml(report), null);
  assert.equal(buildGeoJson(report), null);
  const [header, row] = buildCsv(report).trim().split(/\r?\n/).filter(l => !l.startsWith('#'));
  const cols = csvCells(header), cells = csvCells(row);
  assert.equal(cells[cols.indexOf('LATITUDE')], '');
  assert.equal(cells[cols.indexOf('POSITION_CODES')], 'F');
  assert.match(row, /HEARD TOO FAR APART/);
  assert.doesNotMatch(row, /MOBILE DEVICE/);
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

// ── The CSV, filed as the KMZ files it ──────────────────────────────────────
//
// The KMZ files each access point under its level, then its issue, and the
// owner found it easy to read. The CSV of the same archive listed the access
// points in the order the archive held them, with the severity in column 29 and
// no issue, and read as a dump beside it. Both take the level, the issue and the
// order from `apFolders.ts` now.

const FILED = () => wirelessReport([
  AP({ bssid: 'AA:BB:CC:DD:EE:01', ssid: 'Zulu', encryption: 'WPA2' }),
  AP({ bssid: 'AA:BB:CC:DD:EE:02', ssid: 'Mike', encryption: 'WPA' }),
  AP({ bssid: 'AA:BB:CC:DD:EE:03', ssid: 'Echo', encryption: 'WEP' }),
  AP({ bssid: 'AA:BB:CC:DD:EE:04', ssid: 'Bravo', encryption: 'OPEN' }),
  AP({ bssid: 'AA:BB:CC:DD:EE:05', ssid: 'Alpha', encryption: 'OPEN' }),
  AP({ bssid: 'AA:BB:CC:DD:EE:06', ssid: 'Kilo', encryption: 'WPA2', wps_enabled: 1 }),
  AP({ bssid: 'AA:BB:CC:DD:EE:07', ssid: 'Delta', encryption: 'WPA' }),
  AP({ bssid: 'AA:BB:CC:DD:EE:08', ssid: 'Golf', encryption: 'WPA' }),
]);

/** The CSV as rows of cells, and a reader of one cell by its column's name. */
function csvTable(report) {
  const [header, ...lines] = buildCsv(report).trim().split(/\r?\n/).filter(l => !l.startsWith('#'));
  const cols = csvCells(header);
  const rows = lines.map(csvCells);
  return { cols, rows, cell: (row, name) => { assert.ok(cols.includes(name), `no ${name} column`); return row[cols.indexOf(name)]; } };
}

test('the CSV lists access points where the KMZ files them: worst level, then the issue with the most, then by name', () => {
  const report = FILED();
  const { rows, cell } = csvTable(report);
  assert.deepEqual(rows.map(r => [cell(r, 'SEVERITY'), cell(r, 'SSID')]), [
    // CRITICAL: two unencrypted, then one WEP.
    ['CRITICAL', 'Alpha'], ['CRITICAL', 'Bravo'], ['CRITICAL', 'Echo'],
    // HIGH: three on WPA1 come before the one advertising WPS, though Kilo sorts
    // before Mike: the issue with the most access points is first.
    ['HIGH', 'Delta'], ['HIGH', 'Golf'], ['HIGH', 'Mike'], ['HIGH', 'Kilo'],
    ['No finding', 'Zulu'],
  ]);
  // The issues are the KMZ's folders, in the KMZ's order.
  const kml = buildKml(report);
  const levelNames = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'No finding']);
  const issueFolders = folderNames(kml).map(n => n.replace(/ · \d+$/, '')).filter(n => !levelNames.has(n));
  assert.deepEqual([...new Set(rows.map(r => cell(r, 'ISSUE')))], [...issueFolders, 'No finding']);
  // And every row is where its mark is in Google Earth's list.
  const marks = [...kml.matchAll(/<Placemark>\n<name>([^<]*)<\/name>/g)].map(m => m[1]);
  assert.deepEqual(rows.map(r => cell(r, 'SSID')), marks);
});

test('the CSV starts with where a row is filed and which network it is, and keeps the long text last', () => {
  const { cols } = csvTable(FILED());
  assert.deepEqual(cols.slice(0, 6), ['SEVERITY', 'ISSUE', 'SSID', 'BSSID', 'ENCRYPTION', 'POSITION']);
  assert.deepEqual(cols.slice(-4), ['WHAT_TO_DO', 'FINDINGS', 'POSITION_CODES', 'POSITION_NOTES']);
  assert.equal(new Set(cols).size, cols.length, 'a column is named twice');
  // Moved, not dropped: every column of the CSV before v2.1.2 is still there.
  for (const name of [
    'BSSID', 'SSID', 'VENDOR', 'ENCRYPTION', 'CHANNEL', 'FREQUENCY_MHZ', 'BAND', 'RADIO_TYPE',
    'RSSI_DBM', 'CONNECTED_STATIONS', 'CHANNEL_UTILIZATION_PCT',
    'LATITUDE', 'LONGITUDE', 'LOCATION_ERROR_M', 'LOCATION_MODE_ERROR_M', 'LOCATION_METHOD', 'LOCATION_RESOLVED', 'LOCATION_CONFIDENCE',
    'GEOMETRY_AMBIGUOUS', 'MIRROR_LATITUDE', 'MIRROR_LONGITUDE', 'MIRROR_SEPARATION_M',
    'GEOMETRY_CROSS_TRACK_M', 'GEOMETRY_ALONG_TRACK_M', 'POSITION_CODES', 'POSITION_NOTES',
    'WPS', 'ROGUE_VERDICT', 'SEVERITY', 'CONFIDENCE', 'RISK_SCORE',
    'FINDINGS', 'FIRST_SEEN', 'LAST_SEEN', 'DATA_SOURCE',
  ]) assert.ok(cols.includes(name), `${name} was dropped`);
});

test('POSITION says in words where an access point is, as the KMZ does', () => {
  const { rows, cell } = csvTable(wirelessReport([
    AP({ bssid: 'AA:BB:CC:DD:EE:01', ssid: 'A-PLACED' }),
    AP({
      bssid: 'AA:BB:CC:DD:EE:02', ssid: 'B-TWO-SIDES', geometry_ambiguous: 1,
      location_mirror_lat: 13.7571, location_mirror_lon: 100.5018, location_mirror_distance_m: 89,
    }),
    AP({ bssid: 'AA:BB:CC:DD:EE:03', ssid: 'C-PARKED', location_resolved: false }),
    AP({ bssid: 'AA:BB:CC:DD:EE:04', ssid: 'D-HOTSPOT', location_resolved: false, location_moving: true }),
    AP({ bssid: 'AA:BB:CC:DD:EE:05', ssid: 'E-APART', location_resolved: false, location_moving: true, location_apart: true }),
    AP({ bssid: 'AA:BB:CC:DD:EE:06', ssid: 'F-NO-GPS', latitude: null, longitude: null }),
  ]));
  assert.deepEqual(rows.map(r => [cell(r, 'SSID'), cell(r, 'POSITION')]), [
    ['A-PLACED', 'Placed'],
    ['B-TWO-SIDES', '1 of 2 possible positions'],
    ['C-PARKED', 'Heard, not placed'],
    ['D-HOTSPOT', 'Moves with the rig'],
    ['E-APART', 'Heard too far apart'],
    ['F-NO-GPS', 'No position'],
  ]);
});

// The v2.1.3 review's idea 1 (v2.1.4): a placed network heard strongly at two
// groups of places, which may be two radios with one address, keeps its mark
// and says so wherever a position's doubt is said.
const TWO_GROUPS_NOTE_TEXT = 'Heard at two groups of places 560 m apart, at -48 dBm and -51 dBm at best, and the readings of each fall off towards a transmitter of its own, the two about 499 m apart: one position fits both groups far worse than one each. One fixed access point of up to 1 W could still be heard at both, so it is placed, but the position and its radius may be neither radio\'s: two radios with this address, or one carried between the places, would explain the readings.';
const twoGroupsAp = (over = {}) => AP({
  bssid: '00:00:5E:00:53:A1', ssid: 'TWO-GROUPS', latitude: 19.8421, longitude: -141.2367, location_method: 'bayesian_grid',
  location_error_m: 180, location_two_groups: true, location_notes: JSON.stringify([TWO_GROUPS_NOTE_TEXT]), ...over,
});

test('a network heard at two groups of places is placed in every export, and each says it may be two radios', () => {
  const report = wirelessReport([twoGroupsAp(), AP({ bssid: '00:00:5E:00:53:A2', ssid: 'ONE', latitude: 19.8431, longitude: -141.2367, location_error_m: 30 })]);
  // CSV: placed, with the code and the note beside it.
  const { rows, cell } = csvTable(report);
  const row = rows.find(r => cell(r, 'SSID') === 'TWO-GROUPS');
  assert.equal(cell(row, 'POSITION'), 'Placed, heard at two groups of places');
  assert.equal(cell(row, 'POSITION_CODES'), 'G');
  assert.notEqual(cell(row, 'LATITUDE'), '');
  assert.match(cell(row, 'POSITION_NOTES'), /^Heard at two groups of places 560 m apart/);
  assert.equal(cell(rows.find(r => cell(r, 'SSID') === 'ONE'), 'POSITION'), 'Placed');
  // KMZ: drawn where it was placed, its line and card say why it is in doubt, and the summary counts it.
  const kml = buildKml(report);
  assert.match(kml, /<Snippet maxLines="1">[^<]*heard at two groups of places<\/Snippet>/);
  assert.match(kml, /TWO GROUPS<\/span>/);
  assert.equal(kml.split('one position fits both groups far worse than one each').length - 1, 1, 'the note is said once on the card, as its sentence');
  assert.match(kml, /1 placed access point was heard strongly at two groups of places whose readings each point to a transmitter of their own: two radios with one address, or one carried between the places, would explain them, so the mark and its radius may be neither radio(&#39;|')s\. Each card says where; look at both places\./);
  // GeoJSON: a flag, and the caveat in words.
  const props = buildGeoJson(report).features.find(f => f.properties.ssid === 'TWO-GROUPS').properties;
  assert.equal(props.two_groups, 1);
  assert.match(props.position_caveat, /^HEARD AT TWO GROUPS OF PLACES\. /);
  assert.equal(props.position_notes[0], TWO_GROUPS_NOTE_TEXT);
  assert.equal(buildGeoJson(report).features.find(f => f.properties.ssid === 'ONE').properties.two_groups, 0);
});

test('a record that kept the flag but not the note still says it may be two radios', () => {
  const flagOnly = twoGroupsAp({ location_notes: undefined });
  const report = wirelessReport([flagOnly]);
  const { rows: [row], cell } = csvTable(report);
  assert.equal(cell(row, 'POSITION_CODES'), 'G');
  assert.match(cell(row, 'POSITION_NOTES'), /^HEARD AT TWO GROUPS OF PLACES: /);
  assert.match(buildKml(report), /HEARD AT TWO GROUPS OF PLACES: the readings of each group fall off towards a transmitter of its own/);
  // An unresolved record is not placed, so it is never G, whatever its flag says.
  const parkedFlag = twoGroupsAp({ location_resolved: false, location_notes: undefined });
  const { rows: [parkedRow], cell: parkedCell } = csvTable(wirelessReport([parkedFlag]));
  assert.equal(parkedCell(parkedRow, 'POSITION'), 'Heard, not placed');
  assert.doesNotMatch(parkedCell(parkedRow, 'POSITION_CODES'), /G/);
});

test('the CSV rounds metres as the PDF and the KMZ print them', () => {
  // 37.48291 m claimed a precision a signal-strength estimate does not have.
  const { rows: [row], cell } = csvTable(wirelessReport([AP({
    location_error_m: 37.48291, location_mode_error_m: 4.567, geometry_ambiguous: 1,
    location_mirror_lat: 13.7571, location_mirror_lon: 100.5018, location_mirror_distance_m: 88.6,
    geometry_cross_track_m: 2.26, geometry_along_track_m: 410.987,
  })]));
  assert.equal(cell(row, 'LOCATION_ERROR_M'), '37');
  assert.equal(cell(row, 'LOCATION_MODE_ERROR_M'), '4.6');
  assert.equal(cell(row, 'MIRROR_SEPARATION_M'), '89');
  assert.equal(cell(row, 'GEOMETRY_CROSS_TRACK_M'), '2.3');
  assert.equal(cell(row, 'GEOMETRY_ALONG_TRACK_M'), '411');
  // Coordinates keep their six places: they are where the mark is drawn.
  assert.equal(cell(row, 'LATITUDE'), '13.756300');
});

test('FINDINGS lists each finding worst first by level and issue, and WHAT_TO_DO is the fix for the one ISSUE names', () => {
  const report = wirelessReport([AP({ ssid: 'CAFE', encryption: 'OPEN', wps_enabled: 1 })]);
  const { rows: [row], cell } = csvTable(report);
  const [{ findings }] = apExportRows(report);
  const enc = findings.find(f => f.category === 'encryption');
  assert.ok(enc && findings.length === 2, 'the fixture no longer raises two findings');
  assert.equal(cell(row, 'ISSUE'), 'Unencrypted network');
  assert.equal(cell(row, 'CONFIDENCE'), enc.confidence);
  assert.equal(cell(row, 'WHAT_TO_DO'), enc.remediation.replace(/"/g, '""'));
  assert.match(cell(row, 'FINDINGS'), /^CRITICAL Unencrypted network \| HIGH WPS /);
  // The rest of a title is the network's name and BSSID, in their own columns.
  assert.doesNotMatch(cell(row, 'FINDINGS'), /CAFE|AA:BB:CC:DD:EE:01/);
});

test('an access point with no finding is filed under No finding, with no fix to do', () => {
  const { rows: [row], cell } = csvTable(wirelessReport([AP()]));
  // v2.1.3: "No finding", as the PDF and the KMZ say; it was INFO.
  assert.equal(cell(row, 'SEVERITY'), 'No finding');
  assert.equal(cell(row, 'ISSUE'), 'No finding');
  assert.equal(cell(row, 'CONFIDENCE'), '');
  assert.equal(cell(row, 'WHAT_TO_DO'), '');
  assert.equal(cell(row, 'FINDINGS'), '');
});

// ── From the review of v2.1.2 ───────────────────────────────────────────────
//
// What a reader of the KMZ or the CSV was told wrongly, or not told at all. The
// data is made up: documentation addresses (RFC 7042, RFC 5737), Port Kestrel.

const kap = (n, over = {}) => ({
  bssid: `00:00:5E:00:53:${n.toString(16).toUpperCase().padStart(2, '0')}`,
  ssid: `KESTREL-${n}`,
  encryption: 'WPA2',
  latitude: 19.8421 + n / 1e4,
  longitude: -141.2367,
  ...over,
});

test('the KMZ counts every access point, and says how many it left off the map, why, and how many are serious', () => {
  /*
    Not drawing an access point with no position is the rule. The headline
    counted only the drawn ones, though: a 60-network survey read "55 access
    points" beside a PDF of 60 and a CSV of 60 rows, and two CRITICAL open
    networks with no position were in no folder and no line of the KMZ.
  */
  const moving = { location_resolved: false, location_moving: true, location_error_m: null };
  const noFix = { latitude: null, longitude: null };
  const report = wirelessReport([
    kap(1, { encryption: 'OPEN' }),
    kap(2),
    kap(3, { encryption: 'WEP' }),
    kap(4, { encryption: 'OPEN', ...moving }),
    kap(5, { ...moving, location_apart: true }),
    kap(6, { encryption: 'OPEN', ...noFix }),
    kap(7, { encryption: 'WPA', ...noFix }),
  ], { targetName: 'Port Kestrel' });
  const kml = buildKml(report);
  assert.match(kml, /Wireless survey · 7 access points · exported/);
  assert.match(kml, /<Snippet maxLines="1">7 access points · 3 placed · 4 with no position<\/Snippet>/);
  assert.ok(kml.includes('4 access points were recorded with no position, so they are not on the map: '
    + '1 moved with the receiver, 1 was heard too far apart and 2 had no GPS fix. 3 of them are CRITICAL or HIGH. '
    + 'All of them are in the CSV, and the PDF lists under FINDINGS each one that has a finding at MEDIUM or above.'),
  'no line accounts for the access points left off the map');
  // Still drawn nowhere.
  for (const n of [4, 5, 6, 7]) assert.doesNotMatch(kml, new RegExp(`<name>KESTREL-${n}</name>`));
  // The figures are the CSV's.
  const { rows, cell } = csvTable(report);
  assert.equal(rows.length, 7);
  const off = rows.filter(r => ['Moves with the rig', 'Heard too far apart', 'No position'].includes(cell(r, 'POSITION')));
  assert.equal(off.length, 4);
  assert.equal(off.filter(r => ['CRITICAL', 'HIGH'].includes(cell(r, 'SEVERITY'))).length, 3);

  // One left off.
  const one = buildKml(wirelessReport([kap(1), kap(2, { encryption: 'OPEN', ...noFix })]));
  assert.match(one, /<Snippet maxLines="1">2 access points · 1 placed · 1 with no position<\/Snippet>/);
  assert.ok(one.includes('1 access point was recorded with no position, so it is not on the map: it had no GPS fix. It is CRITICAL. '
    + 'It is in the CSV, and the PDF lists it under FINDINGS if it has a finding at MEDIUM or above.'));
  // None left off: no such line, and the headline is what is drawn.
  const all = buildKml(MIXED());
  assert.match(all, /Wireless survey · 5 access points · exported/);
  assert.doesNotMatch(all, /recorded with no position/);
});

test('an open copy with a LIKELY rogue verdict is filed under the verdict, in the colour and shape of its worst finding', () => {
  /*
    Its open network scores 95 (CRITICAL) and the LIKELY verdict 75 (HIGH), so
    the KMZ filed it under "Unencrypted network", and its card and the CSV said
    to enable WPA2 or WPA3 on a radio that may not be the reader's. A CONFIRMED
    copy (90, CRITICAL) won the tie as a rogue, so the two verdicts landed in
    different folders. A SUSPECTED verdict does not set a worse finding aside.
  */
  const copy = (n, ssid, verdict) => kap(n, {
    ssid, encryption: 'OPEN', rogue_verdict: verdict, rogue_score: 60,
    rogue_indicators: [{ code: 'open_clone_of_secured', weight: 50, detail: 'Open network named like a secured one.' }],
  });
  const report = wirelessReport([
    copy(1, 'OPS-LIKELY', 'LIKELY'), copy(2, 'OPS-CONFIRMED', 'CONFIRMED'), copy(3, 'OPS-SUSPECTED', 'SUSPECTED'),
  ]);
  const findingsOf = ssid => apExportRows(report).find(r => r.ap.ssid === ssid).findings;
  const rogue = findingsOf('OPS-LIKELY').find(f => f.category === 'rogue_ap');
  const open = findingsOf('OPS-LIKELY').find(f => f.category === 'encryption');
  assert.equal(rogue?.severity, 'HIGH', 'a LIKELY verdict is no longer HIGH: the case this tests has moved');
  assert.equal(open?.severity, 'CRITICAL');

  const kml = buildKml(report);
  const folders = folderNames(folderXml(kml, 'CRITICAL'));
  for (const name of ['Possible rogue access point (LIKELY) · 1', 'Possible rogue access point (CONFIRMED) · 1', 'Unencrypted network · 1']) {
    assert.ok(folders.includes(name), `no folder "${name}": ${folders.join(' | ')}`);
  }
  assert.match(kml, /<name>OPS-LIKELY<\/name>\n<Snippet maxLines="1">CRITICAL · Possible rogue access point \(LIKELY\)<\/Snippet>/);
  // The card: the verdict in the band, its fix in the box, the open network under ALSO FOUND.
  const card = kml.match(/<name>OPS-LIKELY<\/name>[^]*?<description><!\[CDATA\[([^]*?)\]\]><\/description>/)[1];
  assert.match(card, />CRITICAL · Possible rogue access point \(LIKELY\)<\/td>/);
  const at = s => card.indexOf(s);
  assert.ok(at('WHAT TO DO') < at(rogue.remediation) && at(rogue.remediation) < at('ALSO FOUND'), 'the boxed fix is not the rogue one');
  assert.ok(at('ALSO FOUND') < at('Unencrypted network') && at('ALSO FOUND') < at(open.remediation), 'the open network is not under ALSO FOUND');
  // Colour and shape stay the worst finding's, and the summary says why that mark is in this folder.
  const styleOf = ssid => kml.match(new RegExp(`<name>${ssid}</name>\\n<Snippet[^]*?<styleUrl>#([^<]+)</styleUrl>`))?.[1];
  assert.equal(styleOf('OPS-LIKELY'), 'm-CRITICAL-triangle');
  assert.equal(styleOf('OPS-CONFIRMED'), 'm-CRITICAL-diamond');
  assert.equal(styleOf('OPS-SUSPECTED'), 'm-CRITICAL-triangle');
  assert.match(kml, /filed under the verdict even when another of its findings is worse/);
  assert.doesNotMatch(buildKml(MIXED()), /filed under the verdict/);

  // The CSV says the same, row for row in the KMZ's order.
  const { rows, cell } = csvTable(report);
  const row = ssid => rows.find(r => cell(r, 'SSID') === ssid);
  assert.equal(cell(row('OPS-LIKELY'), 'SEVERITY'), 'CRITICAL');
  assert.equal(cell(row('OPS-LIKELY'), 'ISSUE'), 'Possible rogue access point (LIKELY)');
  assert.equal(cell(row('OPS-LIKELY'), 'CONFIDENCE'), 'LIKELY');
  assert.equal(cell(row('OPS-LIKELY'), 'WHAT_TO_DO'), rogue.remediation);
  assert.equal(cell(row('OPS-LIKELY'), 'FINDINGS'), 'CRITICAL Unencrypted network | HIGH Possible rogue access point (LIKELY)');
  assert.equal(cell(row('OPS-CONFIRMED'), 'ISSUE'), 'Possible rogue access point (CONFIRMED)');
  assert.equal(cell(row('OPS-SUSPECTED'), 'ISSUE'), 'Unencrypted network');
  assert.equal(cell(row('OPS-SUSPECTED'), 'WHAT_TO_DO'), open.remediation);
  const marks = [...kml.matchAll(/<Placemark>\n<name>([^<]*)<\/name>/g)].map(m => m[1]);
  assert.deepEqual(rows.map(r => cell(r, 'SSID')), marks);
});

test('SEVERITY says No finding where nothing was raised, and not assessed for the computer that ran the sweep', () => {
  /*
    It printed the level `worstOf` gives an empty list, INFO: 43 rows of a
    60-network survey, beside a PDF that counted no INFO finding and a KMZ
    that said "No finding". The LAN CSV graded the auditor's own laptop the
    same way, which the PDF marks "THIS MACHINE: ran the sweep, not assessed".
  */
  const sweep = extra => buildCsv({
    id: 'SCAN-3', targetName: '192.0.2.0/24', type: 'INTRUSION', timestamp: 0, simulated: false,
    rawData: {
      hosts: [
        { ip: '192.0.2.10', hostname: 'audit-laptop', os: 'Windows', isSelf: true, open_ports: [{ port: 135 }, { port: 445 }] },
        { ip: '192.0.2.20', hostname: 'printer', os: 'Linux', open_ports: [] },
        { ip: '192.0.2.30', hostname: 'switch', os: 'Linux', open_ports: [{ port: 23 }] },
      ],
      ...extra,
    },
  });
  const severityOf = (csv, ip) => {
    const [header, ...lines] = csv.trim().split(/\r?\n/);
    return csvCells(lines.find(l => l.startsWith(`"${ip}"`)))[csvCells(header).indexOf('SEVERITY')];
  };
  const csv = sweep({});
  assert.equal(severityOf(csv, '192.0.2.10'), 'not assessed');
  assert.equal(severityOf(csv, '192.0.2.20'), 'No finding');
  assert.equal(severityOf(csv, '192.0.2.30'), 'HIGH');
  assert.doesNotMatch(csv, /"INFO"/);
  // A finding raised about that computer all the same, by a check run on it, is graded.
  assert.equal(severityOf(sweep({ serviceObservations: [{ target: '192.0.2.10', findings: [{ code: 'redis_no_auth', port: 6379 }] }] }), '192.0.2.10'), 'CRITICAL');
  // A survey: every row with nothing raised says so.
  const { rows, cell } = csvTable(FILED());
  assert.deepEqual(rows.filter(r => cell(r, 'FINDINGS') === '').map(r => cell(r, 'SEVERITY')), ['No finding']);
  // A real INFO finding, if a rule ever raises one, still prints INFO.
  assert.equal(severityCell('INFO', [{ severity: 'INFO' }]), 'INFO');
  assert.equal(severityCell('INFO', []), 'No finding');
  assert.equal(severityCell('INFO', [], true), 'not assessed');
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
    kml: 'IMPORTED FILE - NOT GATHERED BY THIS TOOL',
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
