/**
 * Tests for what the PDF actually puts on a page.
 *
 *     npm run test:reportpdf
 *
 * Why this exists.
 *
 * Every other report suite asserts the values a section is handed. The defects
 * this one holds were all on the page itself: a bullet that ran past the edge of
 * its box, a contents note that ended 14 mm off the paper, a red box drawn empty
 * under a headline that said there was something in it, a target name the font
 * could not encode. None of those is visible in the data.
 *
 * So the sections draw on a real jsPDF document, in Node, from data assembled by
 * the real `assembleReportData` against real SQLite. `doc.text` is wrapped to
 * record each line with where it starts and, measured in the font that is set at
 * that moment, where it ends -- which is the one thing `check:margins` says it
 * cannot see from a finished file.
 */
import test, { beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { migrationFiles } from './stubs/plugin-sql-sqlite.mjs';
import {
  jsPDF,
  createLayout,
  assembleReportData,
  keyFindingLines,
  renderCoverPage,
  renderExecutiveSummary,
  renderSurveyCoverage,
  drawPdfMark,
  renderSweepCoverage,
  sweepReport,
  renderRogueAssessment,
  renderWpsExposure,
  renderPositionQuality,
  renderPerReportDetail,
  renderPrioritisedFindings,
  renderMethodAppendix,
  assessmentScopeLines,
  SNMP_COMMUNITIES,
  renderPageFooter,
  renderTableOfContents,
  installThaiText,
  plainThai,
  THAI_FONT,
} from '../.test-build/reportPdf.mjs';

beforeEach(() => migrationFiles.reset?.());

// The cover reads its artwork through `Image`. There is none in Node, so it
// takes the fallback cover -- a path the export already supports.
globalThis.Image = class {
  set src(_) { setTimeout(() => this.onerror?.(), 0); }
};

/** Must match MARGIN_X in src/lib/report/geometry.ts. */
const MARGIN = 16;
/** The same half-millimetre of slack `check:margins` allows. */
const SLACK = 0.5;

/**
 * Record every line drawn, with its page, horizontal extent in mm and font.
 *
 * Installed *before* `installThaiText`, so it sits underneath the Thai
 * wrapper and sees each line in the font it is actually drawn in. `raw` is the
 * string as drawn, with any of the font's alternate glyphs for Thai marks;
 * `text` is what it stands for.
 */
function record(doc) {
  const lines = [];
  const original = doc.text.bind(doc);
  doc.text = (text, x, y, opts, ...rest) => {
    const page = doc.internal.getCurrentPageInfo().pageNumber;
    const pageWidth = doc.internal.pageSize.getWidth();
    const align = opts && typeof opts === 'object' ? opts.align : undefined;
    const { fontName: font, fontStyle: style } = doc.getFont();
    for (const raw of Array.isArray(text) ? text : String(text).split('\n')) {
      const s = String(raw);
      const w = doc.getTextWidth(s);
      const left = align === 'center' ? x - w / 2 : align === 'right' ? x - w : x;
      lines.push({ text: plainThai(s), raw: s, page, y, left, right: left + w, pageWidth, size: doc.getFontSize(), font, style });
    }
    return original(text, x, y, opts, ...rest);
  };
  // Rectangles too -- table cells -- which is what `check:margins` measures.
  lines.rects = [];
  const rect = doc.rect.bind(doc);
  doc.rect = (x, y, w, h, ...rest) => {
    lines.rects.push({ page: doc.internal.getCurrentPageInfo().pageNumber, right: x + w, pageWidth: doc.internal.pageSize.getWidth() });
    return rect(x, y, w, h, ...rest);
  };
  return lines;
}

/** Lines whose right edge is past the right margin of their page. */
const overrun = lines => lines.filter(l => l.text.trim() && l.right > l.pageWidth - MARGIN + SLACK);

let seq = 0;
const wifi = (aps, over = {}) => ({
  id: `R${++seq}`, type: 'WIFI_WARDRIVE', targetName: 'FIELD SCAN', timestamp: Date.UTC(2026, 11, 8, 10, 0, 0),
  rawData: { accessPoints: aps }, ...over,
});
const lan = (rawData, over = {}) => ({
  id: `L${++seq}`, type: 'INTRUSION', targetName: 'OFFICE LAN', timestamp: Date.UTC(2026, 11, 8, 10, 0, 0),
  rawData: { hosts: [], ...rawData }, ...over,
});
const NO_BASELINE = { baselineId: null, baselineDelta: null };

/** No survey figure: the shape `captureSurveyMap` returns when it has none. */
const NO_FIGURE = {
  image: null, width: 0, height: 0, plotted: 0, ambiguous: 0, ringsOmitted: 0, hasRoute: false,
  routeSpanM: 0, routeFixes: 0, basemap: 'offline-grid', counts: {}, unresolved: 0, mirrorsDrawn: 0,
  route: { tracks: 0, moving: 0, stationary: 0, maxSpanM: 0, fixes: 0, breaks: 0, untimedMoving: 0 },
  reason: 'no figure in this test',
};

/**
 * The document in the order `useArchiveExports` draws it, minus the integrity
 * stamp and the save. Returns every line drawn.
 */
async function renderDocument(reports, { surveyMap = NO_FIGURE, data: given, thai = true } = {}) {
  const data = given ?? await assembleReportData(reports, NO_BASELINE);
  const doc = new jsPDF();
  const lines = record(doc);
  if (thai) installThaiText(doc);
  const reportIdStr = reports.length > 1 ? 'MULTI-TEST' : reports[0].id;
  await renderCoverPage({ doc, data, reportIdStr });
  doc.addPage();
  const tocPageNum = doc.internal.getNumberOfPages();
  const layout = createLayout(doc);
  renderExecutiveSummary(layout, data, { reportIdStr });
  renderSurveyCoverage(layout, data, { surveyMap });
  renderSweepCoverage(layout, data);
  renderRogueAssessment(layout, data);
  renderWpsExposure(layout, data);
  renderPositionQuality(layout, data);
  renderPerReportDetail(layout, data);
  renderMethodAppendix(layout, data);
  renderPageFooter(layout, data, { reportIdStr });
  renderTableOfContents(layout, data, { tocPageNum, reportIdStr });
  return { data, doc, lines, layout };
}

/**
 * Characters jsPDF's built-in fonts can encode: WinAnsi. One character outside
 * it makes jsPDF re-encode the whole string as UTF-16.
 */
const WINANSI_EXTRA = new Set([0x152, 0x153, 0x160, 0x161, 0x178, 0x17d, 0x17e, 0x192, 0x2c6, 0x2dc,
  0x2013, 0x2014, 0x2018, 0x2019, 0x201a, 0x201c, 0x201d, 0x201e, 0x2020, 0x2021, 0x2022, 0x2026,
  0x2030, 0x2039, 0x203a, 0x20ac, 0x2122]);
const encodable = s => [...s].every(ch => {
  const c = ch.codePointAt(0);
  return c === 9 || (c >= 0x20 && c <= 0x7e) || (c >= 0xa0 && c <= 0xff) || WINANSI_EXTRA.has(c);
});

async function summaryOf(reports) {
  const data = await assembleReportData(reports, NO_BASELINE);
  const doc = new jsPDF();
  const lines = record(doc);
  installThaiText(doc);
  const layout = createLayout(doc);
  renderExecutiveSummary(layout, data, { reportIdStr: 'R-TEST' });
  return { data, doc, lines };
}

/** The lines drawn inside the KEY CRITICAL FINDINGS box. */
function keyBox(lines) {
  const at = lines.findIndex(l => l.text === 'KEY CRITICAL FINDINGS');
  if (at < 0) return null;
  const end = lines.findIndex((l, i) => i > at && l.text === 'ACTIONABLE REMEDIATION MATRIX');
  return lines.slice(at + 1, end < 0 ? undefined : end);
}

// ── KEY CRITICAL FINDINGS ────────────────────────────────────────────────────

/** Every category the rule set can raise, read from its source. */
function ruleSetCategories() {
  const src = readFileSync('src/lib/riskEngine.ts', 'utf8');
  return [...new Set([...src.matchAll(/category:\s*'([a-z_]+)'/g)].map(m => m[1]))].sort();
}

const NO_PROVENANCE = { anySimulated: false, allSimulated: false, simulatedCount: 0 };
const highFinding = category => ({
  subject_type: 'HOST', subject_id: '10.0.0.5', category, title: `${category} issue`,
  severity: 'HIGH', risk_score: 80, confidence: 'CONFIRMED',
  rationale: 'r', methodology: 'm', fingerprint: `HOST|10.0.0.5|${category}`,
});

test('every category the rule set raises reaches the box at HIGH', () => {
  /*
    The box was a fixed list of six categories. service_config, snmp and
    segmentation were never in it, so a LAN audit whose only serious issue was
    an unauthenticated Redis printed CRITICAL + HIGH = 1 over an empty red box.
    Read from the rule set's own source, so a category added later is covered
    without anyone remembering to add it here.
  */
  const categories = ruleSetCategories();
  assert.ok(categories.includes('service_config') && categories.includes('snmp') && categories.includes('segmentation'),
    `the category scan found ${categories.join(', ')}`);
  for (const category of categories) {
    const lines = keyFindingLines([highFinding(category)], NO_PROVENANCE);
    assert.equal(lines.length, 1, `${category} at HIGH produced ${lines.length} line(s)`);
    assert.match(lines[0], /^• 1 /, `${category}: ${lines[0]}`);
  }
});

test('a category this module has never heard of is still named, not dropped', () => {
  const [line] = keyFindingLines([highFinding('future_rule')], NO_PROVENANCE);
  assert.match(line, /FUTURE RULE/);
});

test('below HIGH a category stays out of the box, and provenance comes last', () => {
  const medium = { ...highFinding('snmp'), severity: 'MEDIUM', risk_score: 50 };
  assert.deepEqual(keyFindingLines([medium], NO_PROVENANCE), []);
  const lines = keyFindingLines([highFinding('snmp')], { anySimulated: true, allSimulated: true, simulatedCount: 1 });
  assert.match(lines.at(-1), /PROVENANCE/);
});

test('the CVE line names both sources: banner matches and OS-inferred advisories', () => {
  // It said "from banner version matching only" over EternalBlue inferred from
  // the Windows version, which is SUSPECTED and not a banner match at all.
  const cve = (confidence, n) => ({ ...highFinding('service_cve'), severity: 'CRITICAL', confidence, fingerprint: `HOST|10.0.0.5|service_cve|${n}` });
  const [both] = keyFindingLines([cve('LIKELY', 1), cve('SUSPECTED', 2), cve('SUSPECTED', 3)], NO_PROVENANCE);
  assert.doesNotMatch(both, /banner version matching only/);
  assert.match(both, /3 service port\(s\) with HIGH or CRITICAL CVE matches: 1 from a service's banner version; 2 SUSPECTED only, inferred from the Windows version a host reported/);
  const [inferredOnly] = keyFindingLines([cve('SUSPECTED', 1)], NO_PROVENANCE);
  assert.doesNotMatch(inferredOnly, /banner/);
});

test('the rogue-AP line counts LIKELY verdicts, so its parts add up', () => {
  const rogue = (confidence, n) => ({ ...highFinding('rogue_ap'), confidence, fingerprint: `AP|${n}|rogue_ap` });
  const [line] = keyFindingLines([rogue('CONFIRMED', 1), rogue('LIKELY', 2), rogue('LIKELY', 3), rogue('SUSPECTED', 4)], NO_PROVENANCE);
  assert.match(line, /4 possible rogue access point\(s\) flagged \(1 confirmed, 2 likely, 1 suspected only/);
});

test('an audit whose only serious issue is an unauthenticated Redis fills the box', async () => {
  const { data, lines } = await summaryOf([lan({
    serviceObservations: [{ target: '10.0.0.5', findings: [{ code: 'redis_no_auth', port: 6379 }] }],
  })]);
  assert.equal(data.overall.significant, 1);
  const box = keyBox(lines);
  assert.ok(box, 'no KEY CRITICAL FINDINGS box was drawn');
  assert.ok(box.some(l => l.text.startsWith('• 1 service configuration finding')),
    `the box held: ${JSON.stringify(box.map(l => l.text))}`);
});

test('no line of the executive summary runs past the right margin', async () => {
  /*
    The WPS bullet was one `doc.text` call and ended at 197.4 mm, past the box
    edge at 194 mm. Measured here in the font each line was drawn in.
  */
  const wpsAp = { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'OFFICE', encryption: 'WPA2', wps_enabled: true, wps_locked: false, wps_scanned_at: '2026-12-08 10:00:00' };
  const { lines } = await summaryOf([wifi([wpsAp])]);
  const box = keyBox(lines);
  assert.ok(box?.some(l => /WPS/.test(l.text)), 'the WPS line is not in the box');
  assert.deepEqual(overrun(lines).map(l => `${l.text} -> ${l.right.toFixed(1)} mm`), []);
});

// ── Thai ─────────────────────────────────────────────────────────────────────

const THAI = 'สำนักงานใหญ่';
const hasThaiText = s => /[ก-๛]/.test(s);

test('a Thai target name is printed in Thai, in the Thai font, bold where the line is bold', async () => {
  /*
    jsPDF's fonts are WinAnsi, and one character outside it made jsPDF
    re-encode the *whole string* as UTF-16 -- "TARGET: <Thai>" came out as
    "\0T\0A\0R...". v2.0.1 put the name through `ascii()`, which printed every
    Thai character as "?". The document now carries Sarabun and draws any line
    containing Thai in it.
  */
  for (const reports of [
    [wifi([], { targetName: `TARGET ${THAI}` })],
    [wifi([], { targetName: `TARGET ${THAI}`, simulated: true }), lan({}, { targetName: `LAN ${THAI}` })],
  ]) {
    const { doc, lines } = await renderDocument(reports);
    const thai = lines.filter(l => l.text.includes(THAI));
    assert.ok(thai.length >= 3, `the name is printed in Thai on ${thai.length} line(s)`);
    if (reports.length === 1) assert.ok(thai.some(l => l.page === 1), 'not on the cover');
    assert.deepEqual(thai.filter(l => l.font !== THAI_FONT).map(l => `${l.font}: ${l.text}`), [],
      'a line containing Thai was drawn in a font without Thai');
    assert.ok(thai.some(l => l.style === 'bold') && thai.some(l => l.style === 'normal'),
      'bold and regular Thai lines are not both drawn in their own style');
    assert.ok(!lines.some(l => /\?{4}/.test(l.text)), 'the name still prints as question marks');
    // Every line not in the Thai font is one the built-in fonts can encode.
    const bad = lines.filter(l => l.font !== THAI_FONT && !encodable(l.text)).map(l => `page ${l.page}: ${l.text}`);
    assert.deepEqual(bad, [], 'text the font cannot encode was drawn');
    assert.ok(!/\0T\0A\0R\0G\0E\0T/.test(doc.output()), 'the target name was written as UTF-16');
  }
});

test('a line containing Thai stays inside the margin, measured in the Thai font', async () => {
  /*
    Sarabun is not Helvetica: the same Latin text is a different width in it.
    A line wrapped or cut to the page in one font and drawn in the other is
    how text ends up past the margin, so every measurement of a string with
    Thai in it is made in Sarabun -- `record` measures each line in the font
    it is drawn in, and the long name is cut on the cover and the headings
    and wrapped in the summary.
  */
  const long = `${THAI} ${'อาคารเจ้าหน้าที่ฝ่ายบริการ '.repeat(12)}END`;
  const ssid = 'ร้านกาแฟน้ำปั่นที่นี่';
  const { lines } = await renderDocument([wifi([
    { bssid: 'AA:BB:CC:DD:EE:01', ssid, encryption: 'WPA2', latitude: 13.75, longitude: 100.5, location_error_m: 30 },
  ], { targetName: long })]);
  const thai = lines.filter(l => hasThaiText(l.text));
  assert.ok(thai.length > 5, `only ${thai.length} Thai line(s) drawn`);
  assert.ok(thai.every(l => l.font === THAI_FONT), 'a Thai line was not drawn in the Thai font');
  assert.ok(thai.some(l => l.text.endsWith('...')), 'the long Thai name was not cut anywhere');
  assert.deepEqual(overrun(lines).map(l => `page ${l.page} (${l.font}): ${l.text.slice(0, 40)}... -> ${l.right.toFixed(1)} mm`), []);
});

test('the Thai font is embedded only in a report that draws Thai, and changes nothing else', async () => {
  /*
    jsPDF writes every font that was added to a document, used or not, so the
    font is added the first time Thai is drawn rather than when the document
    is made. A report with no Thai must be the same file it was before -- byte
    for byte, with the creation date and file id pinned.
  */
  const pinned = doc => { doc.setCreationDate(new Date(Date.UTC(2026, 11, 8))); doc.setFileId('00'.repeat(16)); return doc.output(); };
  const plain = [wifi([{ bssid: 'AA:BB:CC:DD:EE:01', ssid: 'OFFICE', encryption: 'WPA2' }])];
  const data = await assembleReportData(plain, NO_BASELINE);
  const before = pinned((await renderDocument(plain, { data, thai: false })).doc);
  const after = pinned((await renderDocument(plain, { data })).doc);
  assert.ok(!/Sarabun|FontFile2/.test(after), 'a report with no Thai carries the Thai font');
  assert.ok(before === after, 'drawing a report with no Thai changed the file');

  const { doc } = await renderDocument([wifi([], { targetName: `TARGET ${THAI}` })]);
  assert.match(doc.output(), /\/FontFile2/, 'a report with Thai does not embed the font it drew it in');
});

test('a Thai SSID in a table cell is drawn in the Thai font and inside the cell column', async () => {
  /*
    Autotable measures a cell with `getTextWidth`/`splitTextToSize` and draws
    it with `text`, on the same document, so a cell needs no hook of its own --
    which is what this holds: the telemetry, rogue-AP and WPS tables each
    print the SSID in Sarabun, and no cell runs past the margin.
  */
  const ssid = 'ผู้ใช้ที่นี่_5G';
  const rogue = { rogue_verdict: 'LIKELY', rogue_indicators: [{ code: 'ENC_MISMATCH', weight: 40, detail: 'd' }], rogue_score: 60 };
  const wps = { wps_enabled: true, wps_locked: false, wps_scanned_at: '2026-12-08 10:00:00' };
  const { lines } = await renderDocument([wifi([
    { bssid: 'AA:BB:CC:DD:EE:01', ssid, encryption: 'WPA2', latitude: 13.75, longitude: 100.5, location_error_m: 30, ...rogue, ...wps },
  ])]);
  const cells = lines.filter(l => l.text === ssid);
  const tablePages = [];
  for (const heading of ['ROGUE AP / EVIL TWIN ASSESSMENT', 'WPS EXPOSURE']) {
    const page = lines.find(l => l.text === heading)?.page;
    assert.ok(cells.some(l => l.page === page), `${heading}: the SSID is not printed whole in a cell`);
    tablePages.push(page);
  }
  assert.ok(cells.length >= 3, `the SSID is printed whole in ${cells.length} place(s)`);
  assert.deepEqual(cells.filter(l => l.font !== THAI_FONT).map(l => `page ${l.page}: ${l.font}`), []);
  assert.deepEqual(overrun(lines).map(l => `page ${l.page}: ${l.text.slice(0, 40)} -> ${l.right.toFixed(1)} mm`), []);
  assert.deepEqual(lines.rects.filter(r => tablePages.includes(r.page) && r.right > r.pageWidth - MARGIN + SLACK).map(r => r.right.toFixed(1)), []);
});

test('a tone mark over a vowel is drawn with the font\'s raised form, and copies out as typed', async () => {
  /*
    Drawn as plain characters, the tone mark of ที่ lands inside the vowel
    under it and disappears -- the page reads ที -- and the tone mark of น้ำ
    sits on the circle of sara am. A shaping renderer swaps in the font's
    raised alternate; jsPDF does not shape, so `thaiFont.ts` does that swap.
    The alternate is reached through a private-use code, which must not be
    what a reader gets when they copy the name out of the PDF.
  */
  const name = 'ที่นี่ น้ำ ปั๊ม';
  const { doc, lines } = await renderDocument([wifi([], { targetName: name })]);
  const drawn = lines.filter(l => l.text.includes(name));
  assert.ok(drawn.length > 0, 'the name was not drawn');
  for (const l of drawn) {
    assert.notEqual(l.raw, l.text, `drawn without its alternates: ${l.raw}`);
    // Same length: one glyph per character, so widths and line breaks hold.
    assert.equal(l.raw.length, l.text.length);
  }
  const cmaps = [...doc.output().matchAll(/beginbfchar\n([\s\S]*?)\nendbfchar/g)].map(m => m[1]).join('\n');
  assert.ok(cmaps.includes('<0e48>'), 'the tone mark is missing from the text map');
  assert.doesNotMatch(cmaps, /<f0[0-9a-f]{2}>/, 'a glyph copies out as a private-use character');
});

test('a long target name is cut to the page on the cover, the headings and the contents', async () => {
  const long = `NORTH CAMPUS BUILDING ${'WING '.repeat(30)}END`;
  for (const reports of [
    [wifi([], { targetName: long })],
    [wifi([], { targetName: long }), lan({}, { targetName: long, simulated: true })],
  ]) {
    const { lines } = await renderDocument(reports);
    assert.deepEqual(overrun(lines).map(l => `page ${l.page}: ${l.text.slice(0, 50)}... -> ${l.right.toFixed(1)} mm`), []);
    assert.ok(lines.some(l => l.text.endsWith('...') && l.text.includes('NORTH CAMPUS')), 'the cut is not marked');
  }
});

// ── The estimator's own notes ────────────────────────────────────────────────

/** Every drawn line, joined, for asserting on wrapped prose. */
const textOf = lines => lines.map(l => l.text).join(' ').replace(/\s+/g, ' ');

test('a single-answer position prints the notes its estimator wrote', async () => {
  /*
    The notes were printed only for mirror-ambiguous access points. "A lower
    bound on its distance", "treat the position as approximate" and "too
    degenerate to solve" reached the CSV, the KML, the GeoJSON and the screen,
    and not the PDF, for every position with one answer.
  */
  const lowerBound = 'The likelihood peak still sits on the edge of the search area; the transmitter is probably well outside the surveyed region and this position is a lower bound on its distance.';
  const approx = 'Solver stopped after 50 iterations without meeting the convergence tolerance; treat the position as approximate.';
  const { lines } = await renderDocument([wifi([
    { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'EDGE', encryption: 'WPA2', latitude: 13.75, longitude: 100.5,
      location_error_m: 60, geometry_ambiguous: 0, location_notes: JSON.stringify([lowerBound]) },
    { bssid: 'AA:BB:CC:DD:EE:02', ssid: 'LOOSE', encryption: 'WPA2', latitude: 13.751, longitude: 100.501,
      location_error_m: 40, geometry_ambiguous: 0, location_notes: [approx] },
  ])]);
  const text = textOf(lines);
  assert.match(text, /NOTES RECORDED BY THE ESTIMATOR \(2\)/);
  assert.ok(text.includes('lower bound on its distance'), 'the lower-bound note is missing');
  assert.ok(text.includes('treat the position as approximate'), 'the solver note is missing');
  assert.ok(lines.some(l => l.text.startsWith('estimator notes:')), 'the telemetry row does not point to them');
});

test('an unresolved position is stated as unresolved, not counted well constrained', async () => {
  /*
    `isMirrorAmbiguous` is false for `location_resolved === false`, and "well
    constrained" was positioned minus ambiguous. So a parked survey's access
    point -- whose coordinate is where the operator stood -- was counted as one
    whose route geometry "was good enough to determine which side of it the
    radio sits on", under a green NO MIRROR-AMBIGUOUS POSITION box that said
    every coordinate was a single candidate. UNRESOLVED appeared nowhere.
  */
  const parked = {
    bssid: 'AA:BB:CC:00:00:01', ssid: 'OFFICE', encryption: 'WPA2', latitude: 13.75, longitude: 100.5,
    location_method: 'bayesian_grid', location_error_m: 80, location_confidence: 20,
    geometry_ambiguous: 1, location_resolved: false,
  };
  const { lines } = await renderDocument([wifi([parked])]);
  const text = textOf(lines);

  const at = lines.findIndex(l => l.text === 'Well constrained');
  assert.ok(at >= 0, 'no Well constrained row');
  assert.equal(lines[at + 1].text, '0', 'the unresolved position was counted well constrained');
  assert.ok(lines.some(l => l.text === 'Unresolved'), 'POSITION QUALITY has no Unresolved row');
  assert.ok(!text.includes('NO MIRROR-AMBIGUOUS POSITION'),
    'the green box says every coordinate is a single candidate');
  assert.match(text, /COULD NOT BE RESOLVED/);

  // The telemetry row carries the flag beside its method, inside its column.
  const annexe = lines.filter(l => l.pageWidth > 250);
  assert.ok(annexe.some(l => l.text === 'UNRESOLVED'), 'the telemetry row is not flagged UNRESOLVED');
  assert.deepEqual(overrun(lines), []);
});

// ── Positions in the rogue-AP and WPS tables ─────────────────────────────────

test('the rogue-AP and WPS tables print a position the way the telemetry table does', async () => {
  /*
    Both printed `formatCoord` alone: no 95% radius, no AMBIGUOUS flag, and not
    range-checked as a pair, so an absent column (0, 0) printed "0.00000,
    0.00000" while the telemetry table said "no fix".
  */
  const rogue = { rogue_verdict: 'LIKELY', rogue_indicators: [{ code: 'ENC_MISMATCH', weight: 40, detail: 'd' }], rogue_score: 60 };
  const wps = { wps_enabled: true, wps_locked: false, wps_scanned_at: '2026-12-08 10:00:00' };
  const { lines } = await renderDocument([wifi([
    { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'ZERO', encryption: 'WPA2', latitude: 0, longitude: 0, ...rogue, ...wps },
    { bssid: 'AA:BB:CC:DD:EE:02', ssid: 'TWO', encryption: 'WPA2', latitude: 13.75, longitude: 100.5,
      location_error_m: 85, geometry_ambiguous: 1, location_mirror_lat: 13.7507, location_mirror_lon: 100.5004,
      ...rogue, ...wps },
  ])]);
  assert.ok(!lines.some(l => l.text.includes('0.00000')), 'an absent position printed as 0, 0');

  for (const heading of ['ROGUE AP / EVIL TWIN ASSESSMENT', 'WPS EXPOSURE']) {
    const page = lines.find(l => l.text === heading)?.page;
    assert.ok(page, `no ${heading} page`);
    const onPage = lines.filter(l => l.page === page).map(l => l.text);
    assert.ok(onPage.includes('no fix'), `${heading}: the 0, 0 row does not say no fix`);
    assert.ok(onPage.includes('+/- 85 m'), `${heading}: no radius under the coordinate`);
    assert.ok(onPage.includes('AMBIGUOUS'), `${heading}: the ambiguous row is not flagged`);
  }
});

// ── One clock ───────────────────────────────────────────────────────────────

test('the cover, the summary, the page header and the appendix print one clock, with its zone', async () => {
  /*
    The cover and the summary printed `toLocaleString()` (local, no zone, the
    Buddhist year on a Thai Windows), the page header `toLocaleDateString()`,
    and the appendix `toISOString()` (UTC). One document, three clocks, and
    only one of them said which it was.
  */
  const { data, lines } = await renderDocument([wifi([]), wifi([], { id: 'WIFI-2', timestamp: Date.UTC(2026, 11, 8, 11) })]);
  const STAMP = /^\d{4}-\d\d-\d\d \d\d:\d\d(:\d\d)? UTC[+-]\d\d:\d\d$/;
  const generated = data.generatedAt;
  const pad = n => String(n).padStart(2, '0');
  const localDay = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;

  const cover = lines.filter(l => l.page === 1).map(l => l.text);
  const covers = cover[cover.indexOf('COVERS:') + 1];
  assert.match(covers, /UTC[+-]\d\d:\d\d$/, `cover range names no zone: ${covers}`);
  assert.ok(covers.startsWith(localDay(new Date(Date.UTC(2026, 11, 8, 10)))), `cover is not Gregorian ISO: ${covers}`);

  const headers = lines.filter(l => l.page > 1 && l.size === 8 && STAMP.test(l.text));
  assert.ok(headers.length > 0, 'no page header carries a zoned stamp');
  assert.ok(headers.every(h => h.text.startsWith(localDay(generated))));

  const appendix = lines.find(l => l.text === 'Report generated');
  const value = lines.find(l => l.page === appendix.page && Math.abs(l.y - appendix.y) < 0.5 && l.text !== 'Report generated');
  assert.match(value.text, STAMP, `appendix stamp: ${value.text}`);
  assert.equal(value.text.slice(0, 16), headers[0].text.slice(0, 16), 'the header and the appendix disagree');

  // The TARGETS IN SCOPE table: each archive's own stamp, same clock.
  assert.ok(lines.filter(l => STAMP.test(l.text) && l.page > 1 && l.size !== 8).length >= 2,
    'the summary table does not print zoned stamps');
});

// ── The contents page ───────────────────────────────────────────────────────

test('the note for sections that did not fit on the contents page stays on the page', async () => {
  /*
    "+ N further section(s) are present in this document but did not fit..."
    was drawn as one unwrapped line at x = 14: about 250 mm of text on a page
    whose content stops at 194.
  */
  const reports = Array.from({ length: 40 }, (_, i) =>
    wifi([], { id: `WIFI-${i + 1}`, targetName: `SITE ${i + 1}` }));
  const { lines } = await renderDocument(reports);
  const note = lines.filter(l => l.text.includes('further section') || l.text.includes('contents page'));
  assert.ok(note.length > 0, 'the overflow note was not drawn');
  const toc = note[0].page;
  assert.deepEqual(overrun(lines.filter(l => l.page === toc)), [], 'a contents line runs past the margin');
});

// ── A figure that could not be drawn ────────────────────────────────────────

test('a survey map that could not be captured is reported, with the reason', async () => {
  /*
    `captureSurveyMap` returns no image and a reason when WebGL or the canvas
    fails. The section was simply skipped: no SURVEY MAP heading, no contents
    entry, nothing to say a figure was attempted -- a reader could not tell a
    failed figure from a survey that never had one.
  */
  const failed = { ...NO_FIGURE, plotted: 0, reason: 'map capture failed: WebGL context could not be created', failed: true };
  const { lines, layout } = await renderDocument([wifi([
    { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'ONE', encryption: 'WPA2', latitude: 13.75, longitude: 100.5, location_error_m: 40 },
  ])], { surveyMap: failed });
  const text = textOf(lines);
  assert.ok(lines.some(l => l.text === 'SURVEY MAP'), 'no SURVEY MAP heading');
  assert.match(text, /SURVEY MAP COULD NOT BE PRODUCED/);
  assert.match(text, /WebGL context could not be created/);
  assert.ok(layout.tocEntries.some(e => e.title === 'SURVEY MAP'), 'the contents do not list it');
});

/**
 * Every jsPDF drawing primitive a mark could use, recorded on `doc` -- the
 * outermost call only, because jsPDF draws a triangle through `lines`.
 */
function spyShapes(doc) {
  const calls = [];
  let depth = 0;
  for (const name of ['circle', 'rect', 'triangle', 'lines']) {
    const original = doc[name].bind(doc);
    doc[name] = (...args) => {
      if (depth === 0) calls.push({ name, args });
      depth += 1;
      try { return original(...args); } finally { depth -= 1; }
    };
  }
  return calls;
}

test('each mark shape is drawn with its own primitive, centred where it is asked', () => {
  const doc = new jsPDF();
  const calls = spyShapes(doc);
  for (const shape of ['circle', 'square', 'diamond', 'triangle']) drawPdfMark(doc, shape, 50, 60, 2, 'F');
  assert.deepEqual(calls.map(c => c.name), ['circle', 'rect', 'lines', 'triangle']);
  const [circle, square, diamond, triangle] = calls;
  assert.deepEqual(circle.args.slice(0, 4), [50, 60, 2, 'F']);
  // The square is centred: its two corners are equally far either side.
  const [x, y, w, h] = square.args;
  assert.ok(Math.abs(x + w / 2 - 50) < 1e-9 && Math.abs(y + h / 2 - 60) < 1e-9 && w === h);
  // The diamond starts at its top vertex and closes.
  assert.equal(diamond.args[1], 50);
  assert.ok(diamond.args[2] < 60);
  assert.equal(diamond.args[5], true, 'the diamond is not closed');
  // The triangle points up: the apex is above both base corners.
  const [ax, ay, bx, by, cx, cy] = triangle.args;
  assert.equal(ax, 50);
  assert.ok(ay < by && by === cy && bx > 50 && cx < 50);
});

test('the survey map key draws the four shapes with their counts, and the caption says what each means', () => {
  /*
    Shape is the channel that survives a greyscale printer, so the key has to
    draw it and the caption has to say it. All four are listed even at zero:
    the shapes are vocabulary, and the count says whether any are present.
  */
  const doc = new jsPDF();
  const lines = record(doc);
  doc.addImage = () => doc;   // A capture is a bitmap; what is drawn under it is the subject.
  const calls = spyShapes(doc);
  const layout = createLayout(doc);
  const surveyMap = {
    ...NO_FIGURE, reason: undefined, image: 'data:image/jpeg;base64,AAAA', width: 1600, height: 1100,
    plotted: 6, counts: { CRITICAL: 3, HIGH: 1, NONE: 2 },
    shapes: { diamond: 1, triangle: 2, square: 0, circle: 3 },
  };
  renderSurveyCoverage(layout, { coverageSections: [] }, { surveyMap });

  const texts = lines.map(l => l.text);
  for (const label of ['possible rogue 1', 'unencrypted 2', 'wps 0', 'other 3']) {
    assert.ok(texts.includes(label), `the key has no "${label}"`);
  }
  // The colour row is still the census of severities present, worst first.
  for (const label of ['CRITICAL 3', 'HIGH 1', 'no finding 2']) assert.ok(texts.includes(label), label);
  assert.ok(!texts.some(t => t.startsWith('MEDIUM ')), 'a severity with no access point is in the key');
  // One of each shape was drawn for the key, beside the frame's own rectangle.
  assert.ok(calls.some(c => c.name === 'triangle'), 'no triangle in the key');
  assert.ok(calls.some(c => c.name === 'lines' && c.args[5] === true), 'no diamond in the key');
  assert.ok(calls.filter(c => c.name === 'rect').length >= 2, 'no square in the key');
  const caption = textOf(lines);
  assert.match(caption, /a triangle is an open network, a diamond a possible rogue or evil twin, a square\s+WPS enabled, and a circle any other finding or none/);
  assert.deepEqual(overrun(lines), [], 'a key or caption line runs past the margin');
});

test('an export with nothing to draw prints no survey-map notice', async () => {
  const { lines } = await renderDocument([lan({ hosts: [] })]);
  assert.ok(!lines.some(l => l.text === 'SURVEY MAP'));
  assert.doesNotMatch(textOf(lines), /COULD NOT BE PRODUCED/);
});

test('an imported archive is tagged imported in TARGETS IN SCOPE, as in the Source column', async () => {
  // The tag read `simulated` alone and called an imported file [FIELD DATA].
  const { lines } = await summaryOf([
    wifi([], { targetName: 'FROM A FILE', origin: 'IMPORTED' }),
    wifi([], { targetName: 'DRIVEN TODAY' }),
  ]);
  const text = lines.map(l => l.text);
  assert.ok(text.includes('[IMPORTED FILE - NOT GATHERED BY THIS RIG]'), JSON.stringify(text.filter(t => t.startsWith('['))));
  assert.ok(text.includes('[LIVE HARDWARE - FIELD DATA]'));
  assert.ok(!text.includes('[FIELD DATA]'));
  assert.deepEqual(overrun(lines), []);
});

test("each archive's telemetry table labels its rows from that archive's own findings", async () => {
  // The label came from the worst sighting in any archive: an access point
  // OPEN before and WPA2 after printed CRITICAL in the after row.
  const bssid = 'AA:00:00:00:00:01';
  const { lines } = await renderDocument([
    wifi([{ bssid, ssid: 'guest', encryption: 'OPEN' }], { targetName: 'BEFORE' }),
    wifi([{ bssid, ssid: 'guest', encryption: 'WPA2PSK' }], { targetName: 'AFTER' }),
  ]);
  const pageOf = name => lines.find(l => l.text === `TELEMETRY: ${name}`).page;
  const severities = page => lines.filter(l => l.page === page && /^(CRITICAL|HIGH|MEDIUM|LOW|INFO)\b/.test(l.text)).map(l => l.text);
  assert.ok(severities(pageOf('BEFORE')).some(t => t.startsWith('CRITICAL')));
  assert.ok(!severities(pageOf('AFTER')).some(t => t.startsWith('CRITICAL')), JSON.stringify(severities(pageOf('AFTER'))));
});

test('a WPS reading in a later archive is the WPS measurement for that radio', async () => {
  // The section said WPS WAS NOT ASSESSED while the key findings said the radio advertised it.
  const ap = { bssid: 'AA:BB:CC:00:00:01', ssid: 'corp', encryption: 'WPA2PSK' };
  const { lines } = await renderDocument([
    wifi([ap], { targetName: 'SURVEY' }),
    wifi([{ ...ap, wps_enabled: true, wps_locked: false, wps_scanned_at: '2026-12-01 10:00:00' }], { targetName: 'WPS PASS' }),
  ]);
  const text = textOf(lines);
  assert.doesNotMatch(text, /WPS WAS NOT ASSESSED/);
  assert.match(text, /1 access point\(s\) advertise WPS/);
  assert.match(text, /Of the 1 access point\(s\) in this archive, 1 had their beacon elements read for WPS/);
});

test('a passive capture is printed as heard, not probed, and a station also probed is not repeated', async () => {
  // PASSIVE SIGINT reached no archive at all. Folded into the host table a row
  // would read "probed, nothing open"; it gets its own table with no severity.
  const { lines } = await renderDocument([lan({
    hosts: [{ ip: '10.0.0.5', hostname: 'nas', os: 'Linux', open_ports: [] }],
    passiveCapture: {
      startedAt: Date.UTC(2026, 11, 8, 9, 0, 0), interface: 'Wi-Fi', dropped: 0,
      hosts: [
        { ip: '10.0.0.5', mac: 'aa:bb:cc:00:00:05', hostname: 'nas', source: 'ARP', timestamp: '2026-12-08T09:01:00Z' },
        { ip: '10.0.0.77', mac: 'aa:bb:cc:00:00:77', hostname: 'printer', source: 'MDNS', detail: '_ipp._tcp', timestamp: '2026-12-08T09:02:00Z' },
      ],
    },
  })]);
  const text = textOf(lines);
  assert.match(text, /HEARD PASSIVELY, NOT PROBED/);
  assert.match(text, /heard 2 station\(s\)/);
  assert.match(text, /1 of them were also probed and are listed above/);
  assert.match(text, /AA:BB:CC:00:00:77/);
  assert.match(text, /MDNS: _ipp\._tcp/);
  // Only the station the sweep did not probe gets a row of its own.
  assert.equal(lines.filter(l => l.text === 'AA:BB:CC:00:00:05').length, 0);
  assert.deepEqual(overrun(lines), []);
});

test('an archive with no passive capture prints no passive section', async () => {
  const { lines } = await renderDocument([lan({ hosts: [{ ip: '10.0.0.5', open_ports: [] }] })]);
  assert.doesNotMatch(textOf(lines), /HEARD PASSIVELY/);
});

test('the table of archives in a consolidated summary keeps to the document margins', async () => {
  /*
    The one summary table with no `margin`: autotable's default is 14.1 mm a
    side, so its Source column ended at 195.9 mm on a page whose content stops
    at 194 -- caught by check:margins on a 31-archive export.
  */
  const reports = Array.from({ length: 31 }, (_, i) => wifi([], { id: `WIFI-1791004820043-${i + 100}`, targetName: `SITE ${i + 1}` }));
  const { lines } = await renderDocument(reports);
  const summary = lines.filter(l => l.text === 'Source');
  assert.ok(summary.length > 0, 'no archive table');
  assert.deepEqual(overrun(lines.filter(l => l.page === summary[0].page)), []);
  const wide = lines.rects.filter(r => r.page === summary[0].page && r.right > r.pageWidth - MARGIN + SLACK);
  assert.deepEqual(wide.map(r => r.right.toFixed(1)), [], 'a table cell is drawn past the margin');
});

// ── What the appendix says was attempted ────────────────────────────────────
//
// Two fixed sentences said the default credential check was the only
// authentication attempted and that wired infrastructure and application-layer
// testing were out of scope -- beside a DEEP sweep that tried SNMP community
// strings and web exposure results.

const sweep = (mode, raw = {}) => lan({
  hosts: [{ ip: '10.0.0.5', open_ports: [{ port: 21 }] }],
  ...(mode ? { sweepScopes: [{ subnet: '10.0.0.0/24', scanMode: mode }] } : {}),
  ...raw,
});

test('a wireless-only document says no authentication was attempted and no wired network assessed', () => {
  const text = assessmentScopeLines([wifi([])]).join(' ');
  assert.match(text, /No authentication of any kind was attempted/);
  assert.match(text, /Wired infrastructure, application-layer testing, cloud services, physical security and social engineering were all out of scope/);
});

test('a DEEP sweep from v2.0.7 on says it tried no password and no community string', () => {
  const text = assessmentScopeLines([sweep('DEEP', { credentialFree: true })]).join(' ');
  assert.match(text, /the DEEP sweep began an SMB session setup without credentials/);
  assert.match(text, /tried no password and no SNMP community string, and asked UDP 161 with one SNMPv3 discovery request/);
  assert.match(text, /No other authentication was attempted/);
  assert.doesNotMatch(text, /community strings public|default credential check/);
});

test('an older DEEP sweep beside a new one is named as recorded before v2.0.7', () => {
  const text = assessmentScopeLines([
    sweep('DEEP', { credentialFree: true }),
    sweep('DEEP', { defaultCredentialCheck: false }),
  ]).join(' ');
  assert.match(text, /the DEEP sweep recorded before v2\.0\.7 sent an SNMP request with each of the community strings/);
  assert.match(text, /tried no password and no SNMP community string/);
});

test('an older DEEP sweep names the SNMP community strings it tried, and whether default logins were', () => {
  const on = assessmentScopeLines([sweep('DEEP', { defaultCredentialCheck: true })]).join(' ');
  assert.match(on, /community strings public, private, community, snmp, monitor, admin to UDP 161 on every host it probed/);
  assert.match(on, /default credential check .* was switched on for it\. No other authentication was attempted/);
  assert.doesNotMatch(on, /only authentication attempted/i);
  assert.doesNotMatch(on, /Wired infrastructure, /, 'a LAN sweep is not out-of-scope wired infrastructure');

  const off = assessmentScopeLines([sweep('DEEP', { defaultCredentialCheck: false })]).join(' ');
  assert.match(off, /default credential check was off for 1 DEEP sweep/);
  assert.doesNotMatch(off, /was switched on/);

  const old = assessmentScopeLines([sweep('DEEP')]).join(' ');
  assert.match(old, /not recorded for 1 DEEP sweep/);
  assert.doesNotMatch(old, /No other authentication/, 'not a claim it can make');
});

test('a QUICK sweep tried no login, and the inspections say what they tried', () => {
  const quick = assessmentScopeLines([sweep('QUICK')]).join(' ');
  assert.match(quick, /No authentication of any kind was attempted/);
  assert.match(quick, /QUICK or STEALTH mode/);
  assert.doesNotMatch(quick, /community strings public/);

  const inspected = assessmentScopeLines([sweep('QUICK', {
    serviceObservations: [
      { target: '10.0.0.5', ports_examined: [21], findings: [] },
      { target: '10.0.0.5', source: 'web_exposure', port: 80, findings: [], complete: true },
    ],
    smbEnums: [{ target: '10.0.0.6', shares: [] }],
  })]).join(' ');
  assert.match(inspected, /anonymous FTP login on 1 host/);
  assert.match(inspected, /anonymous \(null\) session on 1 host/);
  assert.match(inspected, /went no further than the web exposure check/);
  assert.doesNotMatch(inspected, /application-layer testing, /);
});

test('a sweep whose mode is not recorded is said to be unknown, not assumed', () => {
  const text = assessmentScopeLines([sweep(null)]).join(' ');
  assert.match(text, /sweep mode of 1 LAN archive is not recorded/);
  assert.doesNotMatch(text, /No authentication of any kind/);
});

test("the appendix's SNMP community list is the one older DEEP sweeps tried", () => {
  // The engine no longer has it (v2.0.7); older archives still name it.
  assert.deepEqual(SNMP_COMMUNITIES, ['public', 'private', 'community', 'snmp', 'monitor', 'admin']);
  assert.doesNotMatch(readFileSync('engine/scanner/lan_probe.py', 'utf8'), /SNMP_COMMUNITIES/);
});

test('the appendix scope lines stay inside the margin', async () => {
  const { lines } = await renderDocument([
    sweep('DEEP', { credentialFree: true, smbEnums: [{ target: '10.0.0.5', shares: [] }] }),
    wifi([]),
  ]);
  assert.match(textOf(lines), /Authentication attempted:/);
  assert.deepEqual(overrun(lines), []);
});

test('PRIORITISED FINDINGS has no STATUS column, and still fills the content width', async () => {
  // Owner decision: new and resolved are stated by the retest delta, against a
  // chosen baseline, not by whatever the local finding history held.
  const data = await assembleReportData([wifi([{ bssid: 'AA:00:00:00:00:01', ssid: 'guest', encryption: 'OPEN' }])], NO_BASELINE);
  assert.equal('findingStatus' in data, false);
  const doc = new jsPDF();
  const lines = record(doc);
  const layout = createLayout(doc);
  renderPrioritisedFindings(layout, data);
  const head = ['Severity', 'Score', 'Confidence', 'Finding', 'Why'];
  for (const h of head) assert.ok(lines.some(l => l.text === h), `no ${h} heading`);
  assert.ok(!lines.some(l => l.text === 'Status' || l.text === 'NEW'), 'a STATUS column was drawn');
  assert.doesNotMatch(textOf(lines), /STATUS|REGRESSED/);
  assert.deepEqual(overrun(lines), []);
  const wide = lines.rects.filter(r => r.right > r.pageWidth - MARGIN + SLACK);
  assert.deepEqual(wide.map(r => r.right.toFixed(1)), []);
  const right = Math.max(...lines.rects.map(r => r.right));
  assert.ok(Math.abs(right - (210 - MARGIN)) < SLACK, `the table ends at ${right.toFixed(1)} mm`);
});

test('only the Wi-Fi telemetry annexe is landscape; what follows it is portrait again', async () => {
  // jsPDF's addPage() repeats the last page's orientation, so a LAN archive
  // after a Wi-Fi one, and the appendix after both, came out landscape.
  const { doc, lines } = await renderDocument([
    wifi([{ bssid: 'AA:00:00:00:00:09', ssid: 'corp', encryption: 'WPA2PSK' }], { targetName: 'SITE A' }),
    lan({ hosts: [{ ip: '10.0.0.5', open_ports: [] }] }, { targetName: 'OFFICE LAN' }),
  ]);
  const landscape = page => {
    const box = doc.internal.getPageInfo(page).pageContext.mediaBox;
    return box.topRightX - box.bottomLeftX > box.topRightY - box.bottomLeftY;
  };
  const pageOf = text => lines.find(l => l.text === text)?.page;
  assert.equal(landscape(pageOf('TELEMETRY: SITE A')), true);
  const after = lines.filter(l => l.page > pageOf('TELEMETRY: SITE A') && /^TELEMETRY: OFFICE LAN|^APPENDIX/.test(l.text));
  assert.ok(after.length >= 1, 'a section follows the annexe');
  for (const l of after) assert.equal(landscape(l.page), false, `${l.text} on page ${l.page} is landscape`);
});

// ── The summary describes an audit, in audit language ───────────────────────

test('the summary and cover say what was assessed, and claim no external scanning', async () => {
  /*
    The consolidated summary said the sweeps were run "to passively and actively
    map the external and internal attack surfaces". The tool never scans
    anything external. The single-archive one opened "This Tactical
    Intelligence Report" on a "wireless network reconnaissance" or a "local
    network intrusion sweep", and the cover labelled the target CLASSIFIED.
  */
  const v1 = /intelligence report|reconnaissance|intrusion sweep|attack surface|external|classified/i;
  const docs = {
    lan: [lan({ hosts: [{ ip: '10.0.0.5', open_ports: [] }] })],
    wifi: [wifi([])],
    multi: [lan({ hosts: [] }), wifi([]), wifi([])],
  };
  for (const [name, reports] of Object.entries(docs)) {
    const { lines } = await renderDocument(reports);
    const coverAndSummary = lines.filter(l => l.page <= lines.find(t => t.text === 'EXECUTIVE SUMMARY').page);
    const text = textOf(coverAndSummary);
    assert.doesNotMatch(text, v1, `${name}: ${text.match(v1)?.[0]}`);
    if (name === 'lan') assert.match(text, /audit of the hosts in OFFICE LAN/);
    if (name === 'wifi') assert.match(text, /wireless survey of FIELD SCAN/);
    if (name === 'multi') assert.match(text, /3 archives: 2 wireless surveys and 1 LAN audit/);
  }
});

// ── Sweep coverage: every subnet, and nothing read into a missing figure ────

const scope = (over = {}) => ({
  subnet: '10.0.0.0/24', addressesInRange: 254, addressesProbed: 254, skippedByArpFilter: 0,
  addressesNeverSwept: 0, arpReadError: null, scanMode: 'QUICK', discovery: 'arp', caveat: '', ...over,
});

/** The SUBNET SWEEP COVERAGE section's text, up to the next section. */
async function sweepCoverageText(sweepScopes, raw = {}) {
  const { lines } = await renderDocument([lan({ sweepScopes, ...raw })]);
  const start = lines.findIndex(l => l.text === 'SUBNET SWEEP COVERAGE' && l.size > 12);
  assert.ok(start >= 0, 'no SUBNET SWEEP COVERAGE section');
  const end = lines.findIndex((l, i) => i > start && /^TELEMETRY: |^NETWORK (PATH|SEGMENTATION)/.test(l.text) && l.size > 12);
  return textOf(lines.slice(start, end < 0 ? undefined : end));
}

test('every subnet\'s engine caveat is printed, against its subnet', async () => {
  // Only `scopes[0].caveat` was printed, so a second subnet's caveat -- which
  // can say something different, such as that its ARP read fell back -- was lost.
  const text = await sweepCoverageText([
    scope({ subnet: '10.0.0.0/24', caveat: 'First subnet caveat.' }),
    scope({ subnet: '10.0.1.0/24', caveat: 'Second subnet caveat.' }),
  ]);
  assert.match(text, /10\.0\.0\.0\/24[^.]*: First subnet caveat\./);
  assert.match(text, /10\.0\.1\.0\/24[^.]*: Second subnet caveat\./);
});

test('a range whose size was not recorded is not read as 0, and is not called complete', async () => {
  /*
    `Number(undefined) || 0` printed "In range 0", and the ratio defaulted to 1,
    so a subnet nobody had measured suppressed the "did not cover every
    address" callout and the row read as a sweep of nothing.
  */
  const text = await sweepCoverageText([scope({ subnet: '10.0.5.0/24', addressesInRange: undefined, addressesProbed: 3 })]);
  assert.match(text, /10\.0\.5\.0\/24 QUICK not recorded 3 /);
  assert.match(text, /SIZE OF .* NOT RECORDED/);
});

test('a scope with no never-contacted figure does not call the remainder silent', async () => {
  // In range - probed was printed as "asked, silent" with the never-contacted
  // count taken as 0, when the archive did not say how many were never asked.
  const text = await sweepCoverageText([scope({ subnet: '10.0.6.0/24', addressesProbed: 2, addressesNeverSwept: undefined })]);
  assert.match(text, /10\.0\.6\.0\/24 QUICK 254 2 not recorded not recorded 1%/);
  assert.doesNotMatch(text, /252 were asked and stayed silent/);
  assert.match(text, /2 of 254 addresses were probed/);
});

test('a sweep that was stopped says so, and that the figures are what was probed before the stop', async () => {
  const text = await sweepCoverageText([scope({ subnet: '10.0.7.0/24', addressesProbed: 40, aborted: true })]);
  assert.match(text, /STOPPED BEFORE IT FINISHED/);
  assert.match(text, /10\.0\.7\.0\/24/);
  assert.match(text, /before the stop/);
  const whole = await sweepCoverageText([scope()], { aborted: true });
  assert.match(whole, /STOPPED BEFORE IT FINISHED/);
  assert.doesNotMatch(await sweepCoverageText([scope()]), /STOPPED/);
});

test('addresses a stopped sweep had not reached are neither silent nor never contacted', async () => {
  // The engine reports them as `addresses_not_reached`: they answered ARP and
  // were waiting to be probed. Read as in range minus probed, they were 214
  // addresses "asked, silent".
  const text = await sweepCoverageText([scope({ addressesProbed: 40, addressesNotReached: 100, aborted: true })]);
  assert.match(text, /100 address\(es\) had answered ARP and were waiting to be probed/);
  assert.match(text, /114 were asked and stayed silent/);
  assert.doesNotMatch(text, /214 were asked/);
  // Stopped, with the figure not recorded: the remainder cannot be split.
  const unknown = await sweepCoverageText([scope({ addressesProbed: 40, aborted: true })]);
  assert.doesNotMatch(unknown, /were asked and stayed silent/);
});

test('addresses whose probe failed are named, and counted neither as probed nor as silent', async () => {
  // The engine's `addresses_failed` / `failed_hosts`, on a subnet that finished.
  const text = await sweepCoverageText([scope({
    subnet: '10.0.9.0/24', addressesProbed: 250, addressesPlanned: 254, addressesNotReached: 4,
    addressesFailed: 4, finished: true, addressesNeverSwept: 0,
    failedHosts: [
      { ip: '10.0.9.3', error: 'OSError: socket table full' }, { ip: '10.0.9.7', error: 'x' },
      { ip: '10.0.9.11', error: 'x' },
    ],
  })]);
  assert.match(text, /SOME ADDRESSES COULD NOT BE PROBED/);
  assert.match(text, /10\.0\.9\.0\/24: 4 -- 10\.0\.9\.3, 10\.0\.9\.7, 10\.0\.9\.11 and 1 more \(OSError: socket table full\)/);
  assert.doesNotMatch(text, /STOPPED BEFORE IT FINISHED/);
  assert.doesNotMatch(await sweepCoverageText([scope()]), /COULD NOT BE PROBED/);
});

test('a stopped subnet with no reached figure prints not recorded, no ratio, and says why', async () => {
  // Archived right after HALT: the plan of 200 is held as planned, not probed.
  const text = await sweepCoverageText([scope({ subnet: '10.0.8.0/24', addressesProbed: null, addressesPlanned: 200, aborted: true })]);
  assert.match(text, /STOPPED BEFORE IT FINISHED/);
  assert.match(text, /10\.0\.8\.0\/24 QUICK 254 not recorded not recorded 0 n\/r/);
  assert.match(text, /probed before the stop was not recorded for 10\.0\.8\.0\/24/);
  assert.doesNotMatch(text, /\b200\b/);
  assert.doesNotMatch(text, /79%/);
});

test('a failed ARP read on a subnet probed in full is not called a fallback sample', async () => {
  const deep = await sweepCoverageText([scope({
    subnet: '10.0.9.0/24', scanMode: 'DEEP', addressesProbed: 254, arpReadError: 'arp -a timed out',
    discovery: 'full range (DEEP ignores the ARP pre-filter)',
  })]);
  assert.doesNotMatch(deep, /PRE-FILTER FAILED|fallback sample|describe the sample/);
  assert.match(deep, /ARP TABLE COULD NOT BE READ/);
  assert.match(deep, /whole range was probed directly/);

  // A stopped DEEP sweep with no probed figure still says the range was not sampled.
  const stopped = await sweepCoverageText([scope({
    subnet: '10.0.9.0/24', scanMode: 'DEEP', addressesProbed: null, aborted: true, arpReadError: 'x',
    discovery: 'full range (DEEP ignores the ARP pre-filter)',
  })]);
  assert.doesNotMatch(stopped, /fallback sample/);

  const quick = await sweepCoverageText([scope({ subnet: '10.0.9.0/24', addressesProbed: 2, arpReadError: 'arp -a timed out' })]);
  assert.match(quick, /PRE-FILTER FAILED/);
  assert.match(quick, /fallback sample/);
});

test('a DEEP sweep stopped after a failed ARP read is not said to have probed the whole range', async () => {
  // The `discovery` label is the plan. Read regardless of the figures, it put
  // "the whole range was probed directly" beside "THE SWEEP WAS STOPPED" and
  // "Probed 10 of 254".
  const text = await sweepCoverageText([scope({
    subnet: '10.0.9.0/24', scanMode: 'DEEP', addressesProbed: 10, addressesPlanned: 254,
    addressesNotReached: 244, aborted: true, arpReadError: 'arp -a timed out',
    discovery: 'full range (DEEP ignores the ARP pre-filter)',
  })]);
  assert.match(text, /STOPPED BEFORE IT FINISHED/);
  assert.match(text, /ARP TABLE COULD NOT BE READ/);
  assert.doesNotMatch(text, /whole range was probed directly/);
  assert.doesNotMatch(text, /fallback sample/);
  assert.match(text, /did not probe the whole range/);

  // Probed short of the range without a stop is not the whole range either.
  const short = await sweepCoverageText([scope({
    subnet: '10.0.9.0/24', scanMode: 'DEEP', addressesProbed: 10, arpReadError: 'arp -a timed out',
    discovery: 'full range (DEEP ignores the ARP pre-filter)',
  })]);
  assert.doesNotMatch(short, /whole range was probed directly/);
});

test('a sweep stopped before any subnet reported its scope is archived as stopped', () => {
  const inspections = {
    vulnByTarget: {}, webExposure: {}, smbFindings: null, tlsReport: null, vlanReport: null, vlanError: null,
    trace: { hops: [], analysis: [], target: null },
  };
  const base = { hosts: [], targetSubnet: '10.0.0.0/24', sessionId: 'S', sweepScopes: [], inspections };
  assert.equal(sweepReport({ ...base, aborted: true }).rawData.aborted, true);
  assert.equal('aborted' in sweepReport(base).rawData, false);
});

test('a sweep archive records its CVE data, and calls a host critical only on a headline CRITICAL', () => {
  const inspections = {
    vulnByTarget: {}, webExposure: {}, smbFindings: null, tlsReport: null, vlanReport: null, vlanError: null,
    trace: { hops: [], analysis: [], target: null },
  };
  const hosts = [
    // An OS-era guess: CRITICAL but SUSPECTED, so not a critical node.
    { ip: '10.0.0.5', open_ports: [{ port: 445, cves: [{ cve: 'CVE-2017-0144', severity: 'CRITICAL', inferred: true }] }] },
    // A banner match: CRITICAL and LIKELY.
    { ip: '10.0.0.6', open_ports: [{ port: 80, cves: [{ cve: 'CVE-2021-41773', severity: 'CRITICAL' }] }] },
  ];
  const r = sweepReport({
    hosts, targetSubnet: '10.0.0.0/24', sessionId: 'S', sweepScopes: [], inspections,
    cveData: { generated_at: '2026-11-01T00:00:00Z', entry_count: 4000, source: 'nvd', product_count: 9 },
  });
  assert.equal(r.summary.criticalNodes, 1);
  assert.deepEqual(r.rawData.cveData, {
    generated_at: '2026-11-01T00:00:00Z', source: 'nvd', origin: undefined, entry_count: 4000,
    age_days: null, stale: false, coverage_note: undefined,
  });
  assert.equal('cveData' in sweepReport({ hosts: [], targetSubnet: null, sessionId: null, sweepScopes: [], inspections }).rawData, false);
});

// ── Segmentation: the rule set's severity, not the engine's ─────────────────

test('a segmentation finding carries the rule set severity, or none', async () => {
  /*
    The context section printed `[${f.severity}]` from the engine, which sends
    rogue DHCP as HIGH. The rule set scores it 60, MEDIUM / SUSPECTED, and that
    is what PRIORITISED FINDINGS prints -- so one PDF said both. An engine label
    on a type the rule set does not score (inter-VLAN reachability, a probe
    that could not run) was printed as though it were a verdict.
  */
  const segmentation = {
    vlan_map: [{ subnet: '10.0.0.0/24', vlan_id: 0, vlan_id_basis: 'third octet', gateway: '10.0.0.1', gateway_alive: true }],
    findings: [
      { type: 'rogue_dhcp', severity: 'HIGH', inconclusive: false, message: '2 DHCP servers answered on this link',
        detail: { servers: ['10.0.0.1', '10.0.0.9'] } },
      { type: 'inter_vlan', severity: 'INFO', message: 'This host reached the assumed gateway of another subnet' },
      { type: 'rogue_dhcp', severity: 'INFO', inconclusive: true, message: 'Rogue DHCP check failed' },
    ],
  };
  const { lines } = await renderDocument([lan({ segmentation })]);
  const text = textOf(lines);
  assert.match(text, /\[MEDIUM \/ SUSPECTED\] 2 DHCP servers answered/);
  assert.ok(!text.includes('[HIGH]'), "the engine's HIGH is printed");
  assert.ok(!text.includes('[INFO]'), "the engine's label is printed for a type the rule set does not score");
  assert.ok(text.includes('This host reached the assumed gateway'), 'an unscored finding is still printed');
});

// ── A document says nothing about a kind of survey it does not contain ───────

/** The two figures under ACCESS POINTS and LAN NODES in the summary's tiles. */
function tileValues(lines) {
  const at = lines.findIndex(l => l.text === 'ACCESS POINTS');
  assert.ok(at >= 0, 'no ACCESS POINTS tile');
  // Head: ACCESS POINTS, LAN NODES, FINDINGS RAISED, CRITICAL + HIGH; then the body.
  return { aps: lines[at + 4].text, nodes: lines[at + 5].text };
}

test('a LAN-only document prints no wireless section and makes no wireless claim', async () => {
  /*
    The rogue-AP and WPS sections rendered unconditionally. A LAN sweep's PDF
    carried a green "NO ROGUE-AP INDICATORS ABOVE THE REPORTING THRESHOLD" and
    "WPS WAS NOT ASSESSED ... any of the 0 access point(s)" with advice to run a
    WPS scan, and its appendix described evil-twin scoring, position estimation
    and 802.11 adapter features for a survey that never happened.
  */
  const { lines } = await renderDocument([lan({ hosts: [{ ip: '10.0.0.5', open_ports: [] }] })]);
  const text = textOf(lines);
  for (const heading of ['ROGUE AP / EVIL TWIN ASSESSMENT', 'WPS EXPOSURE', 'POSITION QUALITY']) {
    assert.ok(!lines.some(l => l.text.includes(heading)), `${heading} is printed, or listed in the contents`);
  }
  for (const claim of [
    'NO ROGUE-AP INDICATORS', 'WPS WAS NOT ASSESSED', 'No access point in this export',
    'ROGUE AP / EVIL TWIN METHODOLOGY', 'POSITION ESTIMATION', 'SIGNAL MODEL AND UNCERTAINTY',
    '802.11', 'Wi-Fi observation is passive', 'not beaconing during the survey', 'survey coverage section',
    'BSS Load element',
  ]) {
    assert.ok(!text.includes(claim), `a LAN-only document says "${claim}"`);
  }
  // The tile for a kind of survey that is not in the document is not a count.
  assert.deepEqual(tileValues(lines), { aps: 'N/A', nodes: '1' });
});

// ── Networks and the devices that broadcast them (v2.0.8) ───────────────────

test('the headline and the coverage count networks from about so many devices', async () => {
  const device = { device_id: '00:11:22:33:44:55', device_networks: 2 };
  const aps = [
    { bssid: '00:11:22:33:44:55', ssid: 'Office', encryption: 'WPA2', ...device, device_index: 1, device_named_ssid: null,
      latitude: 13.7563, longitude: 100.5018, location_method: 'bayesian_grid', location_error_m: 30, location_pooled: true },
    { bssid: '00:11:22:33:44:56', ssid: '', encryption: 'WPA2', ...device, device_index: 2, device_named_ssid: 'Office',
      latitude: 13.7563, longitude: 100.5018, location_method: 'bayesian_grid', location_error_m: 30, location_pooled: true },
    { bssid: 'AA:00:00:00:00:09', ssid: 'Cafe', encryption: 'WPA2', device_id: 'AA:00:00:00:00:09', device_networks: 1, device_index: 1, device_named_ssid: null },
  ];
  const coverage = {
    distance_metres: 1200, duration_seconds: 900, point_count: 40, gap_count: 0, gap_threshold_seconds: 30,
    aps_2g: 2, aps_5g: 1, aps_6g: 0, computed_at: '2026-12-08 10:00:00',
  };
  const { lines } = await renderDocument([wifi(aps, { rawData: { accessPoints: aps, missionId: 'M-DEV', coverage } })]);
  const text = textOf(lines);
  assert.match(text, /ACCESS POINTS counts networks: 3 networks \(BSSIDs\) from about 2 devices/);
  assert.match(text, /Each network's findings are its own/);
  assert.match(text, /Networks recorded 3 networks \(BSSIDs\) from about 2 devices/);
  // The tile itself still counts networks, as it always did.
  assert.deepEqual(tileValues(lines), { aps: '3', nodes: 'N/A' });
  // The per-network table: the device under the address, a hidden one named by its sibling.
  assert.match(text, /1 of 2 networks on this device/);
  assert.match(text, /hidden network on the same device as Office/);
  assert.match(text, /placed with its device/);
  // The appendix names the method's version and the device rule.
  assert.match(text, /Position method version 2/);
  assert.match(text, /Networks and devices: Networks \(BSSIDs\) whose MAC addresses share the first 5 octets/);
});

test('an archive from before devices is counted in networks only', async () => {
  const { lines } = await renderDocument([wifi([
    { bssid: '00:11:22:33:44:55', ssid: 'Office', encryption: 'WPA2' },
    { bssid: '00:11:22:33:44:56', ssid: 'Office-5G', encryption: 'WPA2' },
  ])]);
  const text = textOf(lines);
  assert.match(text, /ACCESS POINTS counts networks: 2 networks \(BSSIDs\)\. /);
  assert.doesNotMatch(text, /from about \d+ device/);
  assert.doesNotMatch(text, /on this device/);
});

test('a Wi-Fi-only document makes no LAN claim', async () => {
  const { lines } = await renderDocument([wifi([{ bssid: 'AA:00:00:00:00:01', ssid: 'corp', encryption: 'WPA2' }])]);
  const text = textOf(lines);
  assert.ok(lines.some(l => l.text === 'ROGUE AP / EVIL TWIN ASSESSMENT'), 'the wireless sections are still printed');
  assert.ok(!text.includes('CVE DATA VINTAGE'), 'a survey with no host is told the vintage of its CVE matches');
  assert.ok(!text.includes('CVE findings are matched from service banners'), 'the appendix explains CVE matching');
  assert.ok(text.includes('BSS Load element'), 'the wireless limitations are still stated');
  assert.deepEqual(tileValues(lines), { aps: '1', nodes: 'N/A' });
});
