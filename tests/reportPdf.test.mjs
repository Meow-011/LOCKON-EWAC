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
  CONTENT_BOTTOM_GAP,
  HEADER_RULE_Y,
  assembleReportData,
  renderCoverPage,
  renderExecutiveSummary,
  renderSurveyCoverage,
  drawPdfMark,
  renderSweepCoverage,
  sameSweepArchive,
  sweepReport,
  renderFindings,
  renderReportBody,
  renderRetestDelta,
  groupFindings,
  positionCodes,
  POSITION_CODES,
  estimateLocation,
  expectedRssi,
  M_PER_DEG_LAT,
  LOCALIZATION_VERSION,
  savedByStamp,
  INVENTORY_LIMIT,
  renderMethodAppendix,
  assessmentScopeLines,
  SNMP_COMMUNITIES,
  renderPageFooter,
  renderTableOfContents,
  installThaiText,
  plainThai,
  THAI_FONT,
  WEB_PORTS,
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
 * `text` is what it stands for. `y` is the line's own baseline: a block drawn
 * in one call is laid out a line height apart, as jsPDF (and the Thai wrapper)
 * lays it out.
 *
 * `phase` says what was being drawn, set by whoever draws: the cover, the body,
 * or the running head and footer (`furniture`), which sit outside the text
 * column on purpose and which a check of the body leaves out.
 */
function record(doc) {
  const lines = [];
  lines.phase = 'body';
  const page = () => doc.internal.getCurrentPageInfo().pageNumber;
  const pageHeight = () => doc.internal.pageSize.getHeight();
  const original = doc.text.bind(doc);
  doc.text = (text, x, y, opts, ...rest) => {
    const pageWidth = doc.internal.pageSize.getWidth();
    const align = opts && typeof opts === 'object' ? opts.align : undefined;
    const { fontName: font, fontStyle: style } = doc.getFont();
    const leading = doc.getFontSize() * (opts?.lineHeightFactor ?? doc.getLineHeightFactor()) / doc.internal.scaleFactor;
    (Array.isArray(text) ? text : String(text).split('\n')).forEach((raw, i) => {
      const s = String(raw);
      const w = doc.getTextWidth(s);
      const left = align === 'center' ? x - w / 2 : align === 'right' ? x - w : x;
      lines.push({
        text: plainThai(s), raw: s, page: page(), y: y + i * leading, left, right: left + w, pageWidth,
        pageHeight: pageHeight(), size: doc.getFontSize(), font, style, phase: lines.phase,
      });
    });
    return original(text, x, y, opts, ...rest);
  };
  // Rectangles too -- table cells -- which is what `check:margins` measures.
  lines.rects = [];
  const rect = doc.rect.bind(doc);
  doc.rect = (x, y, w, h, ...rest) => {
    lines.rects.push({
      page: page(), right: x + w, pageWidth: doc.internal.pageSize.getWidth(),
      top: Math.min(y, y + h), bottom: Math.max(y, y + h), pageHeight: pageHeight(), phase: lines.phase,
    });
    return rect(x, y, w, h, ...rest);
  };
  // And ruled lines: a table's cell borders, a section's rule.
  lines.rules = [];
  const line = doc.line.bind(doc);
  doc.line = (x1, y1, x2, y2, ...rest) => {
    lines.rules.push({ page: page(), top: Math.min(y1, y2), bottom: Math.max(y1, y2), pageHeight: pageHeight(), phase: lines.phase });
    return line(x1, y1, x2, y2, ...rest);
  };
  return lines;
}

/**
 * Everything the body drew outside its page's text column, top or bottom: text
 * whose baseline is below the last body baseline (`CONTENT_BOTTOM_GAP` above
 * the foot of the page, 272 mm on A4), a table cell or rule that ends below it,
 * and anything that starts above the running head's rule.
 */
function outsideColumn(lines) {
  const EPS = 0.01;
  const out = (top, bottom, pageHeight) =>
    bottom > pageHeight - CONTENT_BOTTOM_GAP + EPS || top < HEADER_RULE_Y - EPS;
  const body = x => x.phase === 'body';
  const mm = n => n.toFixed(1);
  return [
    ...lines.filter(l => body(l) && l.text.trim() && out(l.y, l.y, l.pageHeight))
      .map(l => `page ${l.page}: "${l.text.slice(0, 40)}" at ${mm(l.y)} mm`),
    ...lines.rects.filter(r => body(r) && out(r.top, r.bottom, r.pageHeight))
      .map(r => `page ${r.page}: a cell from ${mm(r.top)} to ${mm(r.bottom)} mm`),
    ...lines.rules.filter(r => body(r) && out(r.top, r.bottom, r.pageHeight))
      .map(r => `page ${r.page}: a rule from ${mm(r.top)} to ${mm(r.bottom)} mm`),
  ];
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
  lines.phase = 'cover';
  await renderCoverPage({ doc, data, reportIdStr });
  lines.phase = 'body';
  doc.addPage();
  const tocPageNum = doc.internal.getNumberOfPages();
  const layout = createLayout(doc);
  renderReportBody(layout, data, { reportIdStr, surveyMap, baselineId: null });
  lines.phase = 'furniture';
  renderPageFooter(layout, data, { reportIdStr });
  lines.phase = 'body';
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

/** The rows of the TOP ACTIONS table, as [severity, issue, affected] triples of drawn text. */
function topActions(lines) {
  const at = lines.findIndex(l => l.text === 'TOP ACTIONS');
  if (at < 0) return null;
  const end = lines.findIndex((l, i) => i > at && (l.text.startsWith('FINDINGS lists') || l.text === 'WHAT THIS REPORT CANNOT TELL YOU'));
  return lines.slice(at + 1, end < 0 ? undefined : end).map(l => l.text);
}

// ── TOP ACTIONS: findings grouped by issue ───────────────────────────────────

/** Every category the rule set can raise, read from its source. */
function ruleSetCategories() {
  const src = readFileSync('src/lib/riskEngine.ts', 'utf8');
  return [...new Set([...src.matchAll(/category:\s*'([a-z_]+)'/g)].map(m => m[1]))].sort();
}

const highFinding = (category, over = {}) => ({
  subject_type: 'HOST', subject_id: '10.0.0.5', category, title: `${category} issue — 10.0.0.5`,
  severity: 'HIGH', risk_score: 80, confidence: 'CONFIRMED', remediation: `fix ${category}`,
  rationale: 'r', methodology: 'm', fingerprint: `HOST|10.0.0.5|${category}`, ...over,
});

test('every category the rule set raises becomes a group at HIGH', () => {
  /*
    The old KEY CRITICAL FINDINGS box was a fixed list of six categories, and
    service_config, snmp and segmentation were never in it: a LAN audit whose
    only serious issue was an unauthenticated Redis printed CRITICAL + HIGH = 1
    over an empty red box. A group is keyed on fields every finding carries,
    so a category is never dropped. Read from the rule set's own source, so a
    category added later is covered without anyone remembering to add it here.
  */
  const categories = ruleSetCategories();
  assert.ok(categories.includes('service_config') && categories.includes('snmp') && categories.includes('segmentation'),
    `the category scan found ${categories.join(', ')}`);
  for (const category of [...categories, 'future_rule']) {
    const groups = groupFindings([highFinding(category)]);
    assert.equal(groups.length, 1, `${category} produced ${groups.length} group(s)`);
    assert.equal(groups[0].severity, 'HIGH');
    assert.equal(groups[0].findings.length, 1);
    assert.equal(groups[0].issue, `${category} issue`, 'the subject is not part of the issue');
  }
});

test('a group is one issue: same rule outcome on many subjects, never two severities', () => {
  const a = highFinding('snmp', { subject_id: '10.0.0.5', fingerprint: 'a' });
  const b = highFinding('snmp', { subject_id: '10.0.0.6', fingerprint: 'b', title: 'snmp issue — 10.0.0.6' });
  const medium = highFinding('snmp', { subject_id: '10.0.0.7', fingerprint: 'c', severity: 'MEDIUM', risk_score: 50 });
  const groups = groupFindings([medium, a, b]);
  assert.deepEqual(groups.map(g => [g.severity, g.findings.length]), [['HIGH', 2], ['MEDIUM', 1]]);
  assert.deepEqual(groups[0].findings.map(f => f.subject_id), ['10.0.0.5', '10.0.0.6']);
});

test('banner CVE matches and OS-inferred ones keep their confidence apart in a group', () => {
  // The SUSPECTED ones are inferred from the Windows version, not a banner match.
  const cve = (confidence, n) => highFinding('service_cve', { severity: 'CRITICAL', risk_score: 95, confidence, fingerprint: `cve|${n}`, subject_id: `10.0.0.${n}` });
  const [group] = groupFindings([cve('LIKELY', 1), cve('SUSPECTED', 2), cve('SUSPECTED', 3)]);
  assert.equal(group.confidence.LIKELY, 1);
  assert.equal(group.confidence.SUSPECTED, 2);
});

// From the review of v2.1.2 (deliverables L1, item 10). TOP ACTIONS and
// FINDINGS ranked a severity's issues by top score, count and then name, so the
// CRITICAL rows ran: a LIKELY CVE match, two SUSPECTED CVE guesses, and only then
// the proven Redis and .env findings, because "C" sorts before "R" and "S".

test('within a severity the surest issue comes first, then score, count and name as before', () => {
  const issue = (title, confidence, over = {}) => highFinding('service_config', {
    severity: 'CRITICAL', risk_score: 95, confidence, title: `${title} — 192.0.2.41`,
    remediation: `fix: ${title}`, fingerprint: `HOST|192.0.2.41|${title}`, ...over,
  });
  const groups = groupFindings([
    issue('CVE-2011-2523 on port 21', 'SUSPECTED', { category: 'service_cve' }),
    issue('CVE-2017-0144 on port 445', 'SUSPECTED', { category: 'service_cve', risk_score: 98 }),
    issue('2 known CVEs on port 80', 'LIKELY', { category: 'service_cve' }),
    issue('Secret-bearing file served (.env)', 'CONFIRMED', { category: 'web_exposure', risk_score: 90 }),
    issue('Redis accepts unauthenticated commands', 'CONFIRMED'),
    issue('Telnet service reachable', 'CONFIRMED', { severity: 'HIGH', risk_score: 85 }),
  ]);
  assert.deepEqual(groups.map(g => g.issue), [
    'Redis accepts unauthenticated commands', // CONFIRMED, 95
    'Secret-bearing file served (.env)', // CONFIRMED, 90
    '2 known CVEs on port 80', // LIKELY
    'CVE-2017-0144 on port 445', // SUSPECTED, 98
    'CVE-2011-2523 on port 21', // SUSPECTED, 95
    'Telnet service reachable', // HIGH, after every CRITICAL however sure
  ]);
});

test('a group ranks by its surest finding, and a finding with no confidence ranks as observed', () => {
  const cve = (n, confidence, remediation) => highFinding('service_cve', {
    severity: 'CRITICAL', risk_score: 95, confidence, subject_id: `192.0.2.${n}`,
    title: `CVE match — 192.0.2.${n}`, remediation, fingerprint: `cve|${n}`,
  });
  // Three guesses, a banner match beside a guess, and one with no confidence
  // (the findings table stores CONFIRMED for it, and the headline counts it).
  const guesses = [3, 4, 5].map(n => cve(n, 'SUSPECTED', 'Patch Windows.'));
  const mixed = [cve(1, 'LIKELY', 'Update the web server.'), cve(2, 'SUSPECTED', 'Update the web server.')];
  const unstated = cve(6, undefined, 'Remove the file.');
  const groups = groupFindings([...guesses, ...mixed, unstated]);
  assert.deepEqual(groups.map(g => g.remediation), ['Remove the file.', 'Update the web server.', 'Patch Windows.']);
});

test('TOP ACTIONS lists a proven issue before a CVE match and a CVE match before a guess', async () => {
  const { lines } = await summaryOf([lan({
    hosts: [
      { ip: '192.0.2.20', open_ports: [{ port: 80, service: 'http', banner: 'Apache/2.4.49',
        cves: [{ cve: 'CVE-2021-41773', severity: 'CRITICAL' }, { cve: 'CVE-2021-42013', severity: 'CRITICAL' }] }] },
      { ip: '192.0.2.30', open_ports: [{ port: 445, service: 'microsoft-ds',
        cves: [{ cve: 'CVE-2017-0144', severity: 'CRITICAL', inferred: true, inferred_from: 'Windows 7' }] }] },
    ],
    serviceObservations: [{ target: '192.0.2.41', findings: [{ code: 'redis_no_auth', port: 6379 }] }],
  })]);
  const rows = topActions(lines)?.join(' ') ?? '';
  const at = ['Redis accepts unauthenticated commands', '2 known CVEs on port 80', 'CVE-2017-0144 on port 445'].map(s => rows.indexOf(s));
  assert.ok(at.every(i => i >= 0), `TOP ACTIONS held: ${rows}`);
  assert.deepEqual([...at].sort((a, b) => a - b), at, `TOP ACTIONS held: ${rows}`);
});

test('rogue-AP verdicts are separate issues, and SUSPECTED is never an accusation', async () => {
  const twin = (n, verdict, score) => ({
    bssid: `AA:00:00:00:00:0${n}`, ssid: 'corp', encryption: 'WPA2', rogue_verdict: verdict, rogue_score: score,
    rogue_indicators: [{ code: 'ENC_MISMATCH', weight: 30, detail: 'Advertises WPA2 while the others advertise WPA3.' }],
  });
  const { lines } = await renderDocument([wifi([twin(1, 'LIKELY', 60), twin(2, 'SUSPECTED', 40), twin(3, 'CLEAR', 0)])]);
  const rows = topActions(lines)?.join(' ');
  assert.ok(rows, 'no TOP ACTIONS');
  assert.match(rows, /HIGH Possible rogue access point \(LIKELY\) 1 network/);
  assert.match(rows, /MEDIUM Possible rogue access point \(SUSPECTED\) 1 network/);
  assert.doesNotMatch(rows, /\(SUSPECTED\).*SUSPECTED/, 'the verdict is said twice');
  const text = textOf(lines);
  assert.match(text, /It is not an accusation/);
  // The indicator, with its weight, on the row, and no doubled full stop.
  assert.match(text, /ENC_MISMATCH \(30\): Advertises WPA2 while the others advertise WPA3/);
  assert.doesNotMatch(text, /WPA3\.;/);
});

test('an audit whose only serious issue is an unauthenticated Redis fills TOP ACTIONS', async () => {
  const { data, lines } = await summaryOf([lan({
    serviceObservations: [{ target: '10.0.0.5', findings: [{ code: 'redis_no_auth', port: 6379 }] }],
  })]);
  assert.equal(data.overall.significant, 1);
  const rows = topActions(lines);
  assert.ok(rows, 'no TOP ACTIONS table was drawn');
  assert.ok(rows.includes('1 host'), `TOP ACTIONS held: ${JSON.stringify(rows)}`);
  assert.ok(rows.some(t => /Redis/i.test(t)), `TOP ACTIONS held: ${JSON.stringify(rows)}`);
});

test('no line of the executive summary runs past the right margin', async () => {
  // Measured in the font each line was drawn in.
  const wpsAp = { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'OFFICE', encryption: 'WPA2', wps_enabled: true, wps_locked: false, wps_scanned_at: '2026-12-08 10:00:00' };
  const { lines } = await summaryOf([wifi([wpsAp])]);
  assert.ok(topActions(lines)?.some(t => /WPS/.test(t)), 'the WPS issue is not in TOP ACTIONS');
  assert.deepEqual(overrun(lines).map(l => `${l.text} -> ${l.right.toFixed(1)} mm`), []);
});

test('LOW and INFO are counted by issue, not listed network by network', async () => {
  const owe = n => ({ bssid: `AA:00:00:00:01:0${n}`, ssid: `cafe-${n}`, encryption: 'OWE' });
  const { lines } = await renderDocument([wifi([owe(1), owe(2), owe(3)])]);
  const text = textOf(lines);
  assert.match(text, /LOWER SEVERITY \(COUNTED, NOT LISTED\)/);
  assert.match(text, /3 networks/);
  // v2.1.3: the CSV names each one with its network or host, and no more. The
  // sentence said it also held each one's reason and remedy, which it does not.
  assert.match(text, /The archive's CSV export lists each of these with its network or host \(FINDINGS column\)\. The reason and remedy for each are shown on screen\./);
  assert.doesNotMatch(text, /reason and remedy in the archive's CSV/);
  // Listed once each in the small survey's inventory, not again under FINDINGS.
  const findings = lines.find(l => l.text === 'FINDINGS' && l.size > 12).page;
  const inventory = lines.find(l => l.text.startsWith('NETWORKS: ')).page;
  assert.ok(!lines.some(l => l.text === 'AA:00:00:00:01:01' && l.page >= findings && l.page < inventory),
    'a LOW finding was listed row by row under FINDINGS');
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
    which is what this holds: the FINDINGS rows (rogue AP and WPS) and the
    NETWORKS inventory each print the SSID in Sarabun, and no cell runs past
    the margin.
  */
  const ssid = 'ผู้ใช้ที่นี่_5G';
  const rogue = { rogue_verdict: 'LIKELY', rogue_indicators: [{ code: 'ENC_MISMATCH', weight: 40, detail: 'd' }], rogue_score: 60 };
  const wps = { wps_enabled: true, wps_locked: false, wps_scanned_at: '2026-12-08 10:00:00' };
  const { lines } = await renderDocument([wifi([
    { bssid: 'AA:BB:CC:DD:EE:01', ssid, encryption: 'WPA2', latitude: 13.75, longitude: 100.5, location_error_m: 30, ...rogue, ...wps },
  ])]);
  const cells = lines.filter(l => l.text === ssid);
  const tablePages = [];
  for (const heading of ['FINDINGS', 'NETWORKS: FIELD SCAN']) {
    const page = lines.find(l => l.text === heading && l.size > 12)?.page;
    assert.ok(cells.some(l => l.page === page), `${heading}: the SSID is not printed whole in a cell`);
    tablePages.push(page);
  }
  assert.ok(cells.length >= 3, `the SSID is printed whole in ${cells.length} place(s)`);
  assert.deepEqual(cells.filter(l => l.font !== THAI_FONT).map(l => `page ${l.page}: ${l.font}`), []);
  assert.deepEqual(overrun(lines).map(l => `page ${l.page}: ${l.text.slice(0, 40)} -> ${l.right.toFixed(1)} mm`), []);
  assert.deepEqual(lines.rects.filter(r => tablePages.includes(r.page) && r.right > r.pageWidth - MARGIN + SLACK).map(r => r.right.toFixed(1)), []);
});

test('an accented Latin or Vietnamese SSID prints as typed, in Sarabun, inside the column', async () => {
  /*
    `ascii()` printed every accented letter as "?" -- "Café_5G" was "Caf?_5G"
    and a Vietnamese SSID was mostly question marks -- because the built-in
    fonts cannot draw Latin Extended or Vietnamese. Sarabun can, so a line
    with any of them is drawn in it, by the same rule as Thai.
  */
  const ssids = ['Café_Müller_5G', 'Quán Phở Đà Nẵng', 'Łódź-Gość'];
  const { lines } = await renderDocument([wifi(ssids.map((ssid, i) => (
    { bssid: `AA:BB:CC:DD:EE:0${i + 1}`, ssid, encryption: 'OPEN', latitude: 13.75, longitude: 100.5 + i / 1000, location_error_m: 30 }
  )), { targetName: 'Zürich Büro' })]);
  for (const ssid of ssids) {
    const cells = lines.filter(l => l.text === ssid);
    assert.ok(cells.length >= 1, `${ssid} is not printed whole anywhere`);
    assert.deepEqual(cells.filter(l => l.font !== THAI_FONT).map(l => `page ${l.page}: ${l.font}`), [], `${ssid} drawn in a font without its letters`);
  }
  // The cover prints the name in capitals, which keep their accents.
  assert.ok(lines.some(l => l.page === 1 && l.text.includes('ZÜRICH BÜRO') && l.font === THAI_FONT), 'the accented target name is not on the cover');
  assert.ok(!lines.some(l => /Caf\?|Z\?rich|\?\?ng/.test(l.text)), 'an accented letter still prints as "?"');
  const bad = lines.filter(l => l.font !== THAI_FONT && !encodable(l.text)).map(l => `page ${l.page}: ${l.text}`);
  assert.deepEqual(bad, [], 'text the built-in font cannot encode was drawn in it');
  assert.deepEqual(overrun(lines).map(l => `page ${l.page}: ${l.text.slice(0, 40)} -> ${l.right.toFixed(1)} mm`), []);
});

test('names that differ only in an emoji print differently, and other scripts print as code points inside the column', async () => {
  /*
    Every character no font in the document draws was "?", one per UTF-16
    unit: the two networks below were both "??Home" in the report, and a
    Chinese name was a row of question marks. They print as code points now.
  */
  const ssids = ['\u{1F337}Home', '\u{1F33B}Home', '\u4E2D\u56FD\u79FB\u52A8-5G'];
  const { lines } = await renderDocument([wifi(ssids.map((ssid, i) => (
    { bssid: `AA:BB:CC:DD:EE:1${i + 1}`, ssid, encryption: 'OPEN', latitude: 13.75, longitude: 100.5 + i / 1000, location_error_m: 30 }
  )))]);
  assert.ok(lines.some(l => l.text === '<U+1F337>Home'), 'the tulip network is not printed whole');
  assert.ok(lines.some(l => l.text === '<U+1F33B>Home'), 'the sunflower network is not printed whole');
  assert.ok(lines.some(l => l.text.startsWith('<U+4E2D>')), 'the Chinese name is not printed as code points');
  assert.ok(!lines.some(l => /\?\?Home|\?\?\?\?-5G/.test(l.text)), 'a name still prints as question marks');
  const bad = lines.filter(l => l.font !== THAI_FONT && !encodable(l.text)).map(l => `page ${l.page}: ${l.text}`);
  assert.deepEqual(bad, [], 'text the built-in font cannot encode was drawn in it');
  assert.deepEqual(overrun(lines).map(l => `page ${l.page}: ${l.text.slice(0, 40)} -> ${l.right.toFixed(1)} mm`), []);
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

test('a position\'s caveats are codes beside it, explained once, with no per-network prose', async () => {
  /*
    The estimator's notes were printed in full under a heading per access
    point: 494 headings and about 45 pages on a 545-network survey, nearly all
    the same four sentences. Each caveat is now a code on the row it qualifies,
    and the legend under POSITIONS says what it means. "A lower bound on its
    distance" and "treat the position as approximate" are still told apart:
    E and A. The sentences themselves are in the CSV (POSITION_NOTES).
  */
  const lowerBound = 'The likelihood peak still sits on the edge of the search area; the transmitter is probably well outside the surveyed region and this position is a lower bound on its distance.';
  const approx = 'Solver stopped after 50 iterations without meeting the convergence tolerance; treat the position as approximate.';
  const edge = { bssid: 'AA:BB:CC:DD:EE:01', ssid: 'EDGE', encryption: 'WPA2', latitude: 13.75, longitude: 100.5,
    location_error_m: 60, geometry_ambiguous: 0, location_notes: JSON.stringify([lowerBound]) };
  const loose = { bssid: 'AA:BB:CC:DD:EE:02', ssid: 'LOOSE', encryption: 'WPA2', latitude: 13.751, longitude: 100.501,
    location_error_m: 40, geometry_ambiguous: 0, location_notes: [approx] };
  assert.deepEqual(positionCodes(edge), ['E']);
  assert.deepEqual(positionCodes(loose), ['A']);

  const { lines } = await renderDocument([wifi([edge, loose])]);
  const text = textOf(lines);
  assert.doesNotMatch(text, /NOTES RECORDED BY THE ESTIMATOR/);
  assert.ok(!text.includes('lower bound on its distance'), 'the note is printed as prose');
  // The legend: each code that occurs, its label and its count.
  for (const label of ['Lower bound', 'Approximate']) {
    const at = lines.findIndex(l => l.text === label);
    assert.ok(at >= 0, `POSITIONS has no ${label} row`);
    assert.equal(lines[at + 1].text, '1', `${label} is not counted`);
  }
  assert.ok(!lines.some(l => l.text === 'Mirror-ambiguous'), 'a code that does not occur is in the legend');
  assert.match(text, /POSITION_CODES and POSITION_NOTES/);
  // And on each network's row in the inventory.
  const inventory = lines.find(l => l.text === 'NETWORKS: FIELD SCAN').page;
  for (const code of ['E', 'A']) assert.ok(lines.some(l => l.page >= inventory && l.text === code), `no ${code} in the inventory`);
});

test('every position code has a label and a meaning, and an unknown note is coded N, not dropped', () => {
  assert.deepEqual(POSITION_CODES.map(c => c.code), ['M', 'S', 'R', 'F', 'G', 'D', 'E', 'A', 'N', 'U']);
  for (const c of POSITION_CODES) assert.ok(c.label && c.meaning.length > 30, c.code);
  const fix = { latitude: 13.75, longitude: 100.5, location_error_m: 30 };
  assert.deepEqual(positionCodes({ ...fix, location_notes: ['Something this build never wrote.'] }), ['N']);
  // The method's own description qualifies nothing.
  assert.deepEqual(positionCodes({ ...fix, location_notes: ['Maximum-likelihood fit over a log-distance path loss model.'] }), []);
  assert.deepEqual(positionCodes({ latitude: 0, longitude: 0 }), ['U']);
  assert.deepEqual(positionCodes({ ...fix, geometry_ambiguous: 1, location_mirror_lat: 13.7507, location_mirror_lon: 100.5004 }), ['M']);
});

test('heard too far apart is F, not R; heard from only two places is S', () => {
  // v2.1.0: both have no position, for different reasons, and two places
  // however far apart are too few to locate from.
  const at = { latitude: 19.8421, longitude: -141.2367 };
  const apart = { ...at, location_resolved: false, location_moving: true, location_apart: true, location_error_m: null,
    location_notes: ['Heard at places too far apart for one fixed transmitter: two groups of places 1712 m apart at the nearest.'] };
  const tether = { ...at, location_resolved: false, location_moving: true, location_error_m: null,
    location_notes: ['Moves with the rig: heard at -60 dBm or stronger from places 1389 m apart (40 strong points).'] };
  const two = { ...at, location_resolved: false, location_error_m: 31.4,
    location_notes: ['Heard from only two places, 30.0 m apart: too few to locate this transmitter.'] };
  assert.deepEqual(positionCodes(apart), ['F']);
  assert.deepEqual(positionCodes(tether), ['R']);
  assert.deepEqual(positionCodes(two), ['S']);
  // v2.1.1: F says the readings do not fit one fixed transmitter and lists what
  // would explain them, a loud fixed one among them; it no longer says which.
  const f = POSITION_CODES.find(c => c.code === 'F');
  assert.match(f.meaning, /the readings do not fit one fixed transmitter: a radio carried between the places, two radios with this address, or a long-range or elevated access point/);
  assert.doesNotMatch(f.meaning, /more than one radio/);
  // And S says where the coordinate of one heard from only two places is.
  assert.match(POSITION_CODES.find(c => c.code === 'S').meaning, /or the middle of the two places/);
  // The note the estimator writes now is coded F, as v2.1.0's (above) still is, and nothing else.
  // 6 km apart: since v2.1.3 the bound makes room for a 9 dBi antenna, and
  // about -62 dBm at places 3 km apart fits one access point between them.
  const lonAt = m => at.longitude + m / (M_PER_DEG_LAT * Math.cos(at.latitude * Math.PI / 180));
  const history = [[0, -62], [8, -61], [16, -63], [6000, -62], [6008, -63], [6016, -61]]
    .map(([m, rssi]) => ({ lat: at.latitude, lon: lonAt(m), rssi, frequency: 2437 }));
  const est = estimateLocation(history, 'bayesian_grid');
  assert.equal(est.apart, true);
  assert.deepEqual(positionCodes({ ...apart, location_notes: est.notes }), ['F']);
});

// The v2.1.3 review's idea 1 (v2.1.4): a network heard strongly at two groups
// of places whose readings each point to a transmitter of their own keeps its
// position, said to be in doubt the way a mirror-ambiguous one is.

test('heard at two groups of places is G: placed, in doubt, from the flag or the note an archive keeps', async () => {
  const at = { latitude: 19.8421, longitude: -141.2367 };
  const note = 'Heard at two groups of places 560 m apart, at -48 dBm and -51 dBm at best, and the readings of each fall off towards a transmitter of its own, the two about 499 m apart: one position fits both groups far worse than one each. One fixed access point of up to 1 W could still be heard at both, so it is placed, but the position and its radius may be neither radio\'s: two radios with this address, or one carried between the places, would explain the readings.';
  const flagged = { bssid: '00:00:5E:00:53:91', ssid: 'TWO-A', encryption: 'WPA2', ...at, location_method: 'bayesian_grid', location_error_m: 180, location_two_groups: true, location_notes: [note] };
  // An archive whose record lost the flag still has the note.
  const noted = { bssid: '00:00:5E:00:53:92', ssid: 'TWO-B', encryption: 'WPA2', ...at, location_method: 'bayesian_grid', location_error_m: 150, location_notes: JSON.stringify([note]) };
  const plain = { bssid: '00:00:5E:00:53:93', ssid: 'ONE', encryption: 'WPA2', ...at, location_method: 'bayesian_grid', location_error_m: 30 };
  assert.deepEqual(positionCodes(flagged), ['G']);
  assert.deepEqual(positionCodes(noted), ['G']);
  assert.deepEqual(positionCodes(plain), []);
  // The note is G and nothing else: not F, whose note also begins "Heard at".
  assert.deepEqual(positionCodes({ ...plain, location_notes: [note] }), ['G']);
  // A network with no position is never G, whatever it carries.
  assert.deepEqual(positionCodes({ ...flagged, location_resolved: false, location_moving: true, location_apart: true }), ['F']);
  const g = POSITION_CODES.find(c => c.code === 'G');
  assert.equal(g.label, 'Two groups');
  assert.match(g.meaning, /so it is placed, but the position and radius may be neither radio's: two radios with this address, or one carried between the places/);

  const { lines } = await renderDocument([wifi([flagged, noted, plain])]);
  const text = textOf(lines);
  // The legend counts it; it is not well constrained.
  const legend = lines.findIndex(l => l.text === 'Two groups');
  assert.ok(legend >= 0, 'POSITIONS has no Two groups row');
  assert.equal(lines[legend + 1].text, '2');
  const well = lines.findIndex(l => l.text === 'Well constrained');
  assert.equal(lines[well + 1].text, '1', 'a network that may be two radios was counted well constrained');
  assert.ok(!text.includes('one position fits both groups far worse'), 'the note is printed as prose');
  // And on each network's row in the inventory.
  const inventory = lines.find(l => l.text === 'NETWORKS: FIELD SCAN').page;
  assert.equal(lines.filter(l => l.page >= inventory && l.text === 'G').length, 2);
});

test('a clean fix carries no caveat code, from either solver that states a radius', () => {
  /*
    Trilateration's own description ("Least-squares fit of modelled ranges;
    converged.") was missing from the notes that qualify nothing, so every fix
    it converged on was coded N in the report. The notes come from the real
    estimator here, so a change to their wording fails this rather than the
    reader. The weighted centroid stays N: its note says not to read the
    position as the transmitter's.
  */
  const lat0 = 0.5;
  const lon0 = -30.5;
  const mLon = M_PER_DEG_LAT * Math.cos(lat0 * Math.PI / 180);
  const ap = { east: 60, north: 30 };
  const route = [];
  for (let east = 0; east <= 120; east += 6) route.push([east, 0]);
  for (let north = 6; north <= 90; north += 6) route.push([120, north]);
  const history = route.map(([east, north]) => ({
    lat: lat0 + north / M_PER_DEG_LAT,
    lon: lon0 + east / mLon,
    rssi: Math.round(expectedRssi(Math.max(1, Math.hypot(east - ap.east, north - ap.north)), 2437)),
    frequency: 2437,
  }));
  for (const method of ['bayesian_grid', 'trilateration']) {
    const estimate = estimateLocation(history, method);
    const record = {
      latitude: estimate.lat, longitude: estimate.lon,
      location_error_m: estimate.errorRadiusM, location_notes: estimate.notes,
    };
    assert.deepEqual(positionCodes(record), [], `${method}: ${JSON.stringify(estimate.notes)}`);
  }
});

test('an unresolved position is stated as unresolved, not counted well constrained', async () => {
  /*
    `isMirrorAmbiguous` is false for `location_resolved === false`, and "well
    constrained" was positioned minus ambiguous. So a parked survey's access
    point -- whose coordinate is where the operator stood -- was counted as one
    whose route geometry "was good enough to determine which side of it the
    radio sits on". It is code S now, and counted as such.
  */
  const parked = {
    bssid: 'AA:BB:CC:00:00:01', ssid: 'OFFICE', encryption: 'WPA2', latitude: 13.75, longitude: 100.5,
    location_method: 'bayesian_grid', location_error_m: 80, location_confidence: 20,
    geometry_ambiguous: 1, location_resolved: false,
  };
  assert.deepEqual(positionCodes(parked), ['S']);
  const { doc, lines } = await renderDocument([wifi([parked])]);
  const text = textOf(lines);

  const at = lines.findIndex(l => l.text === 'Well constrained');
  assert.ok(at >= 0, 'no Well constrained row');
  assert.equal(lines[at + 1].text, '0', 'the unresolved position was counted well constrained');
  const s = lines.findIndex(l => l.text === 'Too little travel');
  assert.ok(s >= 0, 'POSITIONS has no row for it');
  assert.equal(lines[s + 1].text, '1');
  assert.ok(!text.includes('NO MIRROR-AMBIGUOUS POSITION'), 'a box says every coordinate is a single candidate');
  assert.match(text, /not passed closely enough to place \(S\)/, 'the summary does not say so');
  // No page of the document is landscape any more.
  for (let p = 1; p <= doc.internal.getNumberOfPages(); p++) {
    const box = doc.internal.getPageInfo(p).pageContext.mediaBox;
    assert.ok(box.topRightX - box.bottomLeftX < box.topRightY - box.bottomLeftY, `page ${p} is landscape`);
  }
  assert.deepEqual(overrun(lines), []);
});

// ── Positions in the FINDINGS rows ──────────────────────────────────────────

test('a FINDINGS row prints a position with its radius and codes, and never 0, 0', async () => {
  /*
    The old rogue-AP and WPS tables printed `formatCoord` alone: no 95%
    radius, no ambiguity flag, and not range-checked as a pair, so an absent
    column (0, 0) printed "0.00000, 0.00000".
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
  const findings = lines.find(l => l.text === 'FINDINGS' && l.size > 12).page;
  const inventory = lines.find(l => l.text === 'NETWORKS: FIELD SCAN').page;
  const onFindings = lines.filter(l => l.page >= findings && l.page < inventory).map(l => l.text);
  assert.ok(onFindings.filter(t => t === 'no position').length >= 2, 'the 0, 0 rows do not say no position');
  assert.ok(onFindings.filter(t => t.includes('13.75000, 100.50000 +/-85 m')).length >= 2, 'no radius beside the coordinate');
  assert.ok(onFindings.filter(t => t === 'M').length >= 2, 'the ambiguous rows are not coded M');
  assert.ok(onFindings.filter(t => t === 'U').length >= 2, 'the rows with no position are not coded U');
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

  // The summary's table of archives: each archive's own stamp, same clock.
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

test('a figure on the grid because the installed archive would not load says so under it', () => {
  // Review of v2.1.3, retest-report LOW 1: it said no archive could be read.
  const doc = new jsPDF();
  const lines = record(doc);
  doc.addImage = () => doc;
  const layout = createLayout(doc);
  const surveyMap = {
    ...NO_FIGURE, reason: undefined, image: 'data:image/jpeg;base64,AAAA', width: 1600, height: 1100,
    plotted: 1, counts: { HIGH: 1 }, shapes: { diamond: 0, triangle: 0, square: 0, circle: 1 },
    basemap: 'offline-grid', basemapArchiveFailed: true,
  };
  renderSurveyCoverage(layout, { coverageSections: [] }, { surveyMap });

  const text = textOf(lines);
  assert.match(text, /BASEMAP UNAVAILABLE - THIS IS A GRID, NOT CARTOGRAPHY/);
  assert.match(text, /the offline basemap archive installed on this machine was read but would not load, so the backdrop is the offline grid/);
  assert.doesNotMatch(text, /no offline basemap archive could be read/);
  assert.deepEqual(overrun(lines), []);
});

test('a figure whose online map had not finished loading says it may be incomplete, under it', () => {
  // Review of v2.1.4, retest-report LOW 2.
  const doc = new jsPDF();
  const lines = record(doc);
  doc.addImage = () => doc;
  const layout = createLayout(doc);
  const surveyMap = {
    ...NO_FIGURE, reason: undefined, image: 'data:image/jpeg;base64,AAAA', width: 1600, height: 1100,
    plotted: 1, counts: { HIGH: 1 }, shapes: { diamond: 0, triangle: 0, square: 0, circle: 1 },
    basemap: 'cartography', basemapIncomplete: { missing: 1, total: 12 },
  };
  renderSurveyCoverage(layout, { coverageSections: [] }, { surveyMap });

  const text = textOf(lines);
  assert.match(text, /BASEMAP MAY BE INCOMPLETE/);
  assert.match(text, /1 of the 12 map tiles asked for here had not arrived/);
  assert.doesNotMatch(text, /THIS IS A GRID/);
  assert.deepEqual(overrun(lines), []);
});

test('an export with nothing to draw prints no survey-map notice', async () => {
  const { lines } = await renderDocument([lan({ hosts: [] })]);
  assert.ok(!lines.some(l => l.text === 'SURVEY MAP'));
  assert.doesNotMatch(textOf(lines), /COULD NOT BE PRODUCED/);
});

test('an imported archive is labelled imported in the summary\'s Source column', async () => {
  // The tag read `simulated` alone and called an imported file field data.
  const { lines } = await summaryOf([
    wifi([], { targetName: 'FROM A FILE', origin: 'IMPORTED' }),
    wifi([], { targetName: 'DRIVEN TODAY' }),
  ]);
  const text = lines.map(l => l.text);
  assert.ok(text.includes('IMPORTED FILE'), JSON.stringify(text));
  assert.ok(text.includes('live hardware'));
  assert.ok(!text.includes('TARGETS IN SCOPE'), 'the archives are listed twice');
  assert.deepEqual(overrun(lines), []);
});

test("each archive's network inventory labels its rows from that archive's own findings", async () => {
  // The label came from the worst sighting in any archive: an access point
  // OPEN before and WPA2 after printed CRITICAL in the after row.
  const bssid = 'AA:00:00:00:00:01';
  const { lines } = await renderDocument([
    wifi([{ bssid, ssid: 'guest', encryption: 'OPEN' }], { targetName: 'BEFORE' }),
    wifi([{ bssid, ssid: 'guest', encryption: 'WPA2PSK' }], { targetName: 'AFTER' }),
  ]);
  const pageOf = name => lines.find(l => l.text === `NETWORKS: ${name}`).page;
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
  assert.match(text, /1 network\(s\) advertise WPS/);
  assert.match(text, /Of the 1 network\(s\) in this report, 1 had their beacons read for WPS\./);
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

test('an archive with nothing in it prints a sentence, not a table with only its header row', async () => {
  /*
    Review of v2.1.3, retest-report LOW 5: a sweep saved after STOP with no
    host printed a HOSTS page holding the column headings and nothing else.
    Addresses from RFC 5737; the station is made up.
  */
  const onPageOf = (lines, heading) => {
    const page = lines.find(l => l.text === heading)?.page;
    assert.ok(page, `no "${heading}" page`);
    return lines.filter(l => l.page === page).map(l => l.text);
  };

  const sweep = await renderDocument([lan({ subnet: '192.0.2.0/24' }, { targetName: 'STOPPED SWEEP' })]);
  const hosts = onPageOf(sweep.lines, 'HOSTS: STOPPED SWEEP');
  assert.ok(hosts.includes('No host answered in this sweep (see SUBNET SWEEP COVERAGE).'), JSON.stringify(hosts));
  assert.ok(!hosts.includes('IP Address'), 'the empty table is still drawn');
  assert.ok(sweep.lines.some(l => l.text === 'SUBNET SWEEP COVERAGE'), 'the sentence points at a section that is not there');

  // What a passive capture heard still follows, on the same page.
  const heard = await renderDocument([lan({
    subnet: '192.0.2.0/24',
    passiveCapture: {
      startedAt: Date.UTC(2026, 11, 8, 9, 0, 0), interface: 'Wi-Fi', dropped: 0,
      hosts: [{ ip: '192.0.2.77', mac: '00:00:5e:00:53:77', hostname: 'printer', source: 'MDNS', timestamp: '2026-12-08T09:02:00Z' }],
    },
  }, { targetName: 'QUIET LAN' })]);
  const quiet = onPageOf(heard.lines, 'HOSTS: QUIET LAN');
  assert.ok(quiet.includes('No host answered in this sweep (see SUBNET SWEEP COVERAGE).'));
  assert.ok(quiet.includes('HEARD PASSIVELY, NOT PROBED'), JSON.stringify(quiet));
  assert.ok(quiet.includes('00:00:5E:00:53:77'));
  const at = text => heard.lines.find(l => l.text === text);
  assert.ok(at('HEARD PASSIVELY, NOT PROBED').y > at('No host answered in this sweep (see SUBNET SWEEP COVERAGE).').y,
    'the passive section is not below the sentence');

  // A survey that heard nothing, likewise, and no line about position codes it does not have.
  const survey = await renderDocument([wifi([], { targetName: 'QUIET ROAD' })]);
  const networks = onPageOf(survey.lines, 'NETWORKS: QUIET ROAD');
  assert.ok(networks.includes('No network was heard in this survey.'), JSON.stringify(networks));
  assert.ok(!networks.includes('BSSID'));
  assert.doesNotMatch(networks.join(' '), /Pos\. codes are explained/);
  for (const doc of [sweep, heard, survey]) assert.deepEqual(overrun(doc.lines), []);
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
  // Its one host had 21 open and not 445: no SMB session setup to describe.
  assert.match(text, /the DEEP sweep found no host with port 445 open, so began no SMB session setup/);
  assert.match(text, /tried no password and no SNMP community string, and asked UDP 161 with one SNMPv3 discovery request/);
  assert.match(text, /No other authentication was attempted/);
  assert.doesNotMatch(text, /community strings public|default credential check/);
});

// ── What the DEEP sweep read on 445, as its archive recorded it (v2.1.1) ────
//
// From the review of v2.1.0 (docs-operator finding 5). One sentence served
// every DEEP sweep from v2.0.7 on: "and from v2.1.0 also read ... whether
// signing is required ... whether SMBv1 is accepted". Beside a sweep from
// v2.0.18, which read neither, that told the reader a host with 445 open and
// no SMB finding had been checked and passed.

/** The DEEP sweep's SMB record on a host (`host.smb`, v2.1.0 on). */
const smbOf = (signing_required, smbv1_enabled) => ({ port: 445, signing_required, smbv1_enabled, smbv1_note: null, computer_name: null, os_version: null });
const host445 = (ip, smb) => ({ ip, open_ports: [{ port: 445, service: 'microsoft-ds' }], ...(smb ? { smb } : {}) });
const deepWith = (hosts, sessionId) => lan({ hosts, sweepScopes: [{ subnet: '192.0.2.0/24', scanMode: 'DEEP' }], credentialFree: true, ...(sessionId ? { sessionId } : {}) });

test('a DEEP sweep from before v2.1.0 does not claim it read SMB signing or SMBv1', () => {
  // The review's repro: v2.0.18, one host with 445 open, no SMB record.
  const text = assessmentScopeLines([deepWith([host445('192.0.2.20')])]).join(' ');
  assert.match(text, /began an SMB session setup without credentials on port 445 of the one host found with it open, to read the Windows version from the server's reply \(no login completes\), but did not record SMB signing or SMBv1 on it;/);
  assert.doesNotMatch(text, /from v2\.1\.0|read whether signing is required/);
});

test('the SMB sentence counts the hosts the sweep read signing and SMBv1 on', () => {
  const all = assessmentScopeLines([deepWith([host445('192.0.2.20', smbOf(true, false)), host445('192.0.2.21', smbOf(false, true))])]).join(' ');
  assert.match(all, /on port 445 of the 2 hosts found with it open, .*and from that reply read whether signing is required, and asked with one more negotiate whether SMBv1 is accepted, on all 2;/);

  // One host read, one not (it answered too late, or ran no SMB at all).
  const some = assessmentScopeLines([deepWith([host445('192.0.2.20', smbOf(true, false)), host445('192.0.2.21'), { ip: '192.0.2.22', open_ports: [{ port: 22 }] }])]).join(' ');
  assert.match(some, /of the 2 hosts found with it open, .*and recorded whether signing is required and, with one more negotiate, whether SMBv1 is accepted on 1 of the 2;/);

  // Signing read and SMBv1 not, on one host; and the two counted apart on two.
  const one = assessmentScopeLines([deepWith([host445('192.0.2.20', smbOf(false, null))])]).join(' ');
  assert.match(one, /and recorded whether signing is required on it but not whether SMBv1 is accepted;/);
  const apart = assessmentScopeLines([deepWith([host445('192.0.2.20', smbOf(false, null)), host445('192.0.2.21', smbOf(true, false))])]).join(' ');
  assert.match(apart, /and recorded whether signing is required on all 2 and, with one more negotiate, whether SMBv1 is accepted on 1 of the 2;/);

  // A UDP 445 is not the SMB port.
  const udp = assessmentScopeLines([deepWith([{ ip: '192.0.2.20', open_ports: [{ port: 445, protocol: 'UDP' }] }])]).join(' ');
  assert.match(udp, /found no host with port 445 open/);
});

test('a sweep saved twice is counted once, and two sweeps are counted together', () => {
  const host = [host445('192.0.2.20', smbOf(true, false))];
  const twice = assessmentScopeLines([deepWith(host, 'SCAN-A'), deepWith(host, 'SCAN-A')]).join(' ');
  assert.match(twice, /the 2 DEEP sweeps began an SMB session setup without credentials on port 445 of the one host found with it open/);
  const two = assessmentScopeLines([deepWith(host, 'SCAN-A'), deepWith([host445('192.0.2.20')], 'SCAN-B')]).join(' ');
  assert.match(two, /on port 445 of the 2 hosts found with it open, .*whether SMBv1 is accepted on 1 of the 2;/);
});

// ── What saved each archive (v2.1.1) ───────────────────────────────────────
//
// From the review of v2.1.0 (docs-operator finding 4). An archive recorded
// nothing about the build that made it, so the appendix printed this build's
// "Position method version 3" under positions frozen by version 2.

/** TOOLING AND RULE SET, as label and value pairs: each row is drawn as two cells. */
function toolingRows(lines) {
  const at = lines.findIndex(l => l.text === 'TOOLING AND RULE SET');
  const end = lines.findIndex((l, i) => i > at && l.text === 'SEVERITY AND CONFIDENCE');
  return lines.slice(at + 1, end).map(l => l.text).join(' ').replace(/\s+/g, ' ');
}

test('the appendix prints the build and position method each archive recorded', async () => {
  const stamped = (app, positionMethod) => wifi([], { rawData: { accessPoints: [], savedBy: { app, positionMethod } } });
  const same = toolingRows((await renderDocument([stamped('2.1.1', LOCALIZATION_VERSION)])).lines);
  assert.match(same, /Archives saved by 2\.1\.1 /);
  assert.match(same, new RegExp(`Position method version ${LOCALIZATION_VERSION} `));
  assert.doesNotMatch(same, /described below/, 'no note where the archive and this build agree');

  // Two builds, one before the stamp, and an older position method.
  const mixed = toolingRows((await renderDocument([stamped('2.1.1', LOCALIZATION_VERSION - 1), wifi([])])).lines);
  assert.match(mixed, /Archives saved by 2\.1\.1: 1 archive; not recorded \(saved before v2\.1\.1\): 1 archive /);
  assert.match(mixed, new RegExp(`Position method version ${LOCALIZATION_VERSION - 1}: 1 survey; not recorded \\(saved before v2\\.1\\.1\\): 1 survey\\. The method described below is this build's, version ${LOCALIZATION_VERSION} `));

  // A build with no version in it (a development build) still stamps the method.
  const dev = toolingRows((await renderDocument([stamped(null, LOCALIZATION_VERSION)])).lines);
  assert.match(dev, /Archives saved by a build with no version stamped /);
});

test('a sweep archive names its build too, and has no position method', async () => {
  const text = toolingRows((await renderDocument([lan({ hosts: [], savedBy: { app: '2.1.1' } })])).lines);
  assert.match(text, /Archives saved by 2\.1\.1 /);
  assert.doesNotMatch(text, /Position method/);
});

test('saving a sweep or a survey stamps this build and the methods the appendix prints', () => {
  const inspections = {
    vulnByTarget: {}, webExposure: {}, smbFindings: null, tlsReport: null, vlanReport: null, vlanError: null,
    trace: { hops: [], analysis: [], target: null },
  };
  const save = now => sweepReport({ hosts: [], targetSubnet: '192.0.2.0/24', sessionId: 'S', sweepScopes: [], inspections, now });
  const s = save(Date.UTC(2026, 11, 22));
  // The test build defines no app version: a stamp says so rather than guessing.
  assert.deepEqual(s.rawData.savedBy, { app: null });
  assert.deepEqual(savedByStamp('survey'), { app: null, positionMethod: LOCALIZATION_VERSION });
  // No time in it: saving the same sweep again the next day must still find the archive it made.
  assert.equal(sameSweepArchive(s, save(Date.UTC(2026, 11, 23))), true);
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

test('the web ports the vulnerability scan checked count as the web exposure check run there', () => {
  /*
    Only the drawer's runs were counted, so a document whose web ports were
    checked by the vulnerability scan alone said application-layer testing was
    out of scope.
  */
  const scanned = assessmentScopeLines([sweep('QUICK', {
    serviceObservations: [
      { target: '10.0.0.5', ports_examined: [22, 80, 443], ports_incomplete: [{ port: 8080, caveat: 'No answer.' }], findings: [] },
      // The drawer's run on a port the scan also checked is the same service.
      { target: '10.0.0.5', source: 'web_exposure', port: 80, findings: [], complete: true },
    ],
  })]).join(' ');
  assert.match(scanned, /went no further than the web exposure check \([^)]*on 3 ports\)/);
  assert.doesNotMatch(scanned, /application-layer testing, /);
  // A scan that reached no web port leaves it out of scope, a stopped one included.
  const none = assessmentScopeLines([sweep('QUICK', {
    serviceObservations: [{ target: '10.0.0.5', ports_examined: [21, 22], findings: [] }],
  })]).join(' ');
  assert.match(none, /Application-layer testing, cloud services/);
  const stopped = assessmentScopeLines([sweep('QUICK', {
    serviceObservations: [{
      target: '10.0.0.5', ports_examined: [22], halted: true, findings: [],
      ports_incomplete: [{ port: 80, reached: false, caveat: 'The scan was stopped before this port was checked.' }],
    }],
  })]).join(' ');
  assert.match(stopped, /Application-layer testing, cloud services/);
});

test('a web port whose every path the scan tested before STOP counts as checked in the appendix', () => {
  /*
    Port 80 redirected to 443 and tested every path there; STOP came during
    port 80's header check, and 443 was listed `reached: false`, so the
    appendix said the check ran on 1 port. With STOP before port 80's own
    header check, port 80 was in no list, and with no other web run the
    appendix called application-layer testing out of scope.
  */
  const skipped = { reached: true, exposure_complete: true, caveat: 'Every path was tested for exposed files; the scan was stopped before the header check.' };
  const followed = assessmentScopeLines([sweep('QUICK', {
    serviceObservations: [{ target: '10.0.0.5', ports_examined: [80], halted: true, findings: [], ports_incomplete: [{ port: 443, ...skipped }] }],
  })]).join(' ');
  assert.match(followed, /went no further than the web exposure check \([^)]*on 2 ports\)/);
  const alone = assessmentScopeLines([sweep('QUICK', {
    serviceObservations: [{ target: '10.0.0.5', ports_examined: [], halted: true, findings: [], ports_incomplete: [{ port: 80, ...skipped }] }],
  })]).join(' ');
  assert.match(alone, /went no further than the web exposure check \([^)]*on 1 port\)/);
  assert.doesNotMatch(alone, /Application-layer testing, cloud services/);
});

test("the report's web ports are the engine's", () => {
  const engine = readFileSync('engine/scanner/web_exposure.py', 'utf8').match(/^WEB_PORTS = \{([^}]*)\}/m);
  assert.ok(engine, 'WEB_PORTS is not in engine/scanner/web_exposure.py');
  const sorted = ports => [...ports].map(Number).sort((a, b) => a - b);
  assert.deepEqual(sorted(engine[1].split(',')), sorted(WEB_PORTS));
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

test('the appendix says the CRITERIA panel lists the access-point rules, not every rule', async () => {
  /*
    It said the rule set was "listed in full" in the CRITERIA panel. The panel
    lists the rules that rate an access point; a rule for a host or service,
    such as rule set 12's Basic authentication over plain HTTP, is stated with
    the issues it raised, under FINDINGS.
  */
  const { lines } = await renderDocument([sweep('QUICK'), wifi([])]);
  const text = textOf(lines);
  assert.match(text, /The rules that rate access points are listed in full in the application's CRITERIA panel;/);
  assert.match(text, /a rule for a host or service is stated with the issues it raised, under FINDINGS\./);
  assert.doesNotMatch(text, /version \d+, listed in full/);
  assert.deepEqual(overrun(lines), []);
});

// From the review of v2.1.2 (deliverables L2, item 11). The appendix decided
// "no finding in this document is limited by adapter capability" from the
// 802.11 features alone, and printed it right under "6 GHz UNKNOWN".

/** The engine's capability answer, every feature available, with each band's state as given. */
const capabilitiesWith = (bands, over = {}) => ({
  platform: 'Windows', elevated: true, scapy: { available: true }, npcap: { available: true }, raw_socket: { available: true },
  features: {}, unavailable_features: [], unconfirmed_features: [], summary: 'Probe complete.',
  ...(bands ? {
    wifi_bands: {
      adapter: 'Test adapter', source: 'driver band list (netsh wlan show drivers)',
      bands: Object.fromEntries(Object.entries(bands).map(([band, state]) => [band, { state, source: 'driver band list (netsh wlan show drivers)' }])),
    },
  } : {}),
  ...over,
});

/** ADAPTER AND HARDWARE CAPABILITY, as text, for a document drawn with these capabilities. */
async function capabilitySection(capabilities, reports = [wifi([])]) {
  const data = await assembleReportData(reports, NO_BASELINE);
  const { lines } = await renderDocument(reports, { data: { ...data, capabilities } });
  const at = lines.findIndex(l => l.text === 'ADAPTER AND HARDWARE CAPABILITY');
  const end = lines.findIndex((l, i) => i > at && l.text === 'WHAT THIS ASSESSMENT DID NOT COVER');
  assert.ok(at >= 0 && end > at, 'the capability section was not found');
  return textOf(lines.slice(at, end));
}

test('the appendix names a band the adapter cannot tune, or may not, rather than saying nothing was limited', async () => {
  const CLAIM = /no finding in this document is limited by adapter capability/;
  const all = { '2.4 GHz': 'supported', '5 GHz': 'supported', '6 GHz': 'supported' };

  const every = await capabilitySection(capabilitiesWith(all));
  assert.match(every, CLAIM);
  assert.doesNotMatch(every, /have been heard/);

  const unknown = await capabilitySection(capabilitiesWith({ ...all, '6 GHz': 'unknown' }));
  assert.doesNotMatch(unknown, CLAIM);
  assert.match(unknown, /Every 802\.11 capability this build probes for was available on this machine\. Whether the adapter at export can tune 6 GHz is unknown, so a network on 6 GHz may not have been heard\./);

  const cannot = await capabilitySection(capabilitiesWith({ ...all, '6 GHz': 'not_supported' }));
  assert.doesNotMatch(cannot, CLAIM);
  assert.match(cannot, /The adapter at export cannot tune 6 GHz, so a network on 6 GHz would not have been heard\./);

  // Both at once, and an engine that reports no bands at all.
  const both = await capabilitySection(capabilitiesWith({ ...all, '5 GHz': 'not_supported', '6 GHz': 'unknown' }));
  assert.match(both, /cannot tune 5 GHz, so a network on 5 GHz would not have been heard; whether it can tune 6 GHz is unknown, so a network on 6 GHz may not have been heard\./);
  const unreported = await capabilitySection(capabilitiesWith(null));
  assert.doesNotMatch(unreported, CLAIM);
  assert.match(unreported, /Whether the adapter at export can tune 2\.4 GHz, 5 GHz or 6 GHz is unknown/);

  // Said after an unavailable feature too, and not in a document with no survey.
  const blocked = await capabilitySection(capabilitiesWith({ ...all, '6 GHz': 'not_supported' }, { unavailable_features: ['passive_capture'] }));
  assert.match(blocked, /802\.11 FEATURE\(S\) WERE UNAVAILABLE/);
  assert.match(blocked, /a network on 6 GHz would not have been heard\./);
  const lanOnly = await capabilitySection(capabilitiesWith({ ...all, '6 GHz': 'not_supported' }), [lan({})]);
  assert.doesNotMatch(lanOnly, /have been heard|limited by adapter capability/);
});

test('FINDINGS has no STATUS column, and its tables fill the content width', async () => {
  // Owner decision: new and resolved are stated by the retest delta, against a
  // chosen baseline, not by whatever the local finding history held.
  const data = await assembleReportData([wifi([{ bssid: 'AA:00:00:00:00:01', ssid: 'guest', encryption: 'OPEN' }])], NO_BASELINE);
  assert.equal('findingStatus' in data, false);
  const doc = new jsPDF();
  const lines = record(doc);
  const layout = createLayout(doc);
  renderFindings(layout, data);
  for (const h of ['Network', 'BSSID', 'Ch', 'Position (95% radius)', 'Pos.', 'Evidence']) {
    assert.ok(lines.some(l => l.text === h), `no ${h} heading`);
  }
  assert.ok(!lines.some(l => l.text === 'Status' || l.text === 'NEW'), 'a STATUS column was drawn');
  assert.doesNotMatch(textOf(lines), /STATUS|REGRESSED/);
  // The issue once, its reason and remedy once.
  assert.match(textOf(lines), /CRITICAL Unencrypted network 1 network/);
  assert.match(textOf(lines), /Fix: /);
  assert.deepEqual(overrun(lines), []);
  const wide = lines.rects.filter(r => r.right > r.pageWidth - MARGIN + SLACK);
  assert.deepEqual(wide.map(r => r.right.toFixed(1)), []);
  const right = Math.max(...lines.rects.map(r => r.right));
  assert.ok(Math.abs(right - (210 - MARGIN)) < SLACK, `the table ends at ${right.toFixed(1)} mm`);
});

test('a small survey lists every network; a large one is not listed and says where the list is', async () => {
  /*
    The TELEMETRY annexe was landscape and listed every network of every
    survey: 64 pages for 545 networks. A survey up to INVENTORY_LIMIT is still
    listed one network per row, portrait -- five networks and no list reads as
    a report that forgot them -- and a larger one points to the CSV.
  */
  const ap = n => ({ bssid: `AA:00:00:00:${String(Math.floor(n / 100)).padStart(2, '0')}:${String(n % 100).padStart(2, '0')}`, ssid: `net-${n}`, encryption: 'WPA2' });
  const small = await renderDocument([wifi([ap(1), ap(2), ap(3)], { targetName: 'SMALL' })]);
  assert.ok(small.lines.some(l => l.text === 'NETWORKS: SMALL'));
  for (const n of [1, 2, 3]) assert.ok(small.lines.some(l => l.text === `net-${n}`), `net-${n} is not listed`);

  const many = Array.from({ length: INVENTORY_LIMIT + 1 }, (_, i) => ap(i));
  const large = await renderDocument([wifi(many, { targetName: 'LARGE' })]);
  assert.ok(!large.lines.some(l => l.text.startsWith('NETWORKS: ')), 'a large survey is listed row by row');
  assert.match(textOf(large.lines), new RegExp(`LARGE: ${INVENTORY_LIMIT + 1} networks were recorded, more than the ${INVENTORY_LIMIT} this report lists`));
  // A survey of WPA2 networks with nothing to report is a short document.
  assert.ok(large.doc.internal.getNumberOfPages() <= 9, `${large.doc.internal.getNumberOfPages()} pages`);
});

test('the size of the document follows the findings, not the number of networks', async () => {
  // 400 networks, 30 of them open: the open ones are listed, the rest are not.
  const aps = Array.from({ length: 400 }, (_, i) => ({
    bssid: `AA:00:00:00:${String(Math.floor(i / 100)).padStart(2, '0')}:${String(i % 100).padStart(2, '0')}`,
    ssid: `net-${i}`, encryption: i < 30 ? 'OPEN' : 'WPA2', latitude: 13.75 + i * 1e-5, longitude: 100.5, location_error_m: 40,
  }));
  const { doc, lines } = await renderDocument([wifi(aps)]);
  const pages = doc.internal.getNumberOfPages();
  assert.ok(pages <= 12, `${pages} pages for 30 findings`);
  assert.equal(lines.filter(l => /^net-\d+$/.test(l.text)).length, 30, 'not one row per open network');
  assert.deepEqual(overrun(lines), []);
});

test('nothing in the document is landscape; a LAN archive after a Wi-Fi one is portrait', async () => {
  // jsPDF's addPage() repeats the last page's orientation: the landscape annexe
  // once turned the LAN archive and the appendix after it landscape, and drew
  // the integrity stamp off the page.
  const { doc, lines } = await renderDocument([
    wifi([{ bssid: 'AA:00:00:00:00:09', ssid: 'corp', encryption: 'WPA2PSK' }], { targetName: 'SITE A' }),
    lan({ hosts: [{ ip: '10.0.0.5', open_ports: [] }] }, { targetName: 'OFFICE LAN' }),
  ]);
  const pageOf = text => lines.find(l => l.text === text)?.page;
  assert.ok(pageOf('NETWORKS: SITE A') < pageOf('HOSTS: OFFICE LAN'), 'the inventories are out of order');
  for (let p = 1; p <= doc.internal.getNumberOfPages(); p++) {
    const box = doc.internal.getPageInfo(p).pageContext.mediaBox;
    assert.ok(box.topRightX - box.bottomLeftX < box.topRightY - box.bottomLeftY, `page ${p} is landscape`);
  }
});

// ── Nothing under the footer (v2.1.3) ───────────────────────────────────────
//
// From the review of v2.1.2 (deliverables M3, item 4). `TABLE_MARGIN` set no
// bottom, so autotable kept its own 14.1 mm: a table that reached the foot of a
// page ran down to 282.9 mm, past the last body baseline at 272 and across the
// footer rule at 280. The footer rule struck through the last TOP ACTIONS row of
// the review's combined report, and every page break of a 71-host audit ran
// past 272. The four tables in SUBNET SWEEP COVERAGE and the path and
// segmentation sections set their own margins with neither a top nor a bottom,
// so they also began a continuation page at 14.1 mm, over the running head.

/** A made-up office audit long enough for its tables to break across pages, several times. */
function longAudit() {
  const hosts = Array.from({ length: 90 }, (_, i) => ({
    ip: `192.0.2.${10 + i}`,
    hostname: `ws-${String(i + 1).padStart(3, '0')}`,
    os: 'Windows 10',
    open_ports: [
      { port: 23, service: 'telnet' },
      { port: 445, service: 'microsoft-ds' },
      ...(i % 3 === 0 ? [{ port: 3389, service: 'ms-wbt-server' }] : []),
      ...(i % 4 === 0 ? [{ port: 21, service: 'ftp' }] : []),
    ],
  }));
  // 30 hops, tracert's most.
  const path = target => ({
    target,
    hops: Array.from({ length: 30 }, (_, k) => ({
      hop: k + 1, ip: k < 29 ? `198.51.100.${k + 1}` : target, hostname: `hop-${k + 1}`, avg_rtt: (k + 1) * 1.5, is_target: k === 29,
    })),
    analysis: [{ type: 'nat', message: 'NAT boundary detected at hop 4.' }],
  });
  return lan({
    hosts,
    sweepScopes: ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24'].map(subnet => (
      { subnet, scanMode: 'DEEP', addressesInRange: 254, addressesProbed: 254, addressesNeverSwept: 0 })),
    traceroutePaths: ['192.0.2.10', '192.0.2.11', '192.0.2.12', '192.0.2.13'].map(path),
    segmentation: {
      vlan_map: Array.from({ length: 40 }, (_, i) => (
        { subnet: `10.20.${i}.0/24`, vlan_id: i, vlan_id_basis: 'third octet', gateway: `10.20.${i}.1`, gateway_alive: i % 2 === 0 })),
      findings: [],
    },
  }, { targetName: 'KESTREL OFFICE' });
}

test('a Wi-Fi outage is said in the summary, the limits and the coverage, and an older survey is not said to have none', async () => {
  const aps = [{ bssid: '00:00:5E:00:53:01', ssid: 'kestrel', encryption: 'WPA2' }];
  const coverage = {
    distance_metres: 6660, duration_seconds: 1800, recorded_seconds: 1800, unrecorded_seconds: 0, point_count: 1800,
    gap_count: 0, gap_threshold_seconds: 30, aps_2g: 1, aps_5g: 0, aps_6g: 0, computed_at: '2026-12-08 10:00:00',
    unrecorded_spans: JSON.stringify([{ wifi: { logged: true, outages: [{
      from: '2026-12-08 10:05:00', to: '2026-12-08 10:25:00', seconds: 1200, metres: 13340,
      reason: 'the Wi-Fi adapter was disconnected', toEnd: false }] } }]),
  };
  const survey = cov => wifi(aps, { rawData: { accessPoints: aps, missionId: 'M-OUT', coverage: cov } });
  const flat = lines => textOf(lines).replace(/\s+/g, ' ');

  const text = flat((await renderDocument([survey(coverage)])).lines);
  assert.match(text, /20m with the Wi-Fi not scanning/, 'the operations table');
  assert.match(text, /the Wi-Fi was not scanning from \d\d:\d\d to \d\d:\d\d UTC[+-]\d\d:\d\d \(20m\), the Wi-Fi adapter was disconnected\. The 13\.34 km driven then was not surveyed/, 'the limits');
  assert.match(text, /10m of 30m; 20m \(67%\) recorded the route only/, 'Time recorded');
  assert.match(text, /20M OF THIS MISSION HAD NO WI-FI SCANNING/, 'the callout');
  assert.doesNotMatch(text, /all of it/);

  const old = flat((await renderDocument([survey({ ...coverage, unrecorded_spans: '[]' })])).lines);
  assert.doesNotMatch(old, /all of it/);
  assert.match(old, /surveyed before v2\.1\.5, which did not log every time the Wi-Fi adapter stopped scanning/);
  assert.match(old, /not known throughout/);
});

test('time in which Wi-Fi scanning is not known is said in the summary, the limits and the coverage, not as an outage', async () => {
  const aps = [{ bssid: '00:00:5E:00:53:01', ssid: 'kestrel', encryption: 'WPA2' }];
  const quiet = (from, to, seconds) => ({ from: `2026-12-08 ${from}`, to: `2026-12-08 ${to}`, seconds, metres: 1000, toEnd: false,
    unsure: true, reason: "nothing has been heard, and this adapter's driver does not say when a scan has finished" });
  const coverage = {
    distance_metres: 6660, duration_seconds: 1800, recorded_seconds: 1800, unrecorded_seconds: 0, point_count: 1800,
    gap_count: 0, gap_threshold_seconds: 30, aps_2g: 1, aps_5g: 0, aps_6g: 0, computed_at: '2026-12-08 10:00:00',
    unrecorded_spans: JSON.stringify([{ wifi: { logged: true, outages: [
      quiet('10:05:00', '10:10:00', 300), quiet('10:20:00', '10:25:00', 300)] } }]),
  };
  const { lines } = await renderDocument([wifi(aps, { rawData: { accessPoints: aps, missionId: 'M-QUIET', coverage } })]);
  const text = textOf(lines).replace(/\s+/g, ' ');
  assert.match(text, /10m with Wi-Fi scanning not known/, 'the operations table');
  assert.match(text, /whether the Wi-Fi was scanning is not known for 10m, .{10,90}: nothing has been heard/, 'the limits');
  assert.match(text, /10M WHERE WI-FI SCANNING IS NOT KNOWN/, 'the callout');
  assert.match(text, /The 2\.00 km of route recorded then is not counted as surveyed\. It is not counted as an outage either\./);
  assert.match(text, /20m of 30m; 10m \(33%\) recorded the route only, and it is not known/, 'Time recorded');
  assert.doesNotMatch(text, /HAD NO WI-FI SCANNING|all of it/);
});

/** A made-up survey of 48 networks at Port Kestrel, most of them with an issue, listed in NETWORKS. */
function wideSurvey() {
  const security = ['OPEN', 'WEP', 'WPA', 'WPA2', 'WPA2'];
  return wifi(Array.from({ length: 48 }, (_, i) => ({
    bssid: `00:00:5E:00:53:${i.toString(16).toUpperCase().padStart(2, '0')}`,
    ssid: `kestrel-${i + 1}`, encryption: security[i % security.length], channel: i % 2 ? 6 : 36,
    latitude: 19.8421 + i * 1e-4, longitude: -141.2367 + (i % 7) * 1e-4, location_error_m: 25 + i,
    ...(i % 6 === 0 ? { wps_enabled: true, wps_locked: false, wps_scanned_at: '2026-12-08 10:00:00' } : {}),
  })), { targetName: 'PORT KESTREL WATERFRONT' });
}

test('no body text and no table line runs below the last body baseline or above the running head, on any page', async () => {
  const { lines } = await renderDocument([wideSurvey(), longAudit()]);
  // The premise: tables broke across pages, several times, the four with
  // margins of their own among them.
  const pagesWith = head => new Set(lines.filter(l => l.phase === 'body' && l.text === head).map(l => l.page)).size;
  assert.ok(pagesWith('IP Address') >= 3, `HOSTS ran over ${pagesWith('IP Address')} page(s)`);
  assert.ok(lines.filter(l => l.text === 'Hop').length > 4, 'no path table broke across a page');
  assert.ok(pagesWith('Gateway answered') >= 2, 'the segmentation table did not break across a page');
  assert.deepEqual(outsideColumn(lines), []);
});

test('the summary states what the report cannot tell you, from this document\'s own limits', async () => {
  const coverage = {
    distance_metres: 1200, duration_seconds: 900, unrecorded_seconds: 120, point_count: 40, gap_count: 2, gap_threshold_seconds: 30,
    aps_2g: 1, aps_5g: 0, aps_6g: 0, computed_at: '2026-12-08 10:00:00',
  };
  const aps = [
    { bssid: 'AA:00:00:00:00:01', ssid: 'one', encryption: 'WPA2', wps_enabled: false, wps_scanned_at: '2026-12-08 10:00:00' },
    { bssid: 'AA:00:00:00:00:02', ssid: 'two', encryption: 'WPA2' },
  ];
  const { lines } = await summaryOf([wifi(aps, { rawData: { accessPoints: aps, missionId: 'M-LIM', coverage } })]);
  const text = textOf(lines);
  assert.match(text, /WHAT THIS REPORT CANNOT TELL YOU/);
  assert.match(text, /nothing was recorded, and the GPS dropped out 2 time\(s\)/);
  assert.match(text, /WPS was read from the beacons of 1 of 2 networks; the other 1 were not measured/);
  assert.match(text, /not filtered by ownership/);
  assert.match(text, /2 have no position/);
  // Neither has R or F (no fix is U), so nothing is said of the receiving antenna.
  assert.doesNotMatch(text, /marked R or F|receiving antenna/);
  // A LAN-only summary says nothing of radio range or positions.
  const lanOnly = textOf((await summaryOf([lan({ hosts: [{ ip: '10.0.0.5', open_ports: [] }] })])).lines);
  assert.doesNotMatch(lanOnly, /radio range|position|WPS/);
});

// From the review of v2.1.2 (deliverables L3, item 12). Only the appendix said
// a QUICK or STEALTH sweep asks each host a few ports. The summary's limits
// gave the addresses probed and stopped, so a reader who stopped there took a
// host with no finding for a host with nothing to find.

test('the limits say a QUICK or STEALTH sweep asked each host only the QUICK ports, with the appendix\'s count', async () => {
  const limitsOf = async report => {
    const { lines } = await summaryOf([report]);
    const at = lines.findIndex(l => l.text === 'WHAT THIS REPORT CANNOT TELL YOU');
    assert.ok(at >= 0, 'the summary printed no limits');
    return textOf(lines.slice(at));
  };
  const quick = await limitsOf(sweep('QUICK'));
  const said = quick.match(/OFFICE LAN: the sweep ran in QUICK mode, which asks each host only (\d+) TCP ports\. Nothing is said about a service on any other port; a DEEP sweep asks (\d+) TCP and (\d+) UDP ports \(appendix\)\./);
  assert.ok(said, `the limits held: ${quick}`);
  const appendix = assessmentScopeLines([sweep('QUICK')]).join(' ').match(/ran in QUICK or STEALTH mode, which probes (\d+) TCP ports/);
  assert.ok(appendix, 'the appendix no longer states the QUICK port count');
  assert.equal(said[1], appendix[1], 'the summary and the appendix state different counts');
  // QUICK asks 9 TCP ports; DEEP 37 TCP and 7 UDP (FEATURES, Sweep Configurator).
  assert.deepEqual(said.slice(1).map(Number), [9, 37, 7]);

  assert.match(await limitsOf(sweep('STEALTH')), /OFFICE LAN: the sweep ran in STEALTH mode, which asks each host only 9 TCP ports\./);
  // DEEP asks the full set, and a mode that was not recorded is not guessed at.
  for (const mode of ['DEEP', undefined]) {
    assert.doesNotMatch(await limitsOf(sweep(mode)), /asks each host only/, `mode ${mode}`);
  }
});

test('the limits count every network with no position, one heard too far apart included', async () => {
  /*
    "Have no position" added no fix (U) and moves with the rig (R) and left out
    heard too far apart (F), which has no position either: on this survey it
    said 2 for 3.
  */
  const at = { latitude: 19.8421, longitude: -141.2367 };
  const aps = [
    { bssid: '00:00:5E:00:53:61', ssid: 'no-fix', encryption: 'WPA2' },
    { bssid: '00:00:5E:00:53:62', ssid: 'in-the-car', encryption: 'WPA2', ...at, location_resolved: false, location_moving: true, location_error_m: null },
    { bssid: '00:00:5E:00:53:63', ssid: 'far-apart', encryption: 'WPA2', ...at, location_resolved: false, location_moving: true, location_apart: true, location_error_m: null },
    { bssid: '00:00:5E:00:53:64', ssid: 'placed', encryption: 'WPA2', ...at, location_error_m: 30 },
  ];
  const text = textOf((await summaryOf([wifi(aps)])).lines);
  assert.match(text, /of the networks, 3 have no position\./);
  /*
    v2.1.3: R and F rest on a bound that assumes a receiving antenna of up to
    9 dBi. Through one of more gain a fixed access point can be given either
    code, so where either is in the document the summary says so, and the
    appendix's limits state the assumption. v2.1.4: only for the surveys whose
    codes that bound decided (position method 5 on); see the next test.
  */
  const saved = (list, positionMethod) => wifi(list, { rawData: { accessPoints: list, savedBy: { app: '2.1.4', positionMethod } } });
  const current = textOf((await summaryOf([saved(aps, 6)])).lines);
  assert.match(current, /2 network\(s\) are marked R or F \(moves with the rig, heard too far apart\)\. Both rules assume a receiving antenna of up to 9 dBi: through one of more gain, a fixed access point can be marked so \(appendix\)\./);
  const appendix = textOf((await renderDocument([wifi(aps)])).lines);
  assert.match(appendix, /Codes R and F assume a receiving antenna of up to 9 dBi and a ground reflection of up to 6 dB\./);
  assert.match(appendix, /with 15 dB to spare \(a receiving antenna of up to 9 dBi and a ground reflection of up to 6 dB\)/);
  // One network with two of those codes is one network: here R from the flags
  // of a record without the apart flag, and F from its note.
  const both = { bssid: '00:00:5E:00:53:65', ssid: 'both', encryption: 'WPA2', ...at, location_resolved: false, location_moving: true, location_error_m: null,
    location_notes: JSON.stringify(['Heard at places too far apart for one fixed transmitter: at -40 dBm and -42 dBm from places 160 m apart.']) };
  assert.deepEqual(positionCodes(both), ['R', 'F'], 'the premise: two codes');
  const twice = textOf((await summaryOf([wifi([...aps, both])])).lines);
  assert.match(twice, /of the networks, 4 have no position\./);
  assert.match(twice, /3 network\(s\) are marked R or F/);
});

// From the review of v2.1.3 (positions, finding 3; item 11). The line under
// WHAT THIS REPORT CANNOT TELL YOU said "up to 9 dBi" for every survey, though
// R and F are frozen when a survey is saved, and before position method 5 they
// allowed at most for a 0 dBi antenna: through the 5 to 9 dBi antenna INSTALL
// recommends, the opposite of what the line said held for those codes.

test('the limits say what R and F allowed for in the surveys that marked them, and which surveys were not checked for G', async () => {
  const at = { latitude: 19.8421, longitude: -141.2367 };
  const moving = (n, over = {}) => ({ bssid: `00:00:5E:00:53:${70 + n}`, ssid: `moving-${n}`, encryption: 'WPA2', ...at, location_resolved: false, location_moving: true, location_error_m: null, ...over });
  const placed = (n, over = {}) => ({ bssid: `00:00:5E:00:53:${80 + n}`, ssid: `placed-${n}`, encryption: 'WPA2', ...at, location_error_m: 30, ...over });
  const survey = (aps, positionMethod) => wifi(aps, { rawData: { accessPoints: aps, ...(positionMethod ? { savedBy: { app: '2.1.x', positionMethod } } : {}) } });
  const limits = async reports => textOf((await summaryOf(reports)).lines);

  // Method 4 (v2.1.1, v2.1.2): F with 6 dB, R on 300 m alone.
  const old = await limits([survey([moving(1), moving(2, { location_apart: true }), placed(1)], 4)]);
  assert.match(old, /2 network\(s\) are marked R or F \(moves with the rig, heard too far apart\), all in surveys placed by position method 4 or earlier, whose rules allowed at most for a 0 dBi receiving antenna \(6 dB\): through a 5 to 9 dBi antenna, a fixed access point can be marked so there \(appendix\)\./);
  assert.doesNotMatch(old, /Both rules assume/);
  // An archive that recorded no method was saved before v2.1.1, so by method 3 or earlier.
  assert.match(await limits([survey([moving(1)], null)]), /1 network\(s\) are marked R or F \(moves with the rig, heard too far apart\), all in surveys placed by position method 4 or earlier/);
  // One of each: the line says which.
  const mixed = await limits([survey([moving(1), placed(1)], 4), survey([moving(3, { location_apart: true }), placed(2)], 5)]);
  assert.match(mixed, /2 network\(s\) are marked R or F \(moves with the rig, heard too far apart\), 1 of them in surveys placed by position method 4 or earlier, whose rules allowed at most for a 0 dBi receiving antenna \(6 dB\): through a 5 to 9 dBi antenna, a fixed access point can be marked so there\. The rules of the later surveys assume a receiving antenna of up to 9 dBi: through one of more gain, a fixed access point can be marked so \(appendix\)\./);

  // G is new with method 6: the placed networks of earlier surveys were not checked. R, F, S and U are not placed.
  assert.match(old, /1 placed network\(s\) are in surveys placed before position method 6, which were not checked for two groups of places \(G\): any of them may be two radios with one address, placed where neither is \(appendix\)\./);
  assert.match(mixed, /2 placed network\(s\) are in surveys placed before position method 6/);
  const now = await limits([survey([moving(1), placed(1), placed(2, { location_two_groups: true })], 6)]);
  assert.doesNotMatch(now, /not checked for two groups/);
  assert.match(now, /Both rules assume a receiving antenna of up to 9 dBi/);
  // Method 6's device pass could drop G (review of v2.1.4), so a network it
  // placed with its device may have lost the mark; one that has it did not.
  const withDevice = { location_pooled: true, location_notes: ['Placed with its device: pooled.'] };
  const six = [placed(1, withDevice), placed(2, { ...withDevice, location_two_groups: true }), placed(3)];
  assert.match(await limits([survey(six, 6)]), /1 network\(s\) placed with their device \(D\) are in surveys placed by position method 6, which could drop the mark for two groups of places \(G\) there: any of them may be two radios with one address \(appendix\)\./);
  assert.doesNotMatch(await limits([survey(six, 7)]), /could drop the mark/);
  assert.doesNotMatch(await limits([survey(six, 5)]), /could drop the mark/);
  // And a network marked G is counted with the others whose position is in doubt.
  assert.match(now, /of the networks, 1 have no position, 1 were heard at two groups of places and may be two radios \(G\)\./);
});

test('a web exposure check that did not test every path is a limit the summary states', async () => {
  /*
    A run where some paths got no answer, or most paths a redirect, says
    nothing about the files it did not see. The drawer said "Incomplete"; the
    report said nothing, so an empty table read as clean.
  */
  const report = lan({
    hosts: [{ ip: '10.0.0.5', open_ports: [] }, { ip: '10.0.0.6', open_ports: [] }],
    serviceObservations: [
      { target: '10.0.0.5', source: 'web_exposure', port: 80, findings: [], complete: false, caveat: 'Every request was answered 301.' },
      { target: '10.0.0.5', source: 'web_exposure', port: 8080, findings: [], complete: true },
      { target: '10.0.0.6', findings: [], ports_examined: [], ports_incomplete: [{ port: 443, caveat: 'No answer.' }] },
    ],
  });
  const text = textOf((await summaryOf([report])).lines);
  assert.match(text, /OFFICE LAN: the web exposure check did not test every path on 10\.0\.0\.5:80, 10\.0\.0\.6:443\./);
  // Every reason a path goes untested, a refusal and a stop among them.
  assert.match(text, /It was stopped, some requests got no answer or were refused or failed \(HTTP 429 or 5xx\), or the server answered most paths with a redirect or an error that says nothing about the path asked\./);
  assert.doesNotMatch(text, /10\.0\.0\.5:8080/);
  // A drawer run that tested every path settles what the scan left open.
  const settled = lan({ hosts: [{ ip: '10.0.0.6', open_ports: [] }], serviceObservations: [
    { target: '10.0.0.6', findings: [], ports_incomplete: [{ port: 443 }] },
    { target: '10.0.0.6', source: 'web_exposure', port: 443, findings: [], complete: true },
  ] });
  assert.doesNotMatch(textOf((await summaryOf([settled])).lines), /did not test every path/);
  // So does a web port the vulnerability scan examined...
  const examined = lan({ hosts: [{ ip: '10.0.0.6', open_ports: [] }], serviceObservations: [
    { target: '10.0.0.6', source: 'web_exposure', port: 443, findings: [], complete: false },
    { target: '10.0.0.6', findings: [], ports_examined: [443], ports_incomplete: [] },
  ] });
  assert.doesNotMatch(textOf((await summaryOf([examined])).lines), /did not test every path/);
  // ...but not from a scan recorded before it listed the ports it could not
  // finish, which counted a web port nothing answered on as examined.
  const older = lan({ hosts: [{ ip: '10.0.0.6', open_ports: [] }], serviceObservations: [
    { target: '10.0.0.6', source: 'web_exposure', port: 443, findings: [], complete: false },
    { target: '10.0.0.6', findings: [], ports_examined: [443] },
  ] });
  assert.match(textOf((await summaryOf([older])).lines), /did not test every path on 10\.0\.0\.6:443\./);
});

test('a web port whose every path was tested before STOP cut its header check is not a limit', async () => {
  /*
    STOP after the exposure check tested every path, before the header check:
    such a port was named here as one where not every path was tested.
  */
  const skipped = { reached: true, exposure_complete: true, caveat: 'Every path was tested for exposed files; the scan was stopped before the header check.' };
  const report = lan({ hosts: [{ ip: '10.0.0.6', open_ports: [] }], serviceObservations: [
    { target: '10.0.0.6', findings: [], ports_examined: [80], halted: true, ports_incomplete: [{ port: 443, ...skipped }] },
  ] });
  assert.doesNotMatch(textOf((await summaryOf([report])).lines), /did not test every path/);
  // It settles a drawer run there that did not test every path, as an examined port does.
  const settled = lan({ hosts: [{ ip: '10.0.0.6', open_ports: [] }], serviceObservations: [
    { target: '10.0.0.6', source: 'web_exposure', port: 443, findings: [], complete: false },
    { target: '10.0.0.6', findings: [], ports_examined: [], halted: true, ports_incomplete: [{ port: 443, ...skipped }] },
  ] });
  assert.doesNotMatch(textOf((await summaryOf([settled])).lines), /did not test every path/);
  // A port the same scan left part-tested is still named.
  const partly = lan({ hosts: [{ ip: '10.0.0.6', open_ports: [] }], serviceObservations: [
    { target: '10.0.0.6', findings: [], ports_examined: [], halted: true,
      ports_incomplete: [{ port: 80, caveat: 'The scan was stopped before every path was requested.' }, { port: 443, ...skipped }] },
  ] });
  assert.match(textOf((await summaryOf([partly])).lines), /did not test every path on 10\.0\.0\.6:80\./);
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
  const end = lines.findIndex((l, i) => i > start && /^(FINDINGS|POSITIONS)$|^HOSTS: |^NETWORK (PATH|SEGMENTATION)/.test(l.text) && l.size > 12);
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
    cveData: { generated_at: '2026-11-01T00:00:00Z', entry_count: 4000, source: 'nvd', product_count: 9, age_days: 3, stale: false, stale_after_days: 30 },
  });
  assert.equal(r.summary.criticalNodes, 1);
  // Not the engine's age: that is from when the page asked it (see the next test).
  assert.deepEqual(r.rawData.cveData, {
    generated_at: '2026-11-01T00:00:00Z', source: 'nvd', origin: undefined, entry_count: 4000,
    coverage_note: undefined, stale_after_days: 30, age_at: 'saved',
  });
  assert.equal('cveData' in sweepReport({ hosts: [], targetSubnet: null, sessionId: null, sweepScopes: [], inspections }).rawData, false);
});

test("the CVE data's age is the age it had when the sweep was saved", async () => {
  /*
    The review of v2.0.18 (lan-core finding 8). The engine works out the age when
    the page asks for it, once per connection, and that figure was archived: with
    the app left open, data 9 days old at connect and 34 days old at the save
    was recorded as 9 days old and fresh, and printed as 9 days old "when this
    report was generated".
  */
  const inspections = {
    vulnByTarget: {}, webExposure: {}, smbFindings: null, tlsReport: null, vlanReport: null, vlanError: null,
    trace: { hops: [], analysis: [], target: null },
  };
  const engineSaid = { generated_at: '2026-11-01T00:00:00Z', entry_count: 4000, source: 'nvd', age_days: 9, stale: false, stale_after_days: 30 };
  const savedAt = Date.UTC(2026, 11, 5, 12, 0, 0);
  const sweep = sweepReport({
    hosts: [{ ip: '10.0.0.5', open_ports: [] }], targetSubnet: '10.0.0.0/24', sessionId: 'S', sweepScopes: [],
    inspections, cveData: engineSaid, now: savedAt,
  });
  const { data, lines } = await renderDocument([sweep]);
  assert.equal(data.cveData.age_days, 34);
  assert.equal(data.cveData.stale, true);
  const text = textOf(lines);
  assert.match(text, /CVE DATA IS STALE/);
  assert.match(text, /which was 34 day\(s\) old when the sweep was saved/);
  assert.doesNotMatch(text, /old when this report was generated/);
  const summary = textOf((await summaryOf([sweep])).lines);
  assert.match(summary, /The CVE data was past its freshness threshold when the sweep was saved \(34 days old\)/);

  // Within the threshold at the save: fresh, whatever the date of the export.
  const fresh = await assembleReportData([sweepReport({
    hosts: [], targetSubnet: '10.0.0.0/24', sessionId: 'S', sweepScopes: [], inspections,
    cveData: engineSaid, now: Date.UTC(2026, 10, 20),
  })], NO_BASELINE);
  assert.equal(fresh.cveData.age_days, 19);
  assert.equal(fresh.cveData.stale, false);

  // SAVE pressed again the next day still finds the archive: nothing in it depends on the day.
  const again = sweepReport({
    hosts: [{ ip: '10.0.0.5', open_ports: [] }], targetSubnet: '10.0.0.0/24', sessionId: 'S', sweepScopes: [],
    inspections, cveData: { ...engineSaid, age_days: 10 }, now: savedAt + 86_400_000,
  });
  assert.equal(sameSweepArchive(sweep, again), true);
});

test('an archive saved before the age was taken at the save reads as before', async () => {
  const old = lan({ hosts: [{ ip: '10.0.0.5', open_ports: [] }], cveData: {
    generated_at: '2026-11-01T00:00:00Z', source: 'nvd', entry_count: 4000, age_days: 9, stale: false,
  } }, { timestamp: Date.UTC(2026, 11, 5) });
  const { data, lines } = await renderDocument([old]);
  assert.equal(data.cveData.age_days, 9);
  assert.equal(data.cveData.stale, false);
  assert.match(textOf(lines), /which was 9 day\(s\) old when this report was generated/);
  const staleOld = lan({ hosts: [], cveData: {
    generated_at: '2026-10-01T00:00:00Z', source: 'nvd', entry_count: 4000, age_days: 40, stale: true,
  } });
  assert.match(textOf((await summaryOf([staleOld])).lines), /The CVE data is past its freshness threshold \(40 days old\)/);
});

test('a TLS check that could not test every weak cipher family is a limit the summary states', async () => {
  /*
    The review of v2.0.18 (lan-core finding 4). The DEEP sweep's TLS check never
    offered RC4, 3DES, DES or EXPORT, since the engine's OpenSSL cannot, and
    nothing in the report said so for the sweep: the drawer's inspections had a
    callout, the sweep's results none. A host's empty weak-cipher row read as a
    refusal.
  */
  const untested = families => families.map(family => ({ family, reason: "this client's OpenSSL build cannot offer them" }));
  const report = lan({
    hosts: [
      { ip: '10.0.0.5', open_ports: [], ssl_cert: { ip: '10.0.0.5', port: 443, findings: [], cipher_audit: { weak: [], strong: [], families_not_tested: untested(['RC4', '3DES', 'DES', 'EXPORT']) } } },
      { ip: '10.0.0.6', open_ports: [], ssl_cert: { ip: '10.0.0.6', port: 8443, findings: [], cipher_audit: { weak: [], strong: [], families_not_tested: [] } } },
    ],
    tlsInspections: [{ target: '10.0.0.7', port: 9443, cipher_audit: { families_not_tested: untested(['NULL']) } }],
  });
  const text = textOf((await summaryOf([report])).lines);
  assert.match(text, /OFFICE LAN: the TLS check could not test every weak cipher family on 10\.0\.0\.5:443 \(RC4, 3DES, DES, EXPORT\), 10\.0\.0\.7:9443 \(NULL\)\./);
  assert.match(text, /no weak-cipher finding there does not mean the server refuses them/);
  assert.doesNotMatch(text, /10\.0\.0\.6:8443/);
  // Every family tested, or no cipher audit recorded: no line.
  const tested = lan({ hosts: [{ ip: '10.0.0.6', open_ports: [], ssl_cert: { port: 8443, findings: [], cipher_audit: { families_not_tested: [] } } }] });
  assert.doesNotMatch(textOf((await summaryOf([tested])).lines), /weak cipher family/);
});

test('a TLS 1.0/1.1 probe or HSTS request that did not complete is a limit the summary states', async () => {
  /*
    The review of v2.1.0 (host-ui-new finding 3). The card graded such a
    service A+, and nothing in the report said a probe got no answer: no
    TLS 1.0 finding read as TLS 1.0 refused, no HSTS finding as HSTS sent.
  */
  const RESET = { reason: 'connection dropped during handshake (ConnectionResetError)' };
  const cert = (over) => ({ port: 443, findings: [], cipher_audit: { families_not_tested: [] },
    deprecated_tls: { accepted: [], refused: [{ version: 'TLSv1.0' }, { version: 'TLSv1.1' }], untested: [] },
    hsts: { enabled: true, value: 'max-age=31536000', error: null }, ...over });
  const report = lan({
    hosts: [
      { ip: '192.0.2.30', open_ports: [{ port: 443 }], ssl_cert: cert({
        deprecated_tls: { accepted: [], refused: [], untested: [{ version: 'TLSv1.0', ...RESET }, { version: 'TLSv1.1', ...RESET }] },
        hsts: { enabled: null, value: null, error: 'URLError: timed out' } }) },
      { ip: '192.0.2.31', open_ports: [{ port: 443 }], ssl_cert: cert({}) },
      // The sweep's HSTS request timed out, and an inspection from the drawer read it later.
      { ip: '192.0.2.32', open_ports: [{ port: 443 }], ssl_cert: cert({ hsts: { enabled: null, value: null, error: 'URLError: timed out' } }) },
    ],
    tlsInspections: [{ target: '192.0.2.32', port: 443, hsts: { enabled: false, value: null, error: null } }],
  });
  const text = textOf((await summaryOf([report])).lines);
  assert.match(text, /OFFICE LAN: the TLS check could not complete every probe on 192\.0\.2\.30:443 \(TLSv1\.0, TLSv1\.1, HSTS\)\. /);
  assert.match(text, /so no finding there does not mean the server refuses TLS 1\.0 and 1\.1, or sends HSTS/);
  assert.doesNotMatch(text, /192\.0\.2\.3[12]:443/);
  // Every probe answered: no line.
  const clean = lan({ hosts: [{ ip: '192.0.2.31', open_ports: [{ port: 443 }], ssl_cert: cert({}) }] });
  assert.doesNotMatch(textOf((await summaryOf([clean])).lines), /could not complete every probe/);
});

test('a DEEP sweep that recorded no SMB reading on a host with 445 open is a limit the summary states', async () => {
  /*
    The review of v2.1.0 (docs-operator idea 2). A DEEP sweep from v2.0.18
    read no SMB signing or SMBv1, and a v2.1.0 one can miss them on a host
    that answered too late; either way no SMB finding read as a pass.
  */
  const deep = hosts => lan({ hosts, sweepScopes: [{ subnet: '192.0.2.0/24', scanMode: 'DEEP' }], credentialFree: true });
  const report = deep([
    host445('192.0.2.20'),
    host445('192.0.2.21', smbOf(false, null)),
    host445('192.0.2.22', smbOf(true, false)),
    { ...host445('192.0.2.23'), isSelf: true },
  ]);
  const text = textOf((await summaryOf([report])).lines);
  assert.match(text, /OFFICE LAN: the DEEP sweep did not record whether SMB signing is required or SMBv1 is accepted on 192\.0\.2\.20, 192\.0\.2\.21 \(SMBv1 only\), which had port 445 open\. No SMB finding there does not mean signing is required or SMBv1 is off\./);
  assert.doesNotMatch(text, /192\.0\.2\.2[23]/);
  // The drawer's SMB check read what the sweep did not.
  const drawer = deep([host445('192.0.2.20')]);
  drawer.rawData.smbEnums = [{ target: '192.0.2.20', signing_required: true, smbv1_enabled: false, shares: null }];
  assert.doesNotMatch(textOf((await summaryOf([drawer])).lines), /did not record whether SMB signing/);
  // A QUICK sweep never reads SMB: its scope already says what it ran.
  const quick = lan({ hosts: [host445('192.0.2.20')], sweepScopes: [{ subnet: '192.0.2.0/24', scanMode: 'QUICK' }] });
  assert.doesNotMatch(textOf((await summaryOf([quick])).lines), /did not record whether SMB signing/);
});

// ── Segmentation: the rule set's severity, not the engine's ─────────────────

test('a segmentation finding carries the rule set severity, or none', async () => {
  /*
    The context section printed `[${f.severity}]` from the engine, which sends
    rogue DHCP as HIGH. The rule set scores it 60, MEDIUM / SUSPECTED, and that
    is what FINDINGS prints -- so one PDF said both. An engine label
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

// ── The retest delta: what the baseline's sweep did not look for ────────────

/** A delta as `compareToBaseline` returns it; the database tests hold how each group is decided. */
const retestDelta = (over = {}) => ({
  still_open: [], newly_found: [], not_checked_then: [], no_longer_seen: [], not_rechecked: [],
  baseline_label: 'BEFORE THE FIX', baseline_at: '2026-12-01 10:00:00', baseline_unrecorded: false,
  baseline_gathered_at: '2026-12-01 09:40:00', baseline_gathered_from: 'sweep',
  baseline_sweep_mode: 'DEEP', baseline_kind: 'sweep', baseline_source: null, baseline_stopped: null,
  baseline_wifi_outages: null, baseline_cve_data: [], retest_cve_data: [], ...over,
});
const portIssue = (category, key, title) => ({
  fingerprint: `HOST|192.0.2.10|${category}|${key}`, subject_type: 'HOST', subject_id: '192.0.2.10',
  category, title, severity: 'HIGH', risk_score: 70,
});

/** The RETEST / REMEDIATION DELTA section alone, against a baseline chosen for the export. */
async function retestSection(retest) {
  const data = await assembleReportData([lan({ hosts: [] })], { baselineId: 1, baselineDelta: retest });
  const doc = new jsPDF();
  const lines = record(doc);
  installThaiText(doc);
  renderRetestDelta(createLayout(doc), data, { baselineId: 1 });
  return lines;
}

test('a finding on a port the baseline sweep did not probe is counted and listed apart from NEWLY FOUND', async () => {
  /*
    A DEEP retest from v2.0.17 found a service on port 3000 that a DEEP
    baseline from v2.0.16 never asked about, and the section printed it as
    NEWLY FOUND SINCE THE BASELINE.
  */
  const lines = await retestSection(retestDelta({
    newly_found: [portIssue('exposed_service', '3306', 'MySQL reachable')],
    not_checked_then: [portIssue('service_cve', '3000', 'Web server on 3000 matches a known CVE')],
  }));
  const texts = lines.map(l => l.text);
  // Its own column in the counts, the header on one line, after the four there were.
  const header = ['NO LONGER SEEN', 'STILL OPEN', 'NEWLY FOUND', 'NOT RE-CHECKED', 'NOT CHECKED IN THE BASELINE'];
  assert.deepEqual(texts.filter(t => header.includes(t)), header);
  const counts = lines.filter(l => l.font === 'courier' && l.size === 18).map(l => l.text);
  assert.deepEqual(counts, ['0', '0', '1', '0', '1']);

  // Its own group, next to NEWLY FOUND, each finding in one of them.
  const at = t => texts.indexOf(t);
  const newly = at('NEWLY FOUND SINCE THE BASELINE (1)');
  const apart = at('NOT CHECKED IN THE BASELINE (1)');
  const gone = at('NO LONGER SEEN (0)');
  assert.ok(newly >= 0 && apart > newly && gone > apart, `groups out of order: ${newly}, ${apart}, ${gone}`);
  assert.ok(at('MySQL reachable') > newly && at('MySQL reachable') < apart, 'the new finding is not under NEWLY FOUND');
  const unprobed = at('Web server on 3000 matches a known CVE');
  assert.ok(unprobed > apart && unprobed < gone, 'the unprobed one is not in its own group');

  // And the reader is told why it is apart.
  assert.match(textOf(lines), /listed apart from NEWLY FOUND because nobody looked for it then/);
  assert.deepEqual(overrun(lines), []);
  assert.deepEqual(lines.rects.filter(r => r.right > r.pageWidth - MARGIN + SLACK), []);
});

test('an empty NOT CHECKED IN THE BASELINE says whether the baseline sweep could be told', async () => {
  // Nothing new apart from what the baseline sweep did not look for.
  const only = textOf(await retestSection(retestDelta({
    not_checked_then: [portIssue('exposed_service', 'udp/1900', 'UPnP answers')],
  })));
  assert.match(only, /NEWLY FOUND SINCE THE BASELINE \(0\) Nothing was observed that the baseline did not already hold, apart from what it did not look for or did not read \(below\)\./);

  const known = textOf(await retestSection(retestDelta({ baseline_sweep_mode: 'QUICK' })));
  assert.match(known, /NOT CHECKED IN THE BASELINE \(0\) Nothing was observed on a port the baseline's sweep is not known to have probed, by an SMB or TLS check or a check the operator runs by hand that its archive shows did not run on a port it lists open, on a host its archive names as not probed, or among the CVEs on a port it lists open where it did not read what the match rests on\./);
  assert.match(known, /NEWLY FOUND SINCE THE BASELINE \(0\) Nothing was observed that the baseline did not already hold\. /);

  // A sweep whose row is gone: what it lacks is new, as before, unless its own record says it was not read.
  const unknown = textOf(await retestSection(retestDelta({ baseline_sweep_mode: null })));
  assert.match(unknown, /NOT CHECKED IN THE BASELINE \(0\) The baseline does not name a LAN sweep this computer holds a record of, so which ports it probed cannot be told: every finding it does not hold is under NEWLY FOUND, unless its own record shows that it did not read what a CVE match rests on\./);
});

test("the retest section dates the baseline by when its data was gathered, and by when it was recorded where that differs", async () => {
  /*
    From the review of v2.1.2 (deliverables L7). It printed "taken" and the
    time the baseline was recorded, so a sweep four weeks old, recorded on the
    day of the retest, read as taken that day. Midday UTC, so the local date is
    the same in any zone from UTC-11 to UTC+11.
  */
  const TIME = '\\d\\d:\\d\\d UTC[+-]\\d\\d:\\d\\d';
  const opening = async over => {
    const text = textOf(await retestSection(retestDelta({ baseline_at: '2026-12-29 12:00:00', ...over })));
    assert.doesNotMatch(text, /taken/);
    return text.slice(text.indexOf('Compared against baseline'), text.indexOf(': the findings of the archive'));
  };
  // "Ended", not "completed": HALT records the time too.
  assert.match(await opening({ baseline_gathered_at: '2026-12-01 12:00:00', baseline_gathered_from: 'sweep' }),
    new RegExp(`^Compared against baseline "BEFORE THE FIX", from a sweep that ended 2026-12-01 ${TIME}, recorded as a baseline 2026-12-29 ${TIME}$`));
  assert.match(await opening({ baseline_gathered_at: Date.UTC(2026, 11, 1, 12), baseline_gathered_from: 'archive' }),
    new RegExp(`^Compared against baseline "BEFORE THE FIX", from an archive saved 2026-12-01 ${TIME}, recorded as a baseline 2026-12-29 ${TIME}$`));
  // Recorded the same minute: one time.
  assert.match(await opening({ baseline_gathered_at: '2026-12-29 12:00:20', baseline_gathered_from: 'sweep' }),
    new RegExp(`^Compared against baseline "BEFORE THE FIX", from a sweep that ended 2026-12-29 ${TIME}$`));
  // Neither held: said, not guessed.
  assert.match(await opening({ baseline_gathered_at: null, baseline_gathered_from: null }),
    new RegExp(`^Compared against baseline "BEFORE THE FIX", recorded as a baseline 2026-12-29 ${TIME}; when its data was gathered cannot be told, as this computer holds neither its archive nor the time its sweep ended$`));
});

test('the retest key names the pair that is one issue, the TLS check a baseline did not run, and a port found closed', async () => {
  // From the review of v2.1.2 (deliverables M1; host-ui-diff findings 5 and 6).
  const lines = await retestSection(retestDelta());
  const text = textOf(lines);
  assert.match(text, /A port-only Telnet, Redis or MySQL finding and the service check's finding that proved the problem on the same host and port are one issue: seen on both visits, it is STILL OPEN whichever visit ran the check/);
  assert.match(text, /a TLS finding on a host and port the baseline's archive lists open but holds no TLS record for \(QUICK and STEALTH inspect no TLS; DEEP inspects only a host's first HTTPS port\)/);
  assert.match(text, /any service CVE or finding of a service check \(SMB, TLS, a web file, Telnet, Redis\) where a retest sweep that saw the host probed its port and found it closed/);
  assert.deepEqual(overrun(lines), []);
});

test('the retest key says what has to be read again before an issue is NO LONGER SEEN, and that a check run by hand does not show it gone', async () => {
  // From the review of v2.1.4 (retest report, MEDIUM 1 and 2, LOW 1 and 6).
  const lines = await retestSection(retestDelta());
  const text = textOf(lines);
  assert.match(text, /a rogue access point where it was scored again while heard together with the network it was compared with;/);
  assert.match(text, /a service CVE only where such a sweep read the product again with another version, against CVE data that is no older and not much smaller than the baseline's, or, for an advisory inferred from the Windows version, where a DEEP sweep read that version again;/);
  assert.match(text, /what the finding rests on was not read again \(a service that did not state its version, or stated the same one; an access point whose security was not read; a rogue access point heard without the network it was compared with\)/);
  assert.match(text, /A check run by hand \(INSPECT, WEB EXPOSURE, the SMB drawer\) that ran again and found nothing also leaves its finding there while the port is open/);
  // It said nothing had looked again, of a check the operator had just run again.
  assert.doesNotMatch(text, /nothing in this document looked again/);
  assert.match(text, /So is one CVE on one host and port that the two visits filed under different evidence/);
  assert.deepEqual(overrun(lines), []);
});

test('the retest section shows the CVE data of both sides, and what a gap between them means', async () => {
  // Midday UTC, so the local date is the same in every zone tested.
  const data = (month, day, entries) => ({ at: Date.UTC(2026, month, day, 12), entries });
  const shown = async (before, now) => {
    const lines = await retestSection(retestDelta({ baseline_cve_data: before, retest_cve_data: now }));
    assert.deepEqual(overrun(lines), []);
    return textOf(lines);
  };
  const BASELINE_SHORT = /The baseline's CVE data does not cover this document's/;
  const NOW_SHORT = /This document's CVE data does not cover the baseline's/;
  const older = await shown([data(10, 1, 41000)], [data(11, 20, 41500), data(11, 20, 41500)]);
  assert.match(older, /CVE DATA AT THE BASELINE CVE DATA IN THIS DOCUMENT 2026-11-01 \(41,000 entries\) 2026-12-20 \(41,500 entries\)/);
  assert.match(older, BASELINE_SHORT);
  assert.doesNotMatch(older, NOW_SHORT);
  const newer = await shown([data(11, 20, 41500)], [data(10, 1, 41000)]);
  assert.match(newer, NOW_SHORT);
  assert.doesNotMatch(newer, BASELINE_SHORT);
  const same = await shown([data(11, 20, 41500)], [data(11, 20, 41490)]);
  assert.doesNotMatch(same, /does not cover/);
  assert.match(await shown([{ at: null, entries: null }], [data(11, 20, 41500)]), /IN THIS DOCUMENT not recorded 2026-12-20/);
  // No LAN archive on either side: nothing to show.
  assert.doesNotMatch(await shown([], []), /CVE DATA/);
});

test('the retest section says what NEWLY FOUND cannot show: a version not read, an access point not heard, a Wi-Fi outage', async () => {
  const lines = await retestSection(retestDelta({ baseline_kind: 'survey', baseline_sweep_mode: null, baseline_wifi_outages: { count: 2, seconds: 4500 } }));
  const text = textOf(lines);
  assert.match(text, /THE BASELINE'S WI-FI WAS NOT SCANNING FOR PART OF ITS SURVEY It was not scanning for 1 h 15 min, in 2 stretch\(es\)\. An access point passed then was not heard, so its findings are listed below as NEWLY FOUND although nobody was listening there at the time\./);
  assert.match(text, /One on an access point that survey never heard is under NEWLY FOUND\./);
  const wifiBox = async o => textOf(await retestSection(retestDelta({ baseline_kind: 'survey', baseline_sweep_mode: null, baseline_wifi_outages: o })));
  assert.match(await wifiBox({ count: 1, seconds: 4500, unsure: 120 }), /WI-FI WAS NOT SCANNING .* in 1 stretch\(es\)\. For another 2 minute\(s\) it is not known whether it was scanning\. An access point passed then was not heard/);
  const maybe = await wifiBox({ count: 0, seconds: 0, unsure: 120 });
  assert.match(maybe, /WI-FI MAY NOT HAVE BEEN SCANNING FOR PART OF ITS SURVEY For 2 minute\(s\) it is not known whether it was scanning\. An access point passed then may not have been heard/);
  assert.doesNotMatch(maybe, /nobody was listening|0 stretch/);
  assert.match(text, /On Wi-Fi, NEWLY FOUND does not mean an access point was absent at the baseline/);
  assert.match(text, /a CVE on a port the baseline lists open where it did not read another version of the product/);
  assert.deepEqual(overrun(lines), []);
  const texts = lines.map(l => l.text);
  assert.ok(texts.findIndex(t => t.startsWith("THE BASELINE'S WI-FI WAS NOT")) < texts.indexOf('NO LONGER SEEN'), 'said after the counts');
  assert.doesNotMatch(textOf(await retestSection(retestDelta())), /WI-FI WAS NOT SCANNING/);
});

test("the retest section says why a baseline's data cannot be dated from what the baseline names", async () => {
  /*
    From the review of v2.1.3 (item 4). Every baseline that could not be dated
    spoke of "its sweep", one recorded from a survey too, and one recorded from
    a host report was said to have no archive here while its archive was here.
    A baseline recorded from v2.1.4 names its archive and keeps its time.
  */
  const why = async over => {
    const text = textOf(await retestSection(retestDelta({ baseline_gathered_at: null, baseline_gathered_from: null, ...over })));
    return text.slice(text.indexOf('cannot be told, as '), text.indexOf(': the findings of the archive'));
  };
  assert.equal(await why({ baseline_kind: 'sweep' }), 'cannot be told, as this computer holds neither its archive nor the time its sweep ended');
  assert.equal(await why({ baseline_kind: 'survey' }), 'cannot be told, as this computer no longer holds the archive of its survey');
  assert.equal(await why({ baseline_kind: null }), 'cannot be told, as this baseline does not name the sweep or survey it came from');
  assert.equal(await why({ baseline_kind: 'host', baseline_source: { kind: 'host', archive_id: 'NODE-192-0-2-80-1', saved_at: null } }),
    'cannot be told, as the archive it was recorded from records no time');
});

test("a baseline from a sweep that was stopped is said to be stopped, before the counts", async () => {
  /*
    From the review of v2.1.3 (item 5). A baseline recorded from a sweep HALT
    stopped holds nothing about the addresses the sweep never reached, and the
    section said only when the sweep ended.
  */
  const lines = await retestSection(retestDelta({ baseline_stopped: { reached: 150, planned: 230 } }));
  assert.match(textOf(lines), /THE BASELINE'S SWEEP WAS STOPPED BEFORE IT FINISHED It was stopped after 150 of 230 planned address\(es\)\. The baseline holds nothing about an address its sweep never reached, so a finding on such a host is listed below as NEWLY FOUND although nobody looked there then\. A host its archive names as not probed \(the probe failed\) is under NOT CHECKED IN THE BASELINE instead\./);
  const texts = lines.map(l => l.text);
  assert.ok(texts.indexOf("THE BASELINE'S SWEEP WAS STOPPED BEFORE IT FINISHED") < texts.indexOf('NO LONGER SEEN'), 'said after the counts');
  assert.deepEqual(overrun(lines), []);

  // Stopped before it restated a figure, and with no row to read its failed hosts against.
  const unknown = textOf(await retestSection(retestDelta({ baseline_stopped: { reached: null, planned: null }, baseline_sweep_mode: null })));
  assert.match(unknown, /BEFORE IT FINISHED How many addresses it had reached before the stop was not recorded\. The baseline holds nothing about/);
  assert.doesNotMatch(unknown, /A host its archive names as not probed/);
  // Not stopped: nothing to say.
  assert.doesNotMatch(textOf(await retestSection(retestDelta())), /STOPPED BEFORE IT FINISHED/);
});

test('the retest key names the checks run by hand, a host not probed, and that hosts are matched by address', async () => {
  // From the review of v2.1.3 (items 1, 2 and 5).
  const lines = await retestSection(retestDelta());
  const text = textOf(lines);
  assert.match(text, /a finding of a check the operator runs by hand \(INSPECT, WEB EXPOSURE, the SMB drawer's share check\) on a host and port the baseline's archive lists open but holds no record of that check for/);
  assert.match(text, /any finding on a host the baseline's archive names as not probed, any finding on a host missing from the record of a sweep too large for the baseline to keep whole, or a finding on an access point the baseline heard without reading what the finding rests on \(.*?\): it is listed apart from NEWLY FOUND/);
  assert.match(text, /or the address answered with another MAC address than at the baseline, so it may be another device\./);
  assert.match(text, /Hosts are matched by address, not by device: a host given another address since the baseline \(a new DHCP lease\) appears at its new address as NEWLY FOUND/);
  assert.deepEqual(overrun(lines), []);
});

test('a retest group past 60 rows says where the rest are', async () => {
  /*
    Review of v2.1.3, retest-report idea 2. "N further row(s) in this group
    are not printed", and they were printed nowhere: 258 of 318 STILL OPEN.
  */
  const many = Array.from({ length: 65 }, (_, i) =>
    portIssue('exposed_service', String(2000 + i), `Service on port ${2000 + i} reachable`));
  const one = await retestSection(retestDelta({ still_open: many }));
  assert.match(textOf(one), /5 further row\(s\) in this group are not printed\. Every row of every group is in the RETEST CSV \(EXPORT menu, under DATA, with this baseline selected\)\./);
  assert.ok(one.some(l => l.text.includes('Service on port 2059 reachable')), 'the 60th row is not printed');
  assert.ok(!one.some(l => l.text.includes('Service on port 2060 reachable')), 'the 61st row is printed');
  assert.deepEqual(overrun(one), []);

  // A document of several archives: the CSV is made from one, and says so.
  const data = await assembleReportData([lan({ hosts: [] }), lan({ hosts: [] })], { baselineId: 1, baselineDelta: retestDelta({ still_open: many }) });
  const doc = new jsPDF();
  const several = record(doc);
  renderRetestDelta(createLayout(doc), data, { baselineId: 1 });
  assert.match(textOf(several), /5 further row\(s\) in this group are not printed\. The RETEST CSV \(EXPORT menu, under DATA, with this baseline selected\) lists every row for one archive at a time, comparing that archive alone with the baseline\./);
  assert.deepEqual(overrun(several), []);

  // Under the cap, nothing is said.
  assert.doesNotMatch(textOf(await retestSection(retestDelta({ still_open: many.slice(0, 60) }))), /further row|RETEST CSV/);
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
  for (const heading of ['POSITIONS', 'NETWORKS: ', 'SURVEY COVERAGE']) {
    assert.ok(!lines.some(l => l.text.includes(heading)), `${heading} is printed, or listed in the contents`);
  }
  for (const claim of [
    'NO ROGUE-AP INDICATORS', 'WPS WAS NOT ASSESSED', 'No access point in this export',
    'ROGUE AP / EVIL TWIN METHODOLOGY', 'POSITION ESTIMATION', 'SIGNAL MODEL AND UNCERTAINTY',
    '802.11', 'radio range', 'not beaconing during the survey', 'SURVEY COVERAGE',
    'BSS Load element', 'rogue-AP reporting threshold', 'advertise WPS',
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
  assert.match(text, /Placed with its device 2 D/, 'POSITIONS does not count the pooled networks');
  // The appendix names the method's version and the device rule. The archive
  // recorded none (saved before v2.1.1), so it says this build's is described.
  assert.match(text, new RegExp(`Position method not recorded \\(saved before v2\\.1\\.1\\)\\. The method described below is this build's, version ${LOCALIZATION_VERSION}`));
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
  for (const heading of ['POSITIONS', 'FINDINGS']) {
    assert.ok(lines.some(l => l.text === heading && l.size > 12), `${heading} is not printed`);
  }
  // Checked and found nothing is said, and not as proof.
  assert.match(text, /No access point scored above the rogue-AP reporting threshold/);
  assert.match(text, /this is not proof none was present/);
  assert.ok(!text.includes('CVE DATA VINTAGE'), 'a survey with no host is told the vintage of its CVE matches');
  assert.ok(!text.includes('CVE findings are matched from service banners'), 'the appendix explains CVE matching');
  assert.ok(text.includes('BSS Load element'), 'the wireless limitations are still stated');
  assert.deepEqual(tileValues(lines), { aps: '1', nodes: 'N/A' });
});

// ── The cover on its artwork ─────────────────────────────────────────────────

/**
 * Render only the cover, on the real artwork.
 *
 * Every other test here takes the fallback cover, because Node has no `Image`.
 * This one stands in a loader that hands over the bundled JPEG, so the page is
 * laid out the way an export in the app lays it out. Records each rectangle
 * with its fill and each line with its colour.
 */
async function coverOnArtwork(reports) {
  const jpeg = `data:image/jpeg;base64,${readFileSync('public/report/lockon-ewac-report.jpg').toString('base64')}`;
  const { Image: noImage, document: noDocument } = globalThis;
  globalThis.Image = class {
    set src(_) { setTimeout(() => this.onload?.(), 0); }
  };
  globalThis.document = {
    createElement: () => ({ getContext: () => ({ drawImage() {} }), toDataURL: () => jpeg }),
  };
  try {
    const data = await assembleReportData(reports, NO_BASELINE);
    const doc = new jsPDF();
    const rects = [];
    const rect = doc.rect.bind(doc);
    doc.rect = (x, y, w, h, style, ...rest) => {
      rects.push({ x, y, w, h, style, fill: doc.getFillColor() });
      return rect(x, y, w, h, style, ...rest);
    };
    const texts = [];
    const text = doc.text.bind(doc);
    doc.text = (t, x, y, opts, ...rest) => {
      const s = Array.isArray(t) ? t.join(' ') : String(t);
      const w = doc.getTextWidth(Array.isArray(t) ? t[0] : s);
      const align = opts && typeof opts === 'object' ? opts.align : undefined;
      const left = align === 'center' ? x - w / 2 : align === 'right' ? x - w : x;
      texts.push({ text: s, y, left, right: left + w, size: doc.getFontSize(), color: doc.getTextColor() });
      return text(t, x, y, opts, ...rest);
    };
    await renderCoverPage({ doc, data, reportIdStr: 'R-TEST' });
    return { rects, texts };
  } finally {
    globalThis.Image = noImage;
    globalThis.document = noDocument;
  }
}

test('on the artwork, the provenance banners sit on the photograph and cover none of its text', async () => {
  /*
    The banners were drawn under the identification panel. On the artwork that
    band holds the strapline ("LOCKON: Built by Heart. Driven by Efficiency",
    263..271 mm) and the classification line (279), and the red bar starts at
    285: a simulated report's banner covered the strapline and ended on the bar.

    Measured from the artwork: the title panel ends at 123.1 mm, the photograph
    at 194, the identification panel's rule starts at 207. The biggest stack is
    a mixed import over mixed simulated data.
  */
  const cases = [
    [wifi([], { simulated: true })],
    [wifi([], { origin: 'IMPORTED' }), wifi([], { simulated: true }), wifi([])],
  ];
  for (const reports of cases) {
    const { rects, texts } = await coverOnArtwork(reports);
    // The amber fill (234, 179, 8), which jsPDF hands back rounded through 0..1.
    const amber = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16))
      .every((c, k) => Math.abs(c - [234, 179, 8][k]) <= 2);
    const banners = rects.filter(r => r.style === 'F' && amber(r.fill));
    assert.ok(banners.length >= 1, 'no banner drawn');
    for (const b of banners) {
      assert.ok(b.y >= 123.1, `a banner starts at ${b.y.toFixed(1)} mm, inside the title panel`);
      assert.ok(b.y + b.h <= 194, `a banner ends at ${(b.y + b.h).toFixed(1)} mm, past the photograph`);
    }
    assert.ok(texts.some(t => t.text.includes('SIMULATED DATA !!')), 'the simulated banner has no title');
  }
});

test('on the artwork, the simulated marker is legible on the red bar and clear of the integrity stamp', async () => {
  const { texts } = await coverOnArtwork([wifi([], { simulated: true })]);
  const marker = texts.find(t => t.text === 'SIMULATED DATA // NOT FIELD-VERIFIED');
  assert.ok(marker, 'the marker is not printed');
  // The bar runs from 285.4 to the foot of the page; the line sits inside it.
  assert.ok(marker.y - 0.72 * marker.size * 0.3528 >= 285.4 && marker.y <= 297, `marker at ${marker.y} mm is not inside the red bar`);
  assert.equal(marker.color.toLowerCase(), '#ffffff', 'amber on the red bar cannot be read');
  assert.ok(marker.right <= 210 - MARGIN + SLACK, 'the marker runs past the margin');

  // integrityStamp.ts writes the stamp at x 35, y 292 on the cover, after this.
  const doc = new jsPDF();
  doc.setFont('courier', 'bold');
  doc.setFontSize(6.5);
  const stampRight = 35 + doc.getTextWidth('PRE-STAMP SHA-256 0123456789ABCDEF');
  assert.ok(marker.left > stampRight + 2, `the marker starts at ${marker.left.toFixed(1)} mm, over the stamp that ends at ${stampRight.toFixed(1)}`);
});
