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

/** Record every line drawn, with its page and horizontal extent in mm. */
function record(doc) {
  const lines = [];
  const original = doc.text.bind(doc);
  doc.text = (text, x, y, opts, ...rest) => {
    const page = doc.internal.getCurrentPageInfo().pageNumber;
    const pageWidth = doc.internal.pageSize.getWidth();
    const align = opts && typeof opts === 'object' ? opts.align : undefined;
    for (const raw of Array.isArray(text) ? text : String(text).split('\n')) {
      const s = String(raw);
      const w = doc.getTextWidth(s);
      const left = align === 'center' ? x - w / 2 : align === 'right' ? x - w : x;
      lines.push({ text: s, page, y, left, right: left + w, pageWidth, size: doc.getFontSize() });
    }
    return original(text, x, y, opts, ...rest);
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

async function summaryOf(reports) {
  const data = await assembleReportData(reports, NO_BASELINE);
  const doc = new jsPDF();
  const lines = record(doc);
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
