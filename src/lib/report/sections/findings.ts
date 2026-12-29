/**
 * FINDINGS: every finding at MEDIUM or above, grouped by issue, one row per
 * affected network or host; LOW and INFO counted.
 *
 * This replaces three sections that listed the same networks three times.
 * PRIORITISED FINDINGS printed one row per finding (540 rows, 17 pages on a
 * 545-network survey), ROGUE AP / EVIL TWIN printed each flagged access point
 * again with a table of its indicators, and WPS EXPOSURE printed every WPS
 * network again. A group now carries its severity, score, confidence, the
 * rule's reason and the remedy once, and each row carries only what differs:
 * the network, where it is, and the evidence particular to it -- the rogue
 * indicators, the stations seen on an open network, the CVE on a port.
 *
 * LOW and INFO are counted by issue rather than listed. They are real and
 * they are in the CSV, row by row; in a document a network owner reads they
 * were most of the pages and none of the decisions.
 */
import autoTable from 'jspdf-autotable';
import { apsOf, ascii, dedupeApsByBssid, hostsOf, isWirelessReport, surveyKindsOf, wpsMeasured } from '../archive';
import { rogueVerdictOf } from '../../apRisk';
import { coordinatePair, finiteNumber } from '../../numbers';
import { formatCoord, isMovingWithRig, movingLabelOf } from '../../position';
import type { Finding, Severity } from '../../riskEngine';
import { SEVERITY_RGB } from '../../severityStyle';
import { geometry, TABLE_MARGIN } from '../geometry';
import type { ReportData } from '../assemble';
import type { PdfLayout } from '../layout';
import {
  confidenceLabel, groupFindings, groupsAtLeast, scoreRange, subjectNoun, type FindingGroup,
} from '../findingGroups';
import { positionCodeCell } from '../positionCodes';
import { surveyedAps } from './positions';

/** Said once over every rogue-AP group: SUSPECTED is not an accusation. */
export const ROGUE_GROUP_NOTE = 'Found by comparing the beacons of access points that share a network name. It is not an accusation: a WPA2/WPA3 transition deployment, a mesh node, a phone hotspot named after the office network or a neighbour can each score. Locate the device and confirm whether it is authorised before acting.';

/** A position on one line: "13.75012, 100.50034 +/-85 m". */
export function positionLine(ap: any): string {
  if (!ap) return 'n/r';
  if (isMovingWithRig(ap)) return movingLabelOf(ap);
  const pair = coordinatePair(ap?.latitude, ap?.longitude);
  if (!pair) return 'no position';
  const r = finiteNumber(ap?.location_error_m);
  return `${formatCoord(pair.lat, pair.lon)} ${r === null || r < 0 ? '(no radius)' : `+/-${r >= 10 ? Math.round(r) : r.toFixed(1)} m`}`;
}

/** What is particular to this network's finding, beyond the group's issue. */
function apEvidence(f: Finding, ap: any): string {
  if (!ap) return '';
  const stations = typeof ap.connected_stations === 'number' ? `${ap.connected_stations} station(s) associated when heard` : '';
  if (f.category === 'rogue_ap') {
    const { indicators, heuristicOnly } = rogueVerdictOf(ap);
    const score = typeof ap.rogue_score === 'number' ? `Indicator score ${ap.rogue_score}` : '';
    const reasons = heuristicOnly
      ? 'SSID/encryption split only (archive predates indicator scoring)'
      : indicators.length
        ? indicators.map(i => `${i.code}${i.weight ? ` (${i.weight})` : ''}: ${String(i.detail ?? '').replace(/\.\s*$/, '')}`).join('; ')
        : 'no indicator detail recorded: unsubstantiated until re-observed';
    return [score, reasons, stations].filter(Boolean).join('. ');
  }
  if (f.category === 'encryption') {
    return [[ap.encryption, ap.cipher].filter(Boolean).join(' '), stations].filter(Boolean).join('; ');
  }
  if (f.category === 'wps') return [ap.encryption, ap.wps_version ? `WPS ${ap.wps_version}` : ''].filter(Boolean).join(', ');
  return '';
}

function ssidCell(ap: any): string {
  if (!ap) return 'unknown';
  if (ap.ssid) return ap.ssid;
  const sibling = typeof ap.device_named_ssid === 'string' && ap.device_named_ssid.trim() ? `, device of ${ap.device_named_ssid}` : '';
  return `<hidden${sibling}>`;
}

export function renderFindings(layout: PdfLayout, data: ReportData): void {
  const { doc, tocEntries, fit, paragraph, callout } = layout;
  const { allFindings, reportsArray } = data;
  const kinds = surveyKindsOf(reportsArray);

  doc.addPage('a4', 'portrait');
  tocEntries.push({ title: 'FINDINGS', page: (doc as any).internal.getNumberOfPages() });
  let y = layout.sectionHeading('FINDINGS');
  const geo = geometry(doc);

  if (allFindings.length === 0) {
    const coverage = [
      kinds.wireless ? 'SURVEY COVERAGE for where the survey went' : '',
      kinds.lan ? 'SUBNET SWEEP COVERAGE for how many addresses were probed' : '',
    ].filter(Boolean).join(', ');
    y = callout(
      y,
      'NO FINDINGS WERE RAISED',
      `The rule set raised no finding against anything in this export. That is a statement about what was observed, not about the security of the environment: see ${coverage ? `${coverage} and ` : ''}the appendix for what this ${kinds.wireless ? 'equipment' : 'tool'} was able to test.`,
      [240, 253, 244], [16, 185, 129], [13, 148, 136],
    );
  }

  const groups = groupFindings(allFindings);
  const listed = groupsAtLeast(groups, 'MEDIUM');
  const counted = groups.filter(g => !listed.includes(g));

  // Lookups for a row: the access point (best-placed sighting), the host's name.
  const apBy = new Map<string, any>();
  for (const { ap } of surveyedAps(reportsArray)) apBy.set(String(ap?.bssid ?? '').toUpperCase(), ap);
  const hostName = new Map<string, string>();
  for (const r of reportsArray) for (const h of hostsOf(r)) if (h?.ip && h?.hostname) hostName.set(String(h.ip), String(h.hostname));

  if (listed.length > 0) {
    y = paragraph(
      ascii(`${listed.reduce((n, g) => n + g.findings.length, 0)} finding(s) at MEDIUM or above, in ${listed.length} issue(s), worst first. Each issue states its reason and remedy once; each row is one affected ${kinds.wireless ? 'network' : 'host'}. SEVERITY is how serious the issue would be, CONFIDENCE how sure this tool is that it is real.${kinds.wireless ? ' Pos. carries the position codes explained under POSITIONS.' : ''}`),
      y, { size: 8.5, color: [60, 60, 60], lead: 3.9 },
    );
    y += 2;
  }

  for (const g of listed) y = renderGroup(layout, g, y, apBy, hostName);

  // ── LOW and INFO: counted, not listed ──
  if (counted.length > 0) {
    y = fit(y + 2, 30);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(0, 0, 0);
    doc.text('LOWER SEVERITY (COUNTED, NOT LISTED)', geo.left, y);
    autoTable(doc, {
      startY: y + 2.5,
      head: [['Severity', 'Issue', 'Affected', 'Confidence']],
      body: counted.map(g => [g.severity, ascii(g.issueVaries ? `${g.issue} and similar` : g.issue), subjectNoun(g.subjectType, g.findings.length), confidenceLabel(g)]),
      theme: 'grid',
      headStyles: { fillColor: [71, 85, 105], textColor: 255, fontSize: 7.5 },
      styles: { fontSize: 7.5, cellPadding: 1.5, overflow: 'linebreak', textColor: [0, 0, 0] },
      columnStyles: { 0: { cellWidth: 18, fontStyle: 'bold' }, 2: { cellWidth: 28 }, 3: { cellWidth: 40 } },
      margin: TABLE_MARGIN,
      didParseCell: cell => {
        if (cell.section !== 'body' || cell.column.index !== 0) return;
        const level = cell.cell.text[0] as Severity;
        if (SEVERITY_RGB[level]) cell.cell.styles.textColor = SEVERITY_RGB[level];
      },
    });
    y = (doc as any).lastAutoTable.finalY + 3;
    // The CSV names each finding on its network's or host's row. It carries no
    // reason, and a remedy only for the finding a survey row is filed under
    // (WHAT_TO_DO); the LAN CSV has none. This said it carried both for each.
    y = paragraph(
      'The archive\'s CSV export lists each of these with its network or host (FINDINGS column). The reason and remedy for each are shown on screen.',
      y, { size: 7.5, color: [110, 110, 110] },
    );
  }

  // ── Checked, and what a reader may not read into silence ──
  if (kinds.wireless) {
    const notes: string[] = [];
    if (!groups.some(g => g.category === 'rogue_ap')) {
      notes.push('No access point scored above the rogue-AP reporting threshold. The check compares the beacons of access points sharing a name; a careful clone can score below it, and hidden names are not grouped, so this is not proof none was present.');
    }
    const aps = dedupeApsByBssid(reportsArray.filter(isWirelessReport).flatMap(r => apsOf(r)));
    const measured = aps.filter(wpsMeasured).length;
    const advertised = allFindings.filter(f => f.category === 'wps').length;
    notes.push(measured === 0
      ? `WPS was not assessed: none of the ${aps.length} network(s) has a WPS reading, so nothing here says WPS is off.`
      : `${advertised} network(s) advertise WPS. Of the ${aps.length} network(s) in this report, ${measured} had their beacons read for WPS${measured < aps.length ? `; the other ${aps.length - measured} are unmeasured, not WPS-free` : ''}.`);
    y += 2;
    for (const n of notes) y = paragraph(ascii(n), fit(y, 8), { size: 7.5, color: [110, 110, 110], lead: 3.4 }) + 1;
  }
}

function renderGroup(
  layout: PdfLayout,
  g: FindingGroup,
  start: number,
  apBy: Map<string, any>,
  hostName: Map<string, string>,
): number {
  const { doc, fit, paragraph } = layout;
  const geo = geometry(doc);
  // Heading, its two lines of explanation and the first rows together.
  let y = fit(start + 2, 30);

  const [r, gr, b] = SEVERITY_RGB[g.severity];
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(r, gr, b);
  doc.text(g.severity, geo.left, y);
  const sevW = doc.getTextWidth(`${g.severity}  `);
  // Severity, issue, then how many: the order a reader (and a copy-paste) takes them in.
  const count = subjectNoun(g.subjectType, g.findings.length);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  const countW = doc.getTextWidth(count);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(0, 0, 0);
  const title = doc.splitTextToSize(ascii(g.issue), geo.contentWidth - sevW - countW - 4) as string[];
  doc.text(title, geo.left + sevW, y);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(80, 80, 80);
  doc.text(count, geo.right, y, { align: 'right' });
  y += 4.2 * title.length;

  const why = g.category === 'rogue_ap' ? ROGUE_GROUP_NOTE : g.rationale;
  y = paragraph(
    ascii(`${scoreRange(g)}, ${confidenceLabel(g)}.${why ? ` Why: ${why}` : ''}`),
    y, { size: 7.5, color: [80, 80, 80], lead: 3.3 },
  );
  y = paragraph(ascii(`Fix: ${g.remediation}`), y, { size: 7.5, color: [30, 41, 59], lead: 3.3 });

  const isAp = g.subjectType === 'AP';
  const rows = g.findings.map(f => {
    if (isAp) {
      const ap = apBy.get(String(f.subject_id).toUpperCase());
      return [
        ascii(ssidCell(ap)),
        ascii(f.subject_id),
        ap?.channel != null ? String(ap.channel) : '-',
        ascii(positionLine(ap)),
        ap ? positionCodeCell(ap) : '',
        ascii([g.issueVaries ? f.title.split(' — ')[0] : '', apEvidence(f, ap), g.rationale === null && f.category !== 'rogue_ap' ? f.rationale : ''].filter(Boolean).join('. ')),
      ];
    }
    return [
      ascii(f.subject_id),
      ascii(hostName.get(String(f.subject_id)) ?? '-'),
      ascii([g.issueVaries ? f.title.split(' — ')[0] : '', g.rationale === null ? f.rationale : ''].filter(Boolean).join('. ') || f.title.split(' — ')[0]),
    ];
  });

  autoTable(doc, {
    startY: y + 1,
    head: [isAp
      ? ['Network', 'BSSID', 'Ch', 'Position (95% radius)', 'Pos.', 'Evidence']
      : ['Host', 'Name', 'Finding']],
    body: rows,
    theme: 'grid',
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7 },
    styles: { fontSize: 7, cellPadding: 1.2, overflow: 'linebreak', textColor: [0, 0, 0] },
    columnStyles: isAp
      ? {
        0: { cellWidth: 34 },
        1: { cellWidth: 27, font: 'courier', fontSize: 6.5 },
        2: { cellWidth: 8, halign: 'center' },
        3: { cellWidth: 41, font: 'courier', fontSize: 6.5 },
        4: { cellWidth: 10, halign: 'center', font: 'courier', fontStyle: 'bold' },
        5: { cellWidth: 58 },
      }
      : {
        0: { cellWidth: 32, font: 'courier', fontSize: 6.5 },
        1: { cellWidth: 36 },
        2: { cellWidth: 110 },
      },
    margin: TABLE_MARGIN,
    rowPageBreak: 'avoid',
    didParseCell: cell => {
      if (cell.section !== 'body' || !isAp) return;
      if (cell.column.index === 4 && String(cell.cell.raw ?? '').trim()) cell.cell.styles.textColor = [161, 98, 7];
      if (cell.column.index === 3 && /no position|moves with|no radius/.test(String(cell.cell.raw))) cell.cell.styles.textColor = [130, 130, 130];
    },
  });
  return (doc as any).lastAutoTable.finalY + 4;
}
