/**
 * The executive summary: what was assessed, how bad it is, what to do first,
 * and what this report cannot tell you. Two pages at most.
 *
 * It used to carry a paragraph on how severities are produced, a confidence
 * table, a KEY CRITICAL FINDINGS box and a remediation matrix that listed the
 * same categories a second time, and a TARGETS IN SCOPE list repeating the
 * archive table above it. The reader it is for -- the person who owns the
 * networks -- needs the scope in one table, the counts, the top actions with
 * how many networks each one covers, and the limits in a few lines. The rule
 * set is named once; how it rates things is in the appendix.
 */
import autoTable from 'jspdf-autotable';

import { apsOf, ascii, hostsOf, isWirelessReport, PROVENANCE_LABEL, provenanceOf, surveyKindsOf, sweepScopesOf } from '../archive';
import type { Severity } from '../../riskEngine';
import { SEVERITY_RGB } from '../../severityStyle';
import { geometry, TABLE_MARGIN } from '../geometry';
import { showDbTime } from '../../time';
import type { ReportData } from '../assemble';
import type { PdfLayout } from '../layout';
import { deviceCount, networksFromDevices } from '../../devices';
import { formatSpan, outageTotals } from '../../coverageDB';
import { allSuspected, groupFindings, groupsAtLeast, subjectNoun } from '../findingGroups';
import { scopeFigures } from './sweepCoverage';
import { limitLines } from './limits';

export interface ExecutiveSummaryOptions {
  /** The document's own identifier, as the cover prints it. */
  reportIdStr: string;
}

/** How many issue groups TOP ACTIONS lists before pointing at FINDINGS. CRITICAL and HIGH are never cut. */
export const TOP_ACTIONS_ROWS = 10;

/** What one archive covered, in a table cell. */
function coveredCell(data: ReportData, r: ReportData['reportsArray'][number]): string {
  if (isWirelessReport(r)) {
    const aps = apsOf(r);
    const networks = networksFromDevices(aps.length, deviceCount(aps)?.devices ?? null);
    const row = data.coverageSections.find(s => s.report === r)?.row ?? null;
    if (!row) return `${networks}; where the survey went was not recorded`;
    const parts = [
      row.duration_seconds != null ? formatSpan(row.duration_seconds) : null,
      row.distance_metres != null
        ? `${row.distance_metres >= 1000 ? `${(row.distance_metres / 1000).toFixed(1)} km` : `${Math.round(row.distance_metres)} m`} route`
        : null,
      networks,
    ].filter(Boolean);
    const gaps = [
      (row.unrecorded_seconds ?? 0) > 0 ? `${formatSpan(row.unrecorded_seconds!)} recorded nothing` : null,
      outageTotals(row).seconds > 0 ? `${formatSpan(outageTotals(row).seconds)} with the Wi-Fi not scanning` : null,
      outageTotals(row, true).seconds > 0 ? `${formatSpan(outageTotals(row, true).seconds)} with Wi-Fi scanning not known` : null,
      (row.gap_count ?? 0) > 0 ? `${row.gap_count} GPS dropout(s)` : null,
    ].filter(Boolean);
    return `${parts.join(', ')}${gaps.length ? `; ${gaps.join(', ')}` : ''}`;
  }
  const hosts = hostsOf(r).length;
  const scopes = sweepScopesOf(r).map(scopeFigures);
  if (scopes.length === 0) return `${hosts} host(s); how much of the range was probed was not recorded`;
  const ranges = scopes.map(f => (f.inRange !== null && f.probed !== null
    ? `${f.probed} of ${f.inRange} addresses in ${f.subnet} probed`
    : `${f.subnet}: coverage not recorded`));
  return `${hosts} host(s); ${ranges.join('; ')}`;
}

export function renderExecutiveSummary(
  layout: PdfLayout,
  data: ReportData,
  { reportIdStr }: ExecutiveSummaryOptions,
): void {
  const { doc, tocEntries, fit, paragraph, sectionHeading } = layout;
  const {
    reportsArray, isMulti, simulatedReports, fieldReports, anySimulated, allSimulated,
    allFindings, overall, totalAPs, totalDevices, totalNodes, methodology,
  } = data;

  doc.addPage('a4', 'portrait');
  tocEntries.push({ title: 'EXECUTIVE SUMMARY', page: (doc as any).internal.getNumberOfPages() });
  let y = sectionHeading('EXECUTIVE SUMMARY');
  const geo = geometry(doc);

  /*
    What was assessed, in the words of an audit. It never says "external": a
    wireless survey listens to what is in radio range, and a LAN audit probes
    the ranges it was given from the machine it ran on.
  */
  const wirelessCount = reportsArray.filter(isWirelessReport).length;
  const lanCount = reportsArray.length - wirelessCount;
  const count = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;
  const closing = 'It is for the people responsible for these networks, to decide what to fix first. Handle it as confidential.';
  const execText = isMulti
    ? `This report consolidates ${reportsArray.length} archives: ${[
        wirelessCount ? count(wirelessCount, 'wireless survey') : '',
        lanCount ? count(lanCount, 'LAN audit') : '',
      ].filter(Boolean).join(' and ')}, recorded with LOCKON EWAC. `
      + (wirelessCount ? 'A wireless survey records what the access points in radio range broadcast and assesses their configuration from that; it does not connect to or log in to any of them. ' : '')
      + (lanCount ? 'A LAN audit probes the hosts in the address ranges it was given, from the machine it ran on. ' : '')
      + `Nothing outside ${wirelessCount && lanCount ? 'those surveys and address ranges' : wirelessCount ? 'the surveyed area' : 'those address ranges'} was assessed. ${closing}`
    : isWirelessReport(reportsArray[0])
      ? `This report sets out the results of a wireless survey of ${ascii(reportsArray[0].targetName)}, recorded with LOCKON EWAC. The survey recorded what the access points in radio range broadcast, assessed their configuration from that, and estimated where each one is; it did not connect to or log in to any of them. ${closing}`
      : `This report sets out the results of an audit of the hosts in ${ascii(reportsArray[0].targetName)}, recorded with LOCKON EWAC from the machine it ran on. It probed the hosts it found in the address ranges it was given for the services they expose; nothing outside those ranges was assessed. ${closing}`;
  y = paragraph(execText, y, { size: 9.5, lead: 4.6 });
  y += 3;

  /*
    What this report is made of, one row per archive: when, what it covered,
    and where the data came from. A consolidated report's identifier is
    derived from the archive ids, so they are printed under each name.
  */
  autoTable(doc, {
    startY: y,
    margin: TABLE_MARGIN,
    head: [['#', 'Operation', 'Recorded', 'Covered', 'Source']],
    body: reportsArray.map((r, i) => [
      String(i + 1),
      ascii(isMulti ? `${r.targetName}\n${r.id}` : r.targetName),
      showDbTime(r.timestamp, { zone: true, fallback: 'not recorded' }),
      ascii(coveredCell(data, r)),
      PROVENANCE_LABEL[provenanceOf(r)].short,
    ]),
    theme: 'grid',
    styles: { fontSize: 7.5, cellPadding: 1.8, overflow: 'linebreak', textColor: [0, 0, 0] },
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontStyle: 'bold', fontSize: 7.5 },
    columnStyles: { 0: { cellWidth: 7 }, 1: { cellWidth: 37 }, 2: { cellWidth: 40 }, 4: { cellWidth: 26 } },
    didParseCell: (cell: any) => {
      if (cell.section !== 'body' || cell.column.index !== 4) return;
      if (String(cell.cell.raw ?? '') !== PROVENANCE_LABEL.FIELD.short) {
        cell.cell.styles.textColor = [161, 98, 7];
        cell.cell.styles.fontStyle = 'bold';
      }
    },
  });
  y = (doc as any).lastAutoTable.finalY + 4;
  if (isMulti) {
    y = paragraph(
      ascii(`This report's identifier, ${reportIdStr}, is derived from the archive ids above: the same selection always produces the same identifier.`),
      y, { size: 7.5, color: [110, 110, 110] },
    );
  }
  y += 2;

  // ── Simulated data, in the summary a manager actually reads ──
  if (anySimulated) {
    const simNames = simulatedReports.map(r => ascii(r.targetName)).join(', ');
    const fieldNames = fieldReports.map(r => ascii(r.targetName)).join(', ');
    const simSentence = allSimulated
      ? `DATA PROVENANCE - SIMULATED: ${isMulti ? 'All ' + reportsArray.length + ' operations in this report' : 'This operation'} (${simNames}) ${isMulti ? 'were' : 'was'} produced by the LOCKON hardware simulator, not by a live radio or a live network interface. The findings below are NOT field-verified and must not be cited as evidence that the named targets are exposed.`
      : `DATA PROVENANCE - MIXED: ${simulatedReports.length} of the ${reportsArray.length} operations consolidated here came from the LOCKON hardware simulator and are NOT field-verified: ${simNames}. The remaining ${fieldReports.length} operation(s) were captured from live hardware: ${fieldNames}.`;
    y = layout.callout(
      y,
      allSimulated ? 'SIMULATED OPERATION - NOT FIELD-VERIFIED' : 'CONTAINS SIMULATED OPERATIONS - NOT FIELD-VERIFIED',
      simSentence,
      [254, 252, 232], [234, 179, 8], [161, 98, 7],
    ) - 3;
  }

  // ── The counts ──
  // A kind of survey the document does not contain is N/A, not 0: "0 access
  // points" under a LAN sweep reads as a wireless survey that found none.
  const kinds = surveyKindsOf(reportsArray);
  y = fit(y, 50);
  autoTable(doc, {
    startY: y,
    margin: TABLE_MARGIN,
    head: [['ACCESS POINTS', 'LAN NODES', 'FINDINGS RAISED', 'CRITICAL + HIGH']],
    body: [[
      kinds.wireless ? totalAPs.toString() : 'N/A',
      kinds.lan ? totalNodes.toString() : 'N/A',
      overall.total.toString(),
      overall.significant.toString(),
    ]],
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: 255, fontStyle: 'bold', halign: 'center', fontSize: 8 },
    bodyStyles: { font: 'courier', halign: 'center', fontSize: 15, fontStyle: 'bold', textColor: [0, 0, 0], cellPadding: 2 },
    didParseCell: cell => {
      if (cell.section === 'body' && cell.column.index === 3 && parseInt(cell.cell.text[0] || '0') > 0) {
        cell.cell.styles.textColor = [220, 38, 38];
      }
    },
  });
  y = (doc as any).lastAutoTable.finalY;
  autoTable(doc, {
    startY: y,
    margin: TABLE_MARGIN,
    head: [['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']],
    body: [(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as Severity[]).map(l => String(overall.bySeverity[l]))],
    theme: 'grid',
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontStyle: 'bold', halign: 'center', fontSize: 7.5 },
    bodyStyles: { font: 'courier', halign: 'center', fontSize: 12, fontStyle: 'bold', textColor: [0, 0, 0], cellPadding: 1.6 },
    didParseCell: cell => {
      if (cell.section !== 'body') return;
      const level = (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as Severity[])[cell.column.index];
      if (level && parseInt(cell.cell.text[0] || '0') > 0) cell.cell.styles.textColor = SEVERITY_RGB[level];
    },
  });
  y = (doc as any).lastAutoTable.finalY + 3.5;

  /*
    What the two counts are. CRITICAL + HIGH holds SUSPECTED findings out and
    counts an access-point issue once per network name, so it is smaller than
    the CRITICAL and HIGH columns; without this line the two read as a
    contradiction. A BSSID is one network, not one device.
  */
  y = paragraph(
    ascii((kinds.wireless
      ? `ACCESS POINTS counts networks: ${networksFromDevices(totalAPs, totalDevices)}${totalDevices !== null ? ', grouped by MAC address and where they were heard' : ''}. Each network's findings are its own. `
      : '')
      + 'CRITICAL + HIGH counts issues observed or inferred from strong evidence, once per network name for access-point configuration'
      + (overall.toVerify > 0 ? `; a further ${overall.toVerify} CRITICAL or HIGH issue(s) are SUSPECTED and need checking by hand` : '')
      + `. By confidence: ${overall.byConfidence.CONFIRMED} CONFIRMED (observed directly), ${overall.byConfidence.LIKELY} LIKELY (strong evidence, not exercised), ${overall.byConfidence.SUSPECTED} SUSPECTED (needs verification). `
      + `Every severity comes from rule set ${methodology.id} version ${methodology.version}; how it rates is in the appendix.`),
    y, { size: 7.5, color: [110, 110, 110], lead: 3.4 },
  );
  y += 4;

  const groups = groupFindings(allFindings);
  const actionable = groupsAtLeast(groups, 'MEDIUM');
  const serious = overall.bySeverity.CRITICAL + overall.bySeverity.HIGH;

  if (serious === 0) {
    // Not a statement that the environment is secure, and it says so.
    const readWith = [
      kinds.wireless ? 'SURVEY COVERAGE for where the survey actually went' : '',
      kinds.lan ? 'SUBNET SWEEP COVERAGE for how many addresses were probed' : '',
      'the appendix for what this equipment could test',
    ].filter(Boolean);
    y = layout.callout(
      y,
      'No finding reached HIGH or CRITICAL under the rule set named above.',
      `This is not a statement that the environment is secure: nothing observed met the HIGH threshold. Read it with ${readWith.join(', ')}.`,
      [240, 253, 244], [16, 185, 129], [16, 185, 129],
    ) - 2;
  }

  // ── TOP ACTIONS: one row per issue, counted ──
  if (actionable.length > 0) {
    const mustShow = actionable.filter(g => g.severity === 'CRITICAL' || g.severity === 'HIGH');
    const shown = [...mustShow, ...actionable.filter(g => !mustShow.includes(g)).slice(0, Math.max(0, TOP_ACTIONS_ROWS - mustShow.length))];
    y = fit(y, 30);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(0, 0, 0);
    doc.text('TOP ACTIONS', geo.left, y);
    autoTable(doc, {
      startY: y + 2.5,
      margin: TABLE_MARGIN,
      head: [['Severity', 'Issue', 'Affected', 'What to do']],
      body: shown.map(g => [
        g.severity,
        ascii(`${g.issue}${allSuspected(g) && !/SUSPECTED/.test(g.issue) ? ' (SUSPECTED: verify first)' : ''}`),
        subjectNoun(g.subjectType, g.findings.length),
        ascii(g.remediation),
      ]),
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7.5 },
      styles: { fontSize: 7.5, cellPadding: 1.6, overflow: 'linebreak', textColor: [0, 0, 0] },
      columnStyles: {
        0: { cellWidth: 17, fontStyle: 'bold' },
        1: { cellWidth: 52, fontStyle: 'bold' },
        2: { cellWidth: 22 },
      },
      didParseCell: cell => {
        if (cell.section !== 'body' || cell.column.index !== 0) return;
        const level = cell.cell.text[0] as Severity;
        if (SEVERITY_RGB[level]) cell.cell.styles.textColor = SEVERITY_RGB[level];
      },
    });
    y = (doc as any).lastAutoTable.finalY + 3;
    const rest = actionable.length - shown.length;
    y = paragraph(
      ascii(`${rest > 0 ? `${rest} further issue(s) at MEDIUM are listed under FINDINGS. ` : ''}FINDINGS lists every affected network or host, worst first.`),
      y, { size: 7.5, color: [110, 110, 110] },
    );
    y += 3;
  }

  // ── What this report cannot tell you ──
  const limits = limitLines(data);
  if (limits.length > 0) {
    y = fit(y, 20);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(0, 0, 0);
    doc.text('WHAT THIS REPORT CANNOT TELL YOU', geo.left, y);
    y += 5;
    for (const line of limits) {
      y = paragraph(ascii(`- ${line}`), fit(y, 8), { size: 8.5, color: [60, 60, 60], lead: 3.9 });
      y += 0.8;
    }
  }
}
