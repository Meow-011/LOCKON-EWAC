/**
 * LOCKON EWAC — POSITIONS: what every coordinate in this report is worth, and
 * the legend for the codes printed beside them.
 *
 * A latitude and longitude invite a reader to treat an estimate as a surveyed
 * position, so this section comes before any coordinate does and says the
 * opposite: how many networks were placed at all, how wide the 95% radius is,
 * and what each caveat code means.
 *
 * It used to be called POSITION QUALITY and to list every caveated network by
 * name: the unresolved ones, the ones that moved with the rig, every
 * mirror-ambiguous one with both candidates, and then the estimator's notes in
 * full under a heading per network. On a 545-network survey that was 47 pages,
 * and the notes were the same four sentences with different numbers. Each
 * caveat is now a code, counted here and printed on the row it qualifies; the
 * per-network detail -- both candidates, the notes and their numbers -- is in
 * the CSV and KMZ, where it can be sorted and mapped. Nothing it said is
 * dropped from those.
 */
import autoTable from 'jspdf-autotable';
import {
  apsOf,
  ascii,
  formatMetres,
  isWirelessReport,
  locationMethodLabel,
  summarisePositions,
} from '../archive';
import { finiteNumber } from '../../numbers';
import { type Report as IntelReport } from '../../../stores/reportStore';
import type { ReportData } from '../assemble';
import { TABLE_MARGIN } from '../geometry';
import type { PdfLayout } from '../layout';
import { POSITION_CODES, positionCodes, type PositionCode } from '../positionCodes';

/** A survey this size or smaller is listed one network per row under NETWORKS. */
export const INVENTORY_LIMIT = 50;

/**
 * One entry per access point across the export, by BSSID, keeping the
 * sighting with the tighter radius: one physical radio surveyed twice is one
 * position to judge, and the tighter radius is the more informative one.
 */
export function surveyedAps(reportsArray: IntelReport[]): { report: IntelReport; ap: any }[] {
  const out: { report: IntelReport; ap: any }[] = [];
  const seen = new Map<string, number>();
  const radiusOf = (a: any) => finiteNumber(a?.location_error_m) ?? Number.POSITIVE_INFINITY;
  for (const r of reportsArray) {
    if (!isWirelessReport(r)) continue;
    for (const ap of apsOf(r)) {
      const bssid = String(ap?.bssid ?? '').toUpperCase();
      const at = bssid ? seen.get(bssid) : undefined;
      if (at === undefined) {
        if (bssid) seen.set(bssid, out.length);
        out.push({ report: r, ap });
      } else if (radiusOf(ap) < radiusOf(out[at].ap)) {
        out[at] = { report: r, ap };
      }
    }
  }
  return out;
}

export function renderPositions(layout: PdfLayout, data: ReportData): void {
  const { doc, tocEntries, paragraph } = layout;
  const entries = surveyedAps(data.reportsArray);
  if (entries.length === 0) return;

  doc.addPage('a4', 'portrait');
  tocEntries.push({ title: 'POSITIONS', page: (doc as any).internal.getNumberOfPages() });
  let y = layout.sectionHeading('POSITIONS');

  y = paragraph(
    'No coordinate in this report is a surveyed position. Each is inferred from how strong the signal was where the receiver was, and the 95% radius beside it -- the distance within which the radio should lie about 95 times in 100 under the signal model -- is the part to read. The codes below qualify a position; they are printed in the Pos. column wherever a coordinate is.',
    y, { size: 9, lead: 4.2 },
  );
  y += 2;

  const aps = entries.map(e => e.ap);
  const quality = summarisePositions(aps);
  const counts = new Map<PositionCode, number>();
  for (const ap of aps) for (const c of positionCodes(ap)) counts.set(c, (counts.get(c) ?? 0) + 1);

  const body: string[][] = [
    ['Networks in this report', String(quality.total), '', 'Every network observed, placed or not.'],
    ['Well constrained', String(quality.wellConstrained), '', 'Placed, the route settled which side of it the radio is on, and it was not marked G. The radius still applies.'],
    // Only the codes that occur: the legend is for the rows of this report.
    ...POSITION_CODES.filter(c => (counts.get(c.code) ?? 0) > 0)
      .map(c => [c.label, String(counts.get(c.code)), c.code, c.meaning]),
    ['Median 95% radius', quality.medianErrorM !== null ? formatMetres(quality.medianErrorM) : 'n/a', '',
      'Over every placed network. Mirror-ambiguous radii cover both candidates and pull it up, which is correct.'],
    ['Median, well constrained', quality.medianWellConstrainedM !== null ? formatMetres(quality.medianWellConstrainedM) : 'n/a', '', 'The same figure over the well-constrained positions alone.'],
    ['Widest 95% radius', quality.worstErrorM !== null ? formatMetres(quality.worstErrorM) : 'n/a', '', 'The least constrained position in this report.'],
    ...(quality.radiusMissing > 0
      ? [['No stated radius', String(quality.radiusMissing), '', 'Placed by an estimator that gives no uncertainty: the coordinate cannot be weighed.']]
      : []),
  ];
  autoTable(doc, {
    startY: y,
    head: [['Position', 'Networks', 'Code', 'What it means']],
    body: body.map(row => row.map(cell => ascii(cell))),
    theme: 'grid',
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7.5 },
    styles: { fontSize: 7.5, cellPadding: 1.6, overflow: 'linebreak', textColor: [0, 0, 0] },
    columnStyles: {
      0: { cellWidth: 40, fontStyle: 'bold' },
      1: { cellWidth: 17, halign: 'center', fontStyle: 'bold' },
      2: { cellWidth: 12, halign: 'center', fontStyle: 'bold', font: 'courier' },
      3: { cellWidth: 109, textColor: [70, 70, 70] },
    },
    margin: TABLE_MARGIN,
    didParseCell: cell => {
      if (cell.section !== 'body') return;
      if (cell.column.index === 2 && ['M', 'S', 'R', 'F', 'G', 'E', 'A'].includes(String(cell.cell.raw))) {
        cell.cell.styles.textColor = [161, 98, 7];
      }
    },
  });
  y = (doc as any).lastAutoTable.finalY + 4;

  if (quality.methods.size > 0) {
    y = paragraph(
      ascii('Estimators used: '
        + Array.from(quality.methods.entries()).map(([m, n]) => `${locationMethodLabel(m)} (${n})`).join(', ')
        + '. Each is described in the appendix.'),
      y, { size: 8, color: [80, 80, 80] },
    );
    y += 1;
  }
  y = paragraph(
    'Every network\'s coordinate, radius and codes, the second candidate of every mirror-ambiguous position, and the estimator\'s own notes with their figures are in the CSV export (POSITION_CODES and POSITION_NOTES) and the KMZ. A mirror-ambiguous position is not a dead end: driving past it along a route with one turn resolves it.',
    y, { size: 8, color: [80, 80, 80] },
  );

  // A survey too large to list one network per row says where the list is.
  for (const r of data.reportsArray.filter(isWirelessReport)) {
    const n = apsOf(r).length;
    if (n <= INVENTORY_LIMIT) continue;
    y += 1.5;
    y = paragraph(
      ascii(`${r.targetName}: ${n} networks were recorded, more than the ${INVENTORY_LIMIT} this report lists one per row. Every network with a MEDIUM or higher finding is listed under FINDINGS with its position; all ${n}, with WPS state, rogue verdict and worst severity, are in the archive's CSV export.`),
      y, { size: 8, color: [80, 80, 80] },
    );
  }
}
