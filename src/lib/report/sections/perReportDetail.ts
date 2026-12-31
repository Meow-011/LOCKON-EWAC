/**
 * The per-archive inventory: NETWORKS for a wireless survey small enough to
 * list one network per row, HOSTS for a LAN audit, each on portrait pages.
 *
 * It was the TELEMETRY annexe: landscape, eleven columns, every access point
 * of every survey, whatever its size. The networks with an issue are now
 * listed under FINDINGS and every network is in the CSV, so a large survey is
 * not listed here at all (`INVENTORY_LIMIT`); a small one still is, because
 * five networks and no list reads as a report that forgot them.
 */
import autoTable from 'jspdf-autotable';
import { apsOf, ascii, hostsOf, isWirelessReport, worstBySubject } from '../archive';
import { defaultCredsOf, rogueVerdictOf, wpsObserved } from '../../apRisk';
import { deviceShareLabel, hiddenSiblingLabel } from '../../devices';
import { KEY_MANAGEMENT_SHORT, keyManagementOf, keyManagementSentence } from '../../keyManagement';
import { wpsVersion2OrLater, type Severity } from '../../riskEngine';
import { SEVERITY_RGB } from '../../severityStyle';
import { geometry, TABLE_MARGIN } from '../geometry';
import type { ReportData } from '../assemble';
import { truncateToWidth, type PdfLayout } from '../layout';
import { formatLocal, formatLocalWithZone } from '../../time';
import { positionCodeCell } from '../positionCodes';
import { INVENTORY_LIMIT } from './positions';
import { positionLine } from './findings';

/**
 * What PASSIVE SIGINT heard, under the sweep it was saved with: stations seen in
 * ARP, DHCP and mDNS broadcasts and never contacted.
 *
 * A table of its own, after the probed hosts, and never folded into them. A row
 * here establishes that a station was on the link; with no probe, nothing is
 * known about its services, and it carries no severity because nothing was
 * assessed. Stations the sweep also probed are counted, not repeated.
 *
 * `startY`: where it starts when no host table was drawn above it.
 */
export function renderPassiveCapture(layout: PdfLayout, r: any, startY?: number): void {
  const { doc, paragraph } = layout;
  const cap = r?.rawData?.passiveCapture;
  const heard: any[] = Array.isArray(cap?.hosts) ? cap.hosts : [];
  if (heard.length === 0) return;
  const probed = new Set(hostsOf(r).map((h: any) => String(h.ip)));
  const only = heard
    .filter(h => !probed.has(String(h.ip)))
    .sort((a, b) => String(a.ip).localeCompare(String(b.ip), undefined, { numeric: true }));
  const alsoProbed = heard.length - only.length;
  const started = typeof cap.startedAt === 'number' ? formatLocalWithZone(new Date(cap.startedAt)) : 'not recorded';
  const heardAt = (ts: unknown) => {
    const d = new Date(String(ts ?? ''));
    return isNaN(d.getTime()) ? ascii(String(ts ?? '-')) : formatLocal(d);
  };

  let y = startY ?? (doc as any).lastAutoTable.finalY + 8;
  y = paragraph('HEARD PASSIVELY, NOT PROBED', y, { size: 11, bold: true, color: [0, 0, 0] });
  y = paragraph(ascii(
    `Passive listening ran on ${cap.interface ? `adapter ${cap.interface}` : "the engine's default adapter"} from ${started}, `
    + `and heard ${heard.length} station(s) in ARP, DHCP and mDNS broadcasts. Nothing was sent to them. `
    + (alsoProbed > 0 ? `${alsoProbed} of them were also probed and are listed above. ` : '')
    + 'A row below establishes only that the station was on the link: with no probe, nothing is known about its services, so it carries no severity.'
    + (cap.dropped > 0 ? ` The capture dropped ${cap.dropped} older row(s) past its list limit, so this list is not complete.` : '')
  ), y + 1, { size: 8, color: [90, 90, 90], lead: 3.6 });
  if (only.length === 0) return;

  autoTable(doc, {
    startY: y + 2,
    head: [['IP Address', 'MAC', 'Hostname', 'Heard via', 'Last heard']],
    body: only.map(h => [
      ascii(String(h.ip || 'unknown')),
      ascii(String(h.mac || '-').toUpperCase()),
      ascii(h.hostname || '-'),
      ascii([h.source, h.detail].filter(Boolean).join(': ') || '-'),
      heardAt(h.timestamp),
    ]),
    theme: 'grid',
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 9 },
    styles: { fontSize: 8.5, cellPadding: 2.5, overflow: 'linebreak', textColor: [0, 0, 0] },
    columnStyles: { 1: { font: 'courier' } },
    margin: TABLE_MARGIN,
  });
}

export function renderPerReportDetail(layout: PdfLayout, data: ReportData): void {
  const { doc, tocEntries, paragraph } = layout;
  const { reportsArray, isMixedProvenance, assessed } = data;
  for (let i = 0; i < reportsArray.length; i++) {
    const r = reportsArray[i];
    const isWifi = isWirelessReport(r);
    const aps = isWifi ? apsOf(r) : [];
    /*
      A survey too large to list one network per row is not listed: POSITIONS
      says so and points at the CSV, and FINDINGS lists every network with an
      issue. This annexe was landscape, eleven columns, and on a 545-network
      survey it was 64 pages -- the largest single part of the document and
      the one a network owner had least use for.
    */
    if (isWifi && aps.length > INVENTORY_LIMIT) continue;
    // This archive's own verdicts: an access point OPEN in an earlier survey
    // and WPA2 in this one is labelled from this one.
    const worstFor = worstBySubject(assessed[i].findings);

    doc.addPage('a4', 'portrait');
    const geo = geometry(doc);
    const kind = isWifi ? 'NETWORKS' : 'HOSTS';
    const targetLabel = ascii(r.targetName).toUpperCase();
    tocEntries.push({
      title: `${kind}: ${targetLabel}${r.simulated ? ' [SIMULATED]' : ''}`,
      page: (doc as any).internal.getNumberOfPages(),
    });
    // Measured in the heading's own font, and cut to leave the icon its room.
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(16);
    let y = layout.sectionHeading(truncateToWidth(doc, `${kind}: ${targetLabel}`, geo.contentWidth - 12));

    if (r.simulated) {
      y = paragraph('SIMULATED OPERATION - the rows below were generated by the hardware simulator and are NOT field-verified.', y - 4, { size: 8.5, bold: true, color: [161, 98, 7] }) + 2;
    } else if (isMixedProvenance) {
      y = paragraph('FIELD DATA - captured from live hardware.', y - 4, { size: 8.5, bold: true, color: [13, 148, 136] }) + 2;
    }

    let head: string[][];
    let body: string[][];
    let columnStyles: Record<number, any>;
    let severityColumn: number;
    if (isWifi) {
      head = [['Network', 'BSSID', 'Ch / band', 'Security', 'WPS', 'Rogue', 'Position (95% radius)', 'Pos.', 'Worst']];
      severityColumn = 8;
      body = aps.map((ap: any) => {
        const worst = worstFor(ap.bssid);
        const { verdict } = rogueVerdictOf(ap);
        return [
          // The device under the address: findings stay per network, but a
          // reader counting boxes to visit needs to know which go together.
          ascii([ap.ssid || '<hidden>', hiddenSiblingLabel(ap)].filter(Boolean).join('\n')),
          ascii([ap.bssid || 'unknown', deviceShareLabel(ap)].filter(Boolean).join('\n')),
          `${ap.channel ?? '-'}${ap.band ? `\n${ap.band}` : ''}`,
          ascii(`${ap.encryption || 'Unknown'}\n${KEY_MANAGEMENT_SHORT[keyManagementOf(ap)]}`),
          wpsObserved(ap) ? (ap.wps_locked ? 'locked' : wpsVersion2OrLater(ap.wps_version) ? 'UNLOCKED 2.0' : 'UNLOCKED') : 'not read',
          verdict && verdict !== 'CLEAR' ? verdict : '-',
          ascii(positionLine(ap).replace(' +/-', '\n+/-')),
          positionCodeCell(ap),
          `${worst.confidence === null ? 'none' : worst.severity}`,
        ];
      });
      columnStyles = {
        0: { cellWidth: 31 },
        1: { cellWidth: 27, font: 'courier', fontSize: 6 },
        2: { cellWidth: 14, halign: 'center' },
        3: { cellWidth: 19 },
        4: { cellWidth: 16, halign: 'center' },
        5: { cellWidth: 15, halign: 'center' },
        6: { cellWidth: 28, font: 'courier', fontSize: 6 },
        7: { cellWidth: 10, halign: 'center', font: 'courier', fontStyle: 'bold' },
        8: { cellWidth: 18, halign: 'center', fontStyle: 'bold' },
      };
    } else {
      head = [['IP Address', 'Hostname', 'OS / Signature', 'Open Ports', 'Notes', 'Worst']];
      severityColumn = 5;
      body = hostsOf(r).map((h: any) => {
        const ports = (h.open_ports || []).map((p: any) => p.port).join(', ');
        const notes: string[] = [];
        if ((h.snmp_communities || []).length > 0) notes.push('[SNMP EXPOSED]');
        if (defaultCredsOf(h).length > 0) notes.push('[DEFAULT LOGIN ACCEPTED]');
        const vulnPorts = (h.open_ports || []).filter((p: any) => p.cves && p.cves.length > 0);
        if (vulnPorts.length > 0) {
          notes.push(`[${vulnPorts.reduce((acc: number, p: any) => acc + p.cves.length, 0)} CVE MATCHES]`);
        }
        if (h.isGateway) notes.push('[NETWORK GATEWAY]');
        if (h.isSelf) notes.push('[THIS MACHINE: ran the sweep, not assessed]');
        // Severity from the rule set, not from string-matching this note text.
        const worst = worstFor(h.ip);
        return [
          ascii(h.ip || 'unknown'),
          ascii(h.hostname || 'Unknown'),
          ascii(h.os || 'Unknown'),
          ports,
          notes.join('\n') || '-',
          `${worst.confidence === null ? 'none' : worst.severity}`,
        ];
      });
      columnStyles = { 0: { font: 'courier', fontSize: 7 }, 4: { cellWidth: 44 }, 5: { cellWidth: 18, halign: 'center', fontStyle: 'bold' } };
    }

    /*
      An archive with nothing in it gets a sentence, not a table with only its
      header row (review of v2.1.3, retest-report LOW 5: a sweep saved after
      STOP with no host printed a HOSTS page holding nothing else). How much
      of the range was probed is SUBNET SWEEP COVERAGE's to say, and that
      section is printed for every LAN archive.
    */
    if (body.length === 0) {
      y = paragraph(
        isWifi
          ? 'No network was heard in this survey.'
          : 'No host answered in this sweep (see SUBNET SWEEP COVERAGE).',
        y + 2, { size: 9.5, color: [90, 90, 90] },
      );
      if (!isWifi) renderPassiveCapture(layout, r, y + 6);
      continue;
    }

    autoTable(doc, {
      startY: y,
      head,
      body,
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7 },
      styles: { fontSize: isWifi ? 6.5 : 7.5, cellPadding: 1.3, overflow: 'linebreak', textColor: [0, 0, 0] },
      columnStyles,
      margin: TABLE_MARGIN,
      rowPageBreak: 'avoid',
      didParseCell: function (cell) {
        if (cell.section !== 'body') return;
        const text = cell.cell.text.join('\n');
        if (cell.column.index === severityColumn) {
          const level = text.trim() as Severity;
          if (SEVERITY_RGB[level]) cell.cell.styles.textColor = SEVERITY_RGB[level];
          else cell.cell.styles.textColor = [130, 130, 130];
          return;
        }
        if (!isWifi) return;
        if (cell.column.index === 7 && text.trim()) cell.cell.styles.textColor = [161, 98, 7];
        else if (cell.column.index === 6 && /no position|moves with|no radius/.test(text)) cell.cell.styles.textColor = [130, 130, 130];
        // Unlocked WPS 2.0 is MEDIUM under rule set 9, not the red of a HIGH.
        else if (cell.column.index === 4 && text.includes('UNLOCKED')) {
          cell.cell.styles.textColor = text.includes('2.0') ? SEVERITY_RGB.MEDIUM : [220, 38, 38];
          cell.cell.styles.fontStyle = 'bold';
        } else if (cell.column.index === 5 && /CONFIRMED|LIKELY|SUSPECTED/.test(text)) {
          cell.cell.styles.textColor = [217, 119, 6];
          cell.cell.styles.fontStyle = 'bold';
        }
      },
    });

    if (!isWifi) renderPassiveCapture(layout, r);
    if (isWifi) {
      const keySentence = keyManagementSentence(aps);
      paragraph(
        ascii(`Pos. codes are explained under POSITIONS. Worst is the most severe finding on the network in this archive; "none" means it raised no finding, which is not a statement that it is secure.${keySentence ? ` ${keySentence}` : ''}`),
        (doc as any).lastAutoTable.finalY + 4, { size: 7.5, color: [90, 90, 90], lead: 3.4 },
      );
    }
  }
}
