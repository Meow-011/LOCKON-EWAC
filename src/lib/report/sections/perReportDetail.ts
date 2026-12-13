/**
 * Section 10 of the report: the per-archive detail pages.
 *
 * Moved out of `buildAndSavePDF` verbatim: the body below is the code that was
 * inline, unchanged. The only edits are the values it now takes as parameters
 * instead of reading them from the closure, and `npm run test:export` was run
 * before and after to confirm the document says exactly what it said.
 */
import autoTable from 'jspdf-autotable';
import { apsOf, ascii, hostsOf, isWirelessReport, MOVING_FLAG, positionCell, summarisePositions, UNRESOLVED_FLAG, worstBySubject } from '../archive';
import { defaultCredsOf, rogueVerdictOf, wpsObserved } from '../../apRisk';
import { AMBIGUOUS_FLAG, apMirror, formatLocationConfidence, formatMetres, isMirrorAmbiguous, isMovingWithRig, isUnresolved, locationMethodLabel, locationMethodNote, locationNotesOf } from '../../position';
import { deviceShareLabel, hiddenSiblingLabel, isPlacedWithDevice, PLACED_WITH_DEVICE_LABEL } from '../../devices';
import { coordinatePair } from '../../numbers';
import { KEY_MANAGEMENT_SHORT, keyManagementOf, keyManagementSentence } from '../../keyManagement';
import { SEVERITY_ORDER, wpsVersion2OrLater, type Severity } from '../../riskEngine';
import { SEVERITY_RGB } from '../../severityStyle';
import { geometry, TABLE_MARGIN } from '../geometry';
import type { ReportData } from '../assemble';
import { truncateToWidth, type PdfLayout } from '../layout';
import { formatLocal, formatLocalWithZone } from '../../time';

/**
 * What PASSIVE SIGINT heard, under the sweep it was saved with: stations seen in
 * ARP, DHCP and mDNS broadcasts and never contacted.
 *
 * A table of its own, after the probed hosts, and never folded into them. A row
 * here establishes that a station was on the link; with no probe, nothing is
 * known about its services, and it carries no severity because nothing was
 * assessed. Stations the sweep also probed are counted, not repeated.
 */
export function renderPassiveCapture(layout: PdfLayout, r: any): void {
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

  let y = (doc as any).lastAutoTable.finalY + 8;
  y = paragraph('HEARD PASSIVELY, NOT PROBED', y, { size: 11, bold: true, color: [0, 0, 0] });
  y = paragraph(ascii(
    `PASSIVE SIGINT listened on ${cap.interface ? `adapter ${cap.interface}` : "the engine's default adapter"} from ${started}, `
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
      // --- 10. LOOP THROUGH REPORTS ---
      for (let i = 0; i < reportsArray.length; i++) {
        const r = reportsArray[i];
        const isWifi = isWirelessReport(r);
        // This archive's own verdicts. The export-wide lookup took the worst
        // sighting from any archive, so an AP OPEN in an earlier survey and WPA2
        // in this one printed CRITICAL here, and two sites' 192.168.1.10 shared one.
        const worstFor = worstBySubject(assessed[i].findings);

        // Each target starts its own page: the scope and audit sections now sit
        // between the summary and the telemetry, so there is no summary tail to
        // continue into.
        /*
          Landscape, for the WiFi annexe only.

          Eleven columns of real measurements do not fit 178 mm of portrait page.
          They never did: the columns summed to 202 mm, so the table was drawn to
          216 mm on a 210 mm sheet and the last column — the severity verdict —
          began at 198 mm and landed entirely off the paper. Eleven pages of this
          document carried 372 rectangles outside the printable area, and the
          reader simply never saw the column that says how bad each row is.

          Shrinking to fit would have cost the BSSID column, which already could
          not hold a 17-character MAC at 6.5 pt and was wrapping them mid-address.
          So the annexe turns sideways and the rest of the document does not.
        */
        /*
          Every section page names its orientation. jsPDF's addPage() with no
          arguments repeats the orientation of the last page added, so after
          this annexe the next archive's section, the retest comparison and the
          method appendix all came out landscape: a portrait layout on a 210 mm
          tall page, which autotable reported as "could not fit page". Page
          breaks inside a section (layout.ts, autotable) still take no
          arguments, so they continue the page they break from.
        */
        if (isWifi) doc.addPage('a4', 'landscape'); else doc.addPage('a4', 'portrait');
        const telemetryGeo = geometry(doc);

        // Through `ascii()` and cut to the column: a Thai name made jsPDF
        // re-encode the whole heading as UTF-16, and the contents row with it.
        const targetLabel = ascii(r.targetName).toUpperCase();
        tocEntries.push({
          title: `TELEMETRY: ${targetLabel}${r.simulated ? ' [SIMULATED]' : ''}`,
          page: (doc as any).internal.getNumberOfPages(),
        });

        doc.setFont('helvetica', 'bold');
        doc.setFontSize(16);
        doc.setTextColor(0, 0, 0);
        doc.text(truncateToWidth(doc, `TELEMETRY: ${targetLabel}`, telemetryGeo.contentWidth), telemetryGeo.left, 25);

        if (r.simulated) {
          doc.setFont('helvetica', 'bold');
          doc.setFontSize(9);
          doc.setTextColor(161, 98, 7);
          doc.text('SIMULATED OPERATION - the rows below were generated by the hardware simulator and are NOT field-verified.', 14, 31);
        } else if (isMixedProvenance) {
          doc.setFont('helvetica', 'bold');
          doc.setFontSize(9);
          doc.setTextColor(13, 148, 136);
          doc.text('FIELD DATA - captured from live hardware.', 14, 31);
        }

        let head: string[][] = [];
        let body: (string | number)[][] = [];
        /** Which column carries the severity label, for the cell hook below. */
        let severityColumn = 0;
        /** Estimators seen in this operation, so the method can be named once. */
        const methodsSeen = new Set<string>();

        if (isWifi) {
          // Coordinates are the entire point of a wardrive and were absent from
          // every column of this table. So were WPS and the rogue verdict.
          // The coordinate column carries its own uncertainty. A latitude and a
          // longitude with no stated radius is not evidence, and a mirror-ambiguous
          // row is flagged so it cannot be read as a confident fix.
          head = [['BSSID', 'SSID', 'Vendor', 'Security', 'CH/Band', 'RSSI', 'WPS', 'Rogue', 'Latitude, Longitude (95%)', 'Pos. method / flag', 'SEVERITY / CONF.']];
          severityColumn = 10;
          body = apsOf(r).map((ap: any) => {
            const worst = worstFor(ap.bssid);
            const { verdict } = rogueVerdictOf(ap);
            if (ap.location_method) methodsSeen.add(String(ap.location_method));
            const positioned = coordinatePair(ap.latitude, ap.longitude) !== null;
            const ambiguous = positioned && isMirrorAmbiguous(ap);
            // No estimator could run: the coordinate is where the sightings
            // were taken. Printed with a method and a confidence and nothing
            // else, it read as an estimate like every other row.
            const moving = isMovingWithRig(ap);
            const unresolved = positioned && isUnresolved(ap) && !moving;
            const coordCell = positionCell(ap);
            const methodCell = moving ? `${MOVING_FLAG}\nno position: see POSITION QUALITY` : [
              ap.location_method
                ? `${ascii(locationMethodLabel(ap.location_method))} / ${formatLocationConfidence(ap.location_confidence)}`
                : 'not recorded',
              ambiguous
                ? `${AMBIGUOUS_FLAG}\n1 of 2 candidates, ${formatMetres(apMirror(ap)?.distanceM)} apart`
                : '',
              unresolved
                ? `${UNRESOLVED_FLAG}\nno position derived`
                : '',
              // The notes themselves are in POSITION QUALITY; a row that has
              // them says so, so it cannot be read as an unqualified estimate.
              isPlacedWithDevice(ap) ? PLACED_WITH_DEVICE_LABEL : '',
              locationNotesOf(ap).length > 0 ? 'estimator notes: see POSITION QUALITY' : '',
            ].filter(Boolean).join('\n');
            return [
              // The device under the address: findings stay per network, but a
              // reader counting boxes to visit needs to know which go together.
              ascii([ap.bssid || 'unknown', deviceShareLabel(ap)].filter(Boolean).join('\n')),
              ascii([ap.ssid || '<Hidden>', hiddenSiblingLabel(ap)].filter(Boolean).join('\n')),
              ascii(ap.vendor || 'Unknown'),
              // The family, then how clients authenticate: Personal and
              // Enterprise score the same and are not the same finding.
              ascii(`${ap.encryption || 'Unknown'}
${KEY_MANAGEMENT_SHORT[keyManagementOf(ap)]}`),
              `${ap.channel ?? '-'}${ap.band ? ` / ${ap.band}` : ''}`,
              ap.rssi === undefined || ap.rssi === null ? 'n/r' : `${ap.rssi} dBm`,
              // Spelled out rather than a dash. A dash in a column of measurements
              // reads as "nothing found there", and this report has no legend that
              // would let an abbreviation carry the distinction instead.
              wpsObserved(ap) ? (ap.wps_locked ? 'LOCKED' : wpsVersion2OrLater(ap.wps_version) ? 'UNLOCKED 2.0' : 'UNLOCKED') : 'not measured',
              verdict && verdict !== 'CLEAR' ? verdict : '-',
              ascii(coordCell),
              ascii(methodCell),
              `${worst.severity}${worst.confidence ? ` / ${worst.confidence}` : ''}`,
            ];
          });
        } else {
          head = [['IP Address', 'Hostname', 'OS / Signature', 'Open Ports', 'Notes', 'SEVERITY / CONF.']];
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
              `${worst.severity}${worst.confidence ? ` / ${worst.confidence}` : ''}`,
            ];
          });
        }

        autoTable(doc, {
          startY: r.simulated || isMixedProvenance ? 37 : 33,
          head: head,
          body: body,
          theme: 'grid',
          headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: isWifi ? 6.8 : 9 },
          styles: {
            fontSize: isWifi ? 6.5 : 9,
            cellPadding: isWifi ? 1.5 : 3,
            overflow: 'linebreak',
            textColor: [0, 0, 0],
          },
          columnStyles: isWifi
            ? {
              /*
                265 mm of landscape content column, against 252 mm claimed here.

                The old set summed to 202 mm on a 178 mm portrait page, so the
                rightmost column fell off the sheet. These are sized to what the
                data actually needs: a BSSID is 17 characters of courier, which at
                6.5 pt is about 23.4 mm before padding — the old 24 mm column was
                under a millimetre short and wrapped every address mid-MAC, which
                is where the stray trailing colons came from.
              */
              0: { cellWidth: 30, font: 'courier' },
              1: { cellWidth: 30 },
              2: { cellWidth: 24 },
              3: { cellWidth: 18 },
              4: { cellWidth: 17, halign: 'center' },
              5: { cellWidth: 16, halign: 'center' },
              6: { cellWidth: 16, halign: 'center' },
              7: { cellWidth: 18, halign: 'center' },
              8: { cellWidth: 32, font: 'courier' },
              9: { cellWidth: 32 },
              10: { cellWidth: 19, halign: 'center', fontStyle: 'bold' },
            }
            : { 4: { cellWidth: 44 }, 5: { cellWidth: 30, halign: 'center', fontStyle: 'bold' } },
          margin: TABLE_MARGIN,
          didParseCell: function (data) {
            if (data.section !== 'body') return;
            if (data.column.index === severityColumn) {
              const level = data.cell.text.join(' ').split('/')[0].trim() as Severity;
              if (SEVERITY_RGB[level]) {
                data.cell.styles.textColor = SEVERITY_RGB[level];
                if (SEVERITY_ORDER[level] >= SEVERITY_ORDER.HIGH) data.cell.styles.fontStyle = 'bold';
              }
              return;
            }
            const text = data.cell.text.join('\n');
            // A mirror-ambiguous position must not read like every other row.
            if (isWifi && data.column.index === 9 && (text.includes(AMBIGUOUS_FLAG) || text.includes(UNRESOLVED_FLAG) || text.includes(MOVING_FLAG))) {
              data.cell.styles.textColor = [161, 98, 7];
              data.cell.styles.fontStyle = 'bold';
              return;
            }
            if (isWifi && data.column.index === 8 && (text.includes('no stated radius') || text.includes(MOVING_FLAG))) {
              data.cell.styles.textColor = [161, 98, 7];
              return;
            }
            // Unlocked WPS 2.0 is MEDIUM under rule set 9, so it is not drawn as
            // the red of a HIGH finding.
            if (text.includes('UNLOCKED 2.0')) {
              data.cell.styles.textColor = SEVERITY_RGB.MEDIUM;
              return;
            }
            if (text.includes('UNLOCKED') || text.includes('CREDENTIALS RECOVERED')) {
              data.cell.styles.textColor = [220, 38, 38];
              data.cell.styles.fontStyle = 'bold';
            } else if (/CONFIRMED|LIKELY|SUSPECTED/.test(text) && data.column.index === 7) {
              data.cell.styles.textColor = [217, 119, 6];
              data.cell.styles.fontStyle = 'bold';
            } else if (text.includes('no fix')) {
              data.cell.styles.textColor = [130, 130, 130];
            }
          }
        });

        if (!isWifi) renderPassiveCapture(layout, r);

        // One line explaining how the coordinates in this table were arrived at.
        // A latitude and longitude with no method attached invites a reader to
        // treat an RSSI-weighted guess as a surveyed position.
        if (isWifi) {
          let telemetryY = (doc as any).lastAutoTable.finalY + 6;
          const quality = summarisePositions(apsOf(r));
          const positioned = quality.positioned;
          if (quality.ambiguous > 0) {
            telemetryY = paragraph(
              ascii(
                `${quality.ambiguous} row(s) above are flagged ${AMBIGUOUS_FLAG}. For those, the coordinate printed is one of TWO positions that fit the measurements equally well - one on each side of the route - and it must not be read as a fix. Both candidates and their separation are listed in the POSITION QUALITY section of this report.`
              ),
              telemetryY, { size: 8, bold: true, color: [161, 98, 7], lead: 3.6 }
            );
            telemetryY += 2;
          }
          if (quality.moving > 0) {
            telemetryY = paragraph(
              ascii(
                `${quality.moving} row(s) above are flagged ${MOVING_FLAG}. Each was heard strongly from places too far apart for a fixed transmitter, so it travelled with the receiver (a phone hotspot or an in-vehicle device) and no position is given for it. Its findings stand. They are listed in the POSITION QUALITY section of this report.`
              ),
              telemetryY, { size: 8, bold: true, color: [161, 98, 7], lead: 3.6 }
            );
            telemetryY += 2;
          }
          if (quality.unresolved > 0) {
            telemetryY = paragraph(
              ascii(
                `${quality.unresolved} row(s) above are flagged ${UNRESOLVED_FLAG}. No position could be derived for those: the receiver did not move far enough past them, so the coordinate printed is where the sightings were taken, not where the radio is, and only the radius is a claim. They are listed in the POSITION QUALITY section of this report.`
              ),
              telemetryY, { size: 8, bold: true, color: [161, 98, 7], lead: 3.6 }
            );
            telemetryY += 2;
          }
          telemetryY = paragraph(
            ascii(
              `POSITIONS: ${positioned} of ${quality.total} access point(s) carry an estimated position. The figure under each coordinate is the radius containing roughly 95% of the posterior for that position; ${quality.radiusMissing} positioned row(s) carry no stated radius, which means the estimator could not produce one and the coordinate cannot be weighed. Every coordinate above is an estimate inferred from received-signal observations taken along the route the operator travelled; none is a surveyed location, and the true radio may sit tens of metres away, typically toward the nearest building. `
              + (methodsSeen.size
                ? Array.from(methodsSeen).map(m => `${locationMethodLabel(m)}: ${locationMethodNote(m)}`).join(' ')
                : 'No estimator was recorded for these positions, so their accuracy characteristics cannot be stated.')
              + ' The percentage beside the method is a display figure derived from that radius, not a probability; the mapping back to metres is given in the method appendix.'
            ),
            telemetryY, { size: 7.5, color: [90, 90, 90], lead: 3.4 }
          );
          if (positioned < quality.total) {
            telemetryY = paragraph(
              'An access point shown as "no fix" was observed without a usable GPS position. It was detected; it simply cannot be placed on a map, so its absence from any map export is a gap in positioning and not in detection.',
              telemetryY, { size: 7.5, color: [161, 98, 7], lead: 3.4 }
            );
          }
          const keySentence = keyManagementSentence(apsOf(r));
          if (keySentence) {
            paragraph(ascii(keySentence), telemetryY + 1, { size: 7.5, color: [90, 90, 90], lead: 3.4 });
          }
        }
      }
}
