/**
 * Section 3 of the report: the executive summary.
 *
 * Moved out of `buildAndSavePDF` verbatim: the body below is the code that was
 * inline, unchanged. The only edits are the values it now takes as parameters
 * instead of reading them from the closure, and `npm run test:export` was run
 * before and after to confirm the document says exactly what it said.
 */
import autoTable from 'jspdf-autotable';

import { ascii, isWirelessReport, PROVENANCE_LABEL, provenanceOf, surveyKindsOf } from '../archive';
import { SEVERITY_ORDER, type Severity } from '../../riskEngine';
import { SEVERITY_RGB } from '../../severityStyle';
import { geometry, TABLE_MARGIN } from '../geometry';
import { keyFindingLines } from '../keyFindings';
import { showDbTime } from '../../time';
import type { ReportData } from '../assemble';
import { truncateToWidth, type PdfLayout } from '../layout';
import { networksFromDevices } from '../../devices';

export interface ExecutiveSummaryOptions {
  /** The document's own identifier, as the cover prints it. */
  reportIdStr: string;
}

export function renderExecutiveSummary(
  layout: PdfLayout,
  data: ReportData,
  { reportIdStr }: ExecutiveSummaryOptions,
): void {
  const { doc, tocEntries, fit, paragraph } = layout;
  const {
    reportsArray, isMulti, simulatedReports, fieldReports, anySimulated, allSimulated,
    isMixedProvenance, allFindings, overall, totalAPs, totalDevices, totalNodes,
    methodology,
  } = data;
      // --- 3. EXECUTIVE SUMMARY PAGE ---
      doc.addPage('a4', 'portrait');
      tocEntries.push({ title: 'EXECUTIVE SUMMARY', page: (doc as any).internal.getNumberOfPages() });

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(22);
      doc.setTextColor(0, 0, 0);
      doc.text('EXECUTIVE SUMMARY', 14, 25);

      // THREAT LEVEL BADGE REMOVED
      // "Critical" now means the rule set said so, at CRITICAL or HIGH.
      const hasCritical = overall.significant > 0;

      doc.setDrawColor(220, 38, 38);
      doc.setLineWidth(1);
      doc.line(geometry(doc).left, 28.5, geometry(doc).right, 28.5);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(11);
      doc.setTextColor(50, 50, 50);
      /*
        What was assessed, in the words of an audit.

        The consolidated paragraph said the sweeps were run "to passively and
        actively map the external and internal attack surfaces". This tool never
        scans anything external: a wireless survey listens to what is in radio
        range, and a LAN audit probes the address ranges it was given from the
        machine it ran on. The single-archive one called itself a "Tactical
        Intelligence Report" on a "reconnaissance" or an "intrusion sweep",
        which is v1's framing and describes a different kind of tool.
      */
      const wirelessCount = reportsArray.filter(isWirelessReport).length;
      const lanCount = reportsArray.length - wirelessCount;
      const count = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;
      const closing = 'The findings below are rated by the rule set named in the method appendix and are intended for the people responsible for these networks, to decide what to fix first. Handle this document as confidential.';
      const execText = isMulti
        ? `This report consolidates ${reportsArray.length} archives: ${[
            wirelessCount ? count(wirelessCount, 'wireless survey') : '',
            lanCount ? count(lanCount, 'LAN audit') : '',
          ].filter(Boolean).join(' and ')}, recorded with LOCKON EWAC. `
          + (wirelessCount ? 'A wireless survey records what the access points in radio range broadcast and assesses their configuration from that; it does not connect to or log in to any of them. ' : '')
          + (lanCount ? 'A LAN audit probes the hosts in the address ranges it was given, from the machine it ran on, and assesses the services they expose. ' : '')
          + `Nothing outside ${wirelessCount && lanCount ? 'those surveys and address ranges' : wirelessCount ? 'the surveyed area' : 'those address ranges'} was assessed, and this document says nothing about how the organisation appears from the internet.\n\n${closing}`
        : isWirelessReport(reportsArray[0])
          ? `This report sets out the results of a wireless survey of ${ascii(reportsArray[0].targetName)}, recorded with LOCKON EWAC. The survey recorded what the access points in radio range broadcast, assessed their configuration from that, and estimated where each one is; it did not connect to or log in to any of them.\n\n${closing}`
          : `This report sets out the results of an audit of the hosts in ${ascii(reportsArray[0].targetName)}, recorded with LOCKON EWAC from the machine it ran on. The audit looked for hosts in the address ranges it was given and probed the ones it found for the services they expose; nothing outside those ranges was assessed, and the subnet sweep coverage section states how much of each range was probed.\n\n${closing}`;
      const splitText = doc.splitTextToSize(execText, 180);
      let currentY = 40;
      doc.text(splitText, 14, currentY);
      currentY += (splitText.length * 6) + 5;

      /*
        What this report is made of, by archive id.

        A consolidated report's own identifier is derived from these ids, and the
        per-archive figures elsewhere in the document refer to them — but they
        appeared nowhere in the PDF, so a recipient could not tell which archives
        they were holding a report about, and could not ask for one of them
        specifically. Origin and provenance are in the same row because they are
        the two things that decide how much any of the rest is worth.
      */
      if (isMulti) {
        autoTable(doc, {
          startY: currentY,
          // The document's margins, not autotable's default 14.1 mm: the Source
          // column ended at 195.9 mm on a page whose content stops at 194.
          margin: TABLE_MARGIN,
          head: [['#', 'Archive id', 'Operation', 'Recorded', 'Source']],
          body: reportsArray.map((r, i) => [
            String(i + 1),
            ascii(r.id),
            ascii(r.targetName),
            // The cover's clock: local, Gregorian, zone named.
            showDbTime(r.timestamp, { zone: true, fallback: 'not recorded' }),
            PROVENANCE_LABEL[provenanceOf(r)].short,
          ]),
          theme: 'grid',
          styles: { fontSize: 7.5, cellPadding: 2, overflow: 'linebreak', textColor: [0, 0, 0] },
          headStyles: { fillColor: [30, 41, 59], textColor: 255, fontStyle: 'bold', fontSize: 8 },
          columnStyles: { 0: { cellWidth: 8 }, 1: { font: 'courier', fontSize: 6.5, cellWidth: 44 } },
          didParseCell: (data: any) => {
            if (data.section !== 'body' || data.column.index !== 4) return;
            const text = String(data.cell.raw ?? '');
            if (text !== PROVENANCE_LABEL.FIELD.short) {
              data.cell.styles.textColor = [161, 98, 7];
              data.cell.styles.fontStyle = 'bold';
            }
          },
        });
        currentY = (doc as any).lastAutoTable.finalY + 6;
        currentY = paragraph(
          ascii(`This report's identifier, ${reportIdStr}, is derived from the archive ids above: the same selection always produces the same identifier, and a different selection produces a different one.`),
          currentY, { size: 8, color: [110, 110, 110] }
        );
        currentY += 4;
      }

      // ── Simulated-data statement, in the summary a manager actually reads ──
      if (anySimulated) {
        // Through `ascii()`: one character outside the font's set made jsPDF
        // re-encode the whole sentence as UTF-16, not just the name.
        const simNames = simulatedReports.map(r => ascii(r.targetName)).join(', ');
        const fieldNames = fieldReports.map(r => ascii(r.targetName)).join(', ');
        const simSentence = allSimulated
          ? `DATA PROVENANCE - SIMULATED: ${isMulti ? 'All ' + reportsArray.length + ' operations in this report' : 'This operation'} (${simNames}) ${isMulti ? 'were' : 'was'} produced by the LOCKON hardware simulator, not by a live radio or a live network interface. The findings below are NOT field-verified: they demonstrate what the toolchain reports, and must not be cited as evidence that the named targets are exposed. Re-run against live hardware before any remediation decision is taken on this basis.`
          : `DATA PROVENANCE - MIXED: ${simulatedReports.length} of the ${reportsArray.length} operations consolidated here came from the LOCKON hardware simulator and are NOT field-verified - namely: ${simNames}. The remaining ${fieldReports.length} operation(s) were captured from live hardware: ${fieldNames}. Findings attributed to the simulated operations must not be cited as evidence of real-world exposure.`;

        doc.setFont('helvetica', 'normal');
        doc.setFontSize(9);
        const simLines = doc.splitTextToSize(simSentence, 172);
        const simBoxHeight = simLines.length * 4.6 + 12;
        currentY = fit(currentY, simBoxHeight);

        doc.setFillColor(254, 252, 232); // amber-50
        doc.setDrawColor(234, 179, 8);
        doc.setLineWidth(0.8);
        doc.rect(geometry(doc).left, currentY, geometry(doc).contentWidth, simBoxHeight, 'FD');

        doc.setFont('helvetica', 'bold');
        doc.setFontSize(10);
        doc.setTextColor(161, 98, 7); // amber-700
        doc.text(allSimulated ? 'SIMULATED OPERATION - NOT FIELD-VERIFIED' : 'CONTAINS SIMULATED OPERATIONS - NOT FIELD-VERIFIED', 19, currentY + 7);

        doc.setFont('helvetica', 'normal');
        doc.setFontSize(9);
        doc.setTextColor(50, 50, 50);
        doc.text(simLines, 19, currentY + 13);

        currentY += simBoxHeight + 8;
        doc.setLineWidth(0.5);
      }

      if (isMulti) {
        currentY = fit(currentY, 18);
        doc.setFont('helvetica', 'bold');
        doc.setFontSize(10);
        doc.setTextColor(0, 0, 0);
        doc.text('TARGETS IN SCOPE:', 14, currentY);
        currentY += 6;

        if (isMixedProvenance) {
          doc.setFont('helvetica', 'bold');
          doc.setFontSize(9);
          doc.setTextColor(161, 98, 7);
          doc.text('This export mixes live field data with simulated data. Each target below is tagged with its provenance.', 18, currentY);
          currentY += 6;
          doc.setFontSize(10);
        }

        doc.setFont('helvetica', 'normal');
        doc.setTextColor(50, 50, 50);
        reportsArray.forEach((r, idx) => {
          currentY = fit(currentY, 6);
          // The same label the Source column and the exports give this archive:
          // an imported one is not field data just because it is not simulated.
          const kind = provenanceOf(r);
          const tag = `[${PROVENANCE_LABEL[kind].text}]`;
          doc.setFont('helvetica', 'bold');
          doc.setFontSize(10);
          const tagWidth = doc.getTextWidth(tag);
          doc.setTextColor(50, 50, 50);
          doc.setFont('helvetica', 'normal');
          // The name is cut, not the provenance tag after it: the tag is the
          // part of this line a reader must not lose.
          const suffix = ` (${isWirelessReport(r) ? 'WLAN' : 'LAN'})`;
          const name = truncateToWidth(
            doc, `[${idx + 1}] ${ascii(r.targetName)}`,
            geometry(doc).right - 18 - tagWidth - 3 - doc.getTextWidth(suffix),
          );
          const label = `${name}${suffix}`;
          doc.text(label, 18, currentY);

          const tagX = 18 + doc.getTextWidth(label) + 3;
          doc.setFont('helvetica', 'bold');
          if (kind !== 'FIELD') {
            doc.setTextColor(161, 98, 7);
          } else {
            doc.setTextColor(13, 148, 136);
          }
          doc.text(tag, tagX, currentY);
          currentY += 5;
        });
        doc.setFont('helvetica', 'normal');
        doc.setTextColor(50, 50, 50);
        currentY += 5;
      }

      // Asset counts. Deliberately no "vulnerable" column here: a single number
      // cannot carry a five-level scale, and the old one disagreed with the table
      // it sat above.
      // A kind of survey the document does not contain is N/A, not 0: "0 access
      // points" under a LAN sweep reads as a wireless survey that found none.
      const kinds = surveyKindsOf(reportsArray);
      currentY = fit(currentY, 30);
      autoTable(doc, {
        startY: currentY,
        margin: TABLE_MARGIN,
        head: [['ACCESS POINTS', 'LAN NODES', 'FINDINGS RAISED', 'CRITICAL + HIGH']],
        body: [[
          kinds.wireless ? totalAPs.toString() : 'N/A',
          kinds.lan ? totalNodes.toString() : 'N/A',
          overall.total.toString(),
          overall.significant.toString(),
        ]],
        theme: 'grid',
        headStyles: { fillColor: [15, 23, 42], textColor: 255, fontStyle: 'bold', halign: 'center', fontSize: 8.5 },
        bodyStyles: { font: 'courier', halign: 'center', fontSize: 18, fontStyle: 'bold', textColor: [0, 0, 0] },
        didParseCell: function (data) {
          if (data.section === 'body' && data.column.index === 3 && parseInt(data.cell.text[0] || '0') > 0) {
            data.cell.styles.textColor = [220, 38, 38];
          }
        }
      });

      let summaryFinalY = (doc as any).lastAutoTable.finalY + 4;
      /*
        What the CRITICAL + HIGH figure is, under it. It holds SUSPECTED
        findings out and counts an access-point issue once per network, so it
        is smaller than the CRITICAL and HIGH columns below; without this line
        the two tables read as a contradiction.
      */
      summaryFinalY = paragraph(
        ascii((kinds.wireless
          // A BSSID is one network, not one device: a router broadcasting two
          // bands and a guest network is four. Said under the tile so 510 is
          // not read as 510 boxes to visit; findings stay per network.
          ? `ACCESS POINTS counts networks: ${networksFromDevices(totalAPs, totalDevices)}${totalDevices !== null ? ', grouped by MAC address and where they were heard' : ''}. Each network's findings are its own. `
          : '')
          + 'CRITICAL + HIGH counts issues observed or inferred from strong evidence, once per network name for access-point configuration.'
          + (overall.toVerify > 0
            ? ` A further ${overall.toVerify} CRITICAL or HIGH issue(s) are SUSPECTED and are not counted until verified by hand.`
            : '')
          + ' The table below counts every finding.'),
        summaryFinalY, { size: 8, color: [110, 110, 110] }
      );
      summaryFinalY += 6;

      // --- FINDINGS BY SEVERITY AND CONFIDENCE ---
      // Both axes, side by side, because they answer different questions: how bad
      // it would be, and how sure this tool is. A SUSPECTED rogue access point is a
      // high-severity finding at low confidence, not a low-severity one.
      summaryFinalY = fit(summaryFinalY, 40);
      autoTable(doc, {
        startY: summaryFinalY,
        margin: TABLE_MARGIN,
        head: [['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']],
        body: [[
          String(overall.bySeverity.CRITICAL), String(overall.bySeverity.HIGH),
          String(overall.bySeverity.MEDIUM), String(overall.bySeverity.LOW),
          String(overall.bySeverity.INFO),
        ]],
        theme: 'grid',
        headStyles: { fillColor: [15, 23, 42], textColor: 255, fontStyle: 'bold', halign: 'center', fontSize: 8.5 },
        bodyStyles: { font: 'courier', halign: 'center', fontSize: 16, fontStyle: 'bold', textColor: [0, 0, 0] },
        didParseCell: (data) => {
          if (data.section !== 'body') return;
          const levels: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
          const level = levels[data.column.index];
          if (level && parseInt(data.cell.text[0] || '0') > 0) {
            data.cell.styles.textColor = SEVERITY_RGB[level];
          }
        }
      });
      summaryFinalY = (doc as any).lastAutoTable.finalY + 8;

      autoTable(doc, {
        startY: summaryFinalY,
        margin: TABLE_MARGIN,
        head: [['CONFIRMED (observed directly)', 'LIKELY (strong evidence, not exercised)', 'SUSPECTED (needs verification)']],
        body: [[
          String(overall.byConfidence.CONFIRMED),
          String(overall.byConfidence.LIKELY),
          String(overall.byConfidence.SUSPECTED),
        ]],
        theme: 'grid',
        headStyles: { fillColor: [30, 41, 59], textColor: 255, fontStyle: 'bold', halign: 'center', fontSize: 7.5 },
        bodyStyles: { font: 'courier', halign: 'center', fontSize: 14, fontStyle: 'bold', textColor: [0, 0, 0] },
      });
      summaryFinalY = (doc as any).lastAutoTable.finalY + 6;

      // `overall.worst` is null when nothing was assessed. Printing "INFO" there
      // stated a verdict where none was possible, so the two cases are now two
      // different sentences.
      const worstSentence = overall.worst === null
        ? 'No finding was raised, so there is no highest severity to report. That is not the same as an assessment that found nothing of concern: check the coverage section for what was actually surveyed before reading this as a clean result.'
        : `Highest severity present: ${overall.worst}.`;
      summaryFinalY = paragraph(
        // The previous wording claimed severity and confidence "neither modifies
        // the other", which the rogue-AP rule does not honour: its verdict scales
        // the score as well as the confidence. Stating the exception rather than
        // denying it, since the appendix publishes the ladder either way.
        ascii(`${worstSentence} Every severity in this document was produced by rule set ${methodology.id} version ${methodology.version}; the score bands and the individual rule scores are printed in the method appendix at the end, so any label here can be checked against the rule that produced it. Severity and confidence are reported as separate columns and a low confidence never raises a severity. For most rules the two are independent; the rogue-AP rule is the exception, where the strength of the verdict scales the score as well, so a SUSPECTED rogue is deliberately ranked below a CONFIRMED one.`),
        summaryFinalY, { size: 9, color: [80, 80, 80] }
      );
      summaryFinalY += 4;

      // --- KEY CRITICAL FINDINGS ---
      // Driven off the rule set's own categories, so this list cannot say something
      // the tables further down contradict -- and every category at HIGH or above
      // gets a line, so it cannot be empty under a non-zero headline. See
      // `keyFindings.ts`.
      if (hasCritical) {
        const findings = keyFindingLines(allFindings, {
          anySimulated, allSimulated, simulatedCount: simulatedReports.length,
        });

        /*
          Wrapped to the box, and the box sized to what was wrapped.

          Each bullet was one `doc.text` call at a fixed 6 mm pitch, so a bullet
          longer than the box simply ran on: the WPS line ended at 197.4 mm, past
          the box's edge at 194. A continuation line is indented under the
          bullet's text so it reads as the same item.
        */
        const geo = geometry(doc);
        const TEXT_X = 18;
        const INDENT = 3;
        const wrapW = geo.right - 4 - TEXT_X;
        const LINE = 5;
        const wrapped = findings.map(line => {
          doc.setFont('helvetica', line.includes('PROVENANCE') ? 'bold' : 'normal');
          doc.setFontSize(10);
          const [first, ...rest] = doc.splitTextToSize(line, wrapW) as string[];
          const tail = rest.length ? doc.splitTextToSize(rest.join(' '), wrapW - INDENT) as string[] : [];
          return { line, parts: [first, ...tail] };
        });
        const bodyHeight = wrapped.reduce((h, w) => h + w.parts.length * LINE + 1, 0);
        const findingsBoxHeight = 12 + bodyHeight;
        summaryFinalY = fit(summaryFinalY, findingsBoxHeight);
        doc.setFillColor(254, 242, 242); // very light red
        doc.setDrawColor(220, 38, 38);
        doc.setLineWidth(0.5);
        doc.rect(geo.left, summaryFinalY, geo.contentWidth, findingsBoxHeight, 'FD');

        doc.setFontSize(11);
        doc.setTextColor(220, 38, 38);
        doc.setFont('helvetica', 'bold');
        doc.text('KEY CRITICAL FINDINGS', TEXT_X, summaryFinalY + 7);

        doc.setFont('helvetica', 'normal');
        doc.setFontSize(10);
        doc.setTextColor(50, 50, 50);

        let findingY = summaryFinalY + 14;
        wrapped.forEach(({ line, parts }) => {
          if (line.includes('PROVENANCE')) {
            doc.setFont('helvetica', 'bold');
            doc.setTextColor(161, 98, 7);
          } else {
            doc.setFont('helvetica', 'normal');
            doc.setTextColor(50, 50, 50);
          }
          parts.forEach((part, i) => {
            doc.text(part, i === 0 ? TEXT_X : TEXT_X + INDENT, findingY);
            findingY += LINE;
          });
          findingY += 1;
        });
        doc.setFont('helvetica', 'normal');
        doc.setTextColor(50, 50, 50);

        summaryFinalY += findingsBoxHeight + 10;

        // --- ACTIONABLE REMEDIATION MATRIX ---
        summaryFinalY = fit(summaryFinalY, 40);
        doc.setFontSize(14);
        doc.setTextColor(0, 0, 0);
        doc.setFont('helvetica', 'bold');
        doc.text('ACTIONABLE REMEDIATION MATRIX', 14, summaryFinalY);

        // One row per distinct issue the rule set actually raised, carrying the
        // remediation text the rule itself supplies. The old matrix had three
        // hardcoded rows and never mentioned WPS or a rogue access point.
        const remSeen = new Set<string>();
        const remBody: string[][] = [];
        for (const f of [...allFindings].sort((a, b) => b.risk_score - a.risk_score)) {
          if (SEVERITY_ORDER[f.severity] < SEVERITY_ORDER['MEDIUM']) continue;
          const key = `${f.category}|${f.remediation ?? ''}`;
          if (remSeen.has(key)) continue;
          remSeen.add(key);
          /*
            The findings this row is actually about.

            This counted the whole category at every severity — including the
            sub-threshold findings the `continue` above has just excluded from the
            matrix — and one category legitimately produces several rows, because
            `ENCRYPTION_RULES` supplies different remediation text per mode. So three
            encryption rows each printed the same whole-category total: 3 OPEN + 2 WEP
            + 1 WPA1 + 12 unrecognised-mode gave "Findings: 18" three times, summing to
            54 in a document whose FINDINGS RAISED tile says 18, and the CRITICAL row
            claimed 18 access points needed "Enable WPA2-Enterprise or WPA3" when 3
            did.

            Keyed the same way the row is, so the number and the row describe the same
            set, and filtered to the same severity floor the matrix uses.
          */
          const affected = allFindings.filter(
            x => SEVERITY_ORDER[x.severity] >= SEVERITY_ORDER['MEDIUM']
              && `${x.category}|${x.remediation ?? ''}` === key,
          ).length;
          remBody.push([
            f.severity,
            ascii(f.category.replace(/_/g, ' ').toUpperCase()),
            `${affected}`,
            ascii(f.remediation || 'No remediation text is attached to this rule.'),
          ]);
        }
        if (remBody.length === 0) {
          remBody.push(['INFO', 'NONE AT MEDIUM OR ABOVE', '0', 'No finding reached MEDIUM, so no remediation is proposed here.']);
        }

        autoTable(doc, {
          startY: summaryFinalY + 5,
          head: [['Severity', 'Issue class', 'Findings', 'Recommended remediation (from the rule that raised it)']],
          body: remBody,
          theme: 'grid',
          margin: TABLE_MARGIN,
          headStyles: { fillColor: [220, 38, 38], textColor: 255, fontSize: 8.5 },
          styles: { fontSize: 8.5, cellPadding: 2.4, overflow: 'linebreak', textColor: [0, 0, 0] },
          columnStyles: {
            0: { cellWidth: 20, fontStyle: 'bold', halign: 'center' },
            1: { cellWidth: 36, fontStyle: 'bold' },
            2: { cellWidth: 16, halign: 'center' },
          },
          didParseCell: (data) => {
            if (data.section !== 'body' || data.column.index !== 0) return;
            const level = data.cell.text[0] as Severity;
            if (SEVERITY_RGB[level]) data.cell.styles.textColor = SEVERITY_RGB[level];
          }
        });

        summaryFinalY = (doc as any).lastAutoTable.finalY + 15;
      } else {
        summaryFinalY = fit(summaryFinalY, 18);
        doc.setFillColor(240, 253, 244); // light green
        doc.setDrawColor(16, 185, 129);
        doc.setLineWidth(0.5);
        doc.rect(geometry(doc).left, summaryFinalY, geometry(doc).contentWidth, 15, 'FD');
        doc.setFontSize(10);
        doc.setTextColor(16, 185, 129);
        doc.setFont('helvetica', 'bold');
        doc.text('No finding reached HIGH or CRITICAL under the rule set named above.', 18, summaryFinalY + 9);
        summaryFinalY += 20;
        // Points at the coverage sections this document actually has.
        const readWith = [
          kinds.wireless ? 'the survey coverage section, which states where the operator actually went' : '',
          kinds.lan ? 'the subnet sweep coverage section, which states how many addresses were actually probed' : '',
          kinds.wireless
            ? 'the method appendix, which states which 802.11 features this hardware could exercise at all'
            : 'the method appendix, which states what each sweep tried',
        ].filter(Boolean);
        summaryFinalY = paragraph(
          `This is not a statement that the environment is secure. It means nothing observed during this operation met the HIGH threshold. Read it together with ${readWith.slice(0, -1).join(', ')} and with ${readWith[readWith.length - 1]}.`,
          summaryFinalY, { size: 9, color: [80, 80, 80] }
        );
        summaryFinalY += 5;
      }
}
