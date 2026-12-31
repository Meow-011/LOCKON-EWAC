/**
 * Section 12 of the report: the retest and remediation delta.
 *
 * Moved out of `buildAndSavePDF` verbatim: the body below is the code that was
 * inline, unchanged. The only edits are the values it now takes as parameters
 * instead of reading them from the closure, and `npm run test:export` was run
 * before and after to confirm the document says exactly what it said.
 */
import autoTable from 'jspdf-autotable';
import { ascii } from '../archive';
import { type Severity } from '../../riskEngine';
import { SEVERITY_RGB } from '../../severityStyle';
import { TABLE_MARGIN } from '../geometry';
import type { ReportData } from '../assemble';
import type { PdfLayout } from '../layout';
import type { DeltaFinding, RetestDelta } from '../../findingsDB';
import { cveDataCovers } from '../../retestEvidence';
// `baseline_at` is the baseline row's `created_at`: SQLite UTC with no zone.
import { showDbTime } from '../../time';

/**
 * When the baseline's data was gathered, and when it was recorded as a
 * baseline where that prints differently. Only the recorded time was printed
 * ("taken"), so a sweep four weeks old, recorded on the day of the retest, read
 * as taken that day (the review of v2.1.2). A sweep "ended", not "completed":
 * HALT records the time too.
 *
 * Why a time cannot be told depends on what the baseline names. It spoke of
 * "its sweep" for every baseline, and said this computer did not hold the
 * archive of one recorded from a host report while it did (the review of
 * v2.1.3). A baseline recorded from v2.1.4 keeps its archive's time, so only
 * one whose archive carried no readable time is told from it; the rest are
 * older baselines, told by what they name.
 */
function baselineWhen(retest: Pick<RetestDelta, 'baseline_at' | 'baseline_gathered_at' | 'baseline_gathered_from' | 'baseline_kind' | 'baseline_source'>): string {
  const recorded = showDbTime(retest.baseline_at, { zone: true, fallback: '' });
  const gathered = showDbTime(retest.baseline_gathered_at, { zone: true, fallback: '' });
  if (!gathered) {
    const why = retest.baseline_source ? 'the archive it was recorded from records no time'
      : retest.baseline_kind === 'sweep' ? 'this computer holds neither its archive nor the time its sweep ended'
      : retest.baseline_kind === 'survey' ? 'this computer no longer holds the archive of its survey'
      : 'this baseline does not name the sweep or survey it came from';
    return `recorded as a baseline ${recorded || 'at an unrecorded time'}; when its data was gathered cannot be told, as ${why}`;
  }
  const source = retest.baseline_gathered_from === 'sweep' ? 'from a sweep that ended' : 'from an archive saved';
  return `${source} ${gathered}${recorded && recorded !== gathered ? `, recorded as a baseline ${recorded}` : ''}`;
}

/** One side's CVE data for the table: each archive's date and size, each once. */
function cveDataText(data: RetestDelta['baseline_cve_data']): string {
  if (!data.length) return 'not recorded';
  return [...new Set(data.map(({ at, entries }) => {
    const size = entries === null ? 'size not recorded' : `${entries.toLocaleString('en-US')} entries`;
    return at === null ? 'not recorded' : `${showDbTime(at, { dateOnly: true })} (${size})`;
  }))].join('; ');
}

/** What the two dates mean for the CVE findings below, or nothing where each side's data covers the other's. */
function cveDataNote({ baseline_cve_data: then, retest_cve_data: now }: Pick<RetestDelta, 'baseline_cve_data' | 'retest_cve_data'>): string {
  if (!then.length || !now.length) return '';
  return [
    cveDataCovers(then, now) ? '' : 'The baseline\'s CVE data does not cover this document\'s (it is older, much smaller, or not recorded), so a CVE matched from a version that only this document lists, on a port the baseline lists open, is under NOT CHECKED IN THE BASELINE.',
    cveDataCovers(now, then) ? '' : 'This document\'s CVE data does not cover the baseline\'s (it is older, much smaller, or not recorded), so a CVE only the baseline lists is under NOT RE-CHECKED unless its port was found closed or it was inferred from a Windows version that was read again.',
  ].filter(Boolean).join(' ');
}

/** "45 minutes", "1 h 5 min": how long an outage lasted, never rounded to nothing. */
function lasted(seconds: number): string {
  const minutes = Math.max(1, Math.round(seconds / 60));
  return minutes < 60 ? `${minutes} minute(s)` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export interface RetestDeltaOptions {
  /**
   * The baseline this export is being compared against, or null for none.
   *
   * A property of this export rather than of the archive: the operator chooses it
   * from the export menu, and `null` is a first-class choice shown as selected,
   * because they have to be able to see that the document claims nothing.
   */
  baselineId: number | null;
}

export function renderRetestDelta(
  layout: PdfLayout,
  data: ReportData,
  { baselineId }: RetestDeltaOptions,
): void {
  const { doc, tocEntries, fit, sectionHeading, paragraph, callout } = layout;
  const { retest, retestError, isMulti } = data;
      // --- 12. RETEST / REMEDIATION DELTA ---
      // The "did the fixes work" answer. Only printed when a baseline was chosen,
      // because inventing a comparison point would be worse than omitting one.
      if (baselineId !== null) {
        doc.addPage('a4', 'portrait');
        tocEntries.push({ title: 'RETEST / REMEDIATION DELTA', page: (doc as any).internal.getNumberOfPages() });
        let reY = sectionHeading('RETEST / REMEDIATION DELTA');

        if (retest?.baseline_unrecorded) {
          reY = callout(
            reY,
            'BASELINE HOLDS NO FINDINGS TO COMPARE',
            ascii(`Baseline "${retest.baseline_label ?? `#${baselineId}`}" was recorded by an earlier version, which kept only a count of its findings and not the findings themselves. No comparison is made and no remediation progress is claimed. Record a new baseline from the archive it should describe.`),
            [254, 242, 242], [220, 38, 38], [220, 38, 38]
          );
        } else if (retestError || !retest) {
          reY = callout(
            reY,
            'BASELINE COMPARISON COULD NOT BE MADE',
            ascii(`A retest baseline (#${baselineId}) was selected for this export but the comparison could not be produced${retestError ? `: ${retestError}` : '.'} No remediation progress is claimed in this document.`),
            [254, 242, 242], [220, 38, 38], [220, 38, 38]
          );
        } else {
          reY = paragraph(
            ascii(`Compared against baseline "${retest.baseline_label ?? `#${baselineId}`}", ${baselineWhen(retest)}: the findings of the archive it was recorded from, against the findings of the archives in this document. Findings are matched on a stable fingerprint of the subject and the issue, not on a score or a timestamp, so the same issue is recognised across visits rather than being reported as new each time.`),
            reY, { size: 9.5 }
          );
          reY += 4;

          /*
            A baseline from a sweep stopped before it finished holds nothing
            about the addresses the sweep never reached, and the section said
            only when the sweep ended (the review of v2.1.3). Said before the
            counts, as SUBNET SWEEP COVERAGE says it of a stopped sweep.
          */
          if (retest.baseline_stopped) {
            const { reached, planned } = retest.baseline_stopped;
            const after = reached !== null && planned !== null
              ? `It was stopped after ${reached} of ${planned} planned address(es).`
              : 'How many addresses it had reached before the stop was not recorded.';
            const named = retest.baseline_sweep_mode !== null
              ? ' A host its archive names as not probed (the probe failed) is under NOT CHECKED IN THE BASELINE instead.'
              : '';
            reY = callout(
              reY,
              'THE BASELINE\'S SWEEP WAS STOPPED BEFORE IT FINISHED',
              ascii(`${after} The baseline holds nothing about an address its sweep never reached, so a finding on such a host is listed below as NEWLY FOUND although nobody looked there then.${named}`),
              [254, 252, 232], [234, 179, 8], [161, 98, 7]
            );
            reY += 4;
          }

          // The same for a survey whose Wi-Fi was not scanning for part of its route.
          if (retest.baseline_wifi_outages) {
            const { count, seconds, unsure = 0 } = retest.baseline_wifi_outages;
            const said = [
              count ? `It was not scanning for ${lasted(seconds)}, in ${count} stretch(es).` : '',
              unsure ? `${count ? 'For another' : 'For'} ${lasted(unsure)} it is not known whether it was scanning.` : '',
            ].filter(Boolean).join(' ');
            reY = callout(
              reY,
              `THE BASELINE'S WI-FI ${count ? 'WAS NOT' : 'MAY NOT HAVE BEEN'} SCANNING FOR PART OF ITS SURVEY`,
              ascii(`${said} An access point passed ${count ? 'then was not heard, so its findings are listed below as NEWLY FOUND although nobody was listening there at the time'
                : 'then may not have been heard, and its findings would be listed below as NEWLY FOUND'}.`),
              [254, 252, 232], [234, 179, 8], [161, 98, 7]
            );
            reY += 4;
          }

          /*
            Which CVE data each side was matched against: a CVE that appears or
            goes can be the data's change and not the server's.
          */
          if (retest.baseline_cve_data.length || retest.retest_cve_data.length) {
            autoTable(doc, {
              startY: reY,
              head: [['CVE DATA AT THE BASELINE', 'CVE DATA IN THIS DOCUMENT']],
              body: [[ascii(cveDataText(retest.baseline_cve_data)), ascii(cveDataText(retest.retest_cve_data))]],
              theme: 'grid',
              margin: TABLE_MARGIN,
              headStyles: { fillColor: [15, 23, 42], textColor: 255, fontStyle: 'bold', halign: 'center', fontSize: 8 },
              bodyStyles: { halign: 'center', fontSize: 9, textColor: [0, 0, 0] },
              columnStyles: { 0: { cellWidth: 'auto' }, 1: { cellWidth: 'auto' } },
            });
            reY = (doc as any).lastAutoTable.finalY + 5;
            const note = cveDataNote(retest);
            if (note) reY = paragraph(ascii(note), reY, { size: 8.5, color: [110, 110, 110] }) + 3;
          }

          /*
            NOT CHECKED IN THE BASELINE is counted beside NEWLY FOUND rather
            than in it: a finding on a port the baseline's sweep never probed
            was counted as new, though nobody had looked there then. So was an
            SMB or weak-cipher finding a baseline from before v2.1.0 could not
            have raised, until v2.1.1 read the baseline's archive, until
            v2.1.3 every TLS finding after a QUICK or STEALTH baseline, which
            inspects no TLS, and until v2.1.4 every finding of a check the
            operator ran by hand only at the retest (INSPECT, WEB EXPOSURE, the
            SMB drawer's shares).
          */
          autoTable(doc, {
            startY: reY,
            head: [['NO LONGER SEEN', 'STILL OPEN', 'NEWLY FOUND', 'NOT RE-CHECKED', 'NOT CHECKED IN THE BASELINE']],
            body: [[
              String(retest.no_longer_seen.length), String(retest.still_open.length),
              String(retest.newly_found.length), String(retest.not_rechecked.length),
              String(retest.not_checked_then.length),
            ]],
            theme: 'grid',
            margin: TABLE_MARGIN,
            headStyles: { fillColor: [15, 23, 42], textColor: 255, fontStyle: 'bold', halign: 'center', fontSize: 8.5 },
            bodyStyles: { font: 'courier', halign: 'center', fontSize: 18, fontStyle: 'bold', textColor: [0, 0, 0] },
            didParseCell: (data) => {
              if (data.section !== 'body') return;
              const n = parseInt(data.cell.text[0] || '0');
              if (data.column.index === 0 && n > 0) data.cell.styles.textColor = [13, 148, 136];
              if (data.column.index === 1 && n > 0) data.cell.styles.textColor = [217, 119, 6];
              if (data.column.index === 2 && n > 0) data.cell.styles.textColor = [220, 38, 38];
              if (data.column.index >= 3 && n > 0) data.cell.styles.textColor = [110, 110, 110];
            }
          });
          reY = (doc as any).lastAutoTable.finalY + 8;

          const deltaGroup = (
            y: number,
            title: string,
            rows: DeltaFinding[],
            headFill: [number, number, number],
            emptyNote: string
          ) => {
            let cursor = fit(y, 22);
            doc.setFont('helvetica', 'bold');
            doc.setFontSize(10.5);
            doc.setTextColor(headFill[0], headFill[1], headFill[2]);
            doc.text(ascii(`${title} (${rows.length})`), 14, cursor);
            cursor += 5;

            if (rows.length === 0) {
              return paragraph(emptyNote, cursor, { size: 8.5, color: [110, 110, 110] }) + 4;
            }

            autoTable(doc, {
              startY: cursor,
              head: [['Severity', 'Subject', 'Finding']],
              body: rows.slice(0, 60).map(f => [
                f.severity,
                ascii(f.subject_id),
                ascii(f.title),
              ]),
              theme: 'grid',
              headStyles: { fillColor: headFill, textColor: 255, fontSize: 7.5 },
              styles: { fontSize: 7, cellPadding: 1.6, overflow: 'linebreak', textColor: [0, 0, 0] },
              columnStyles: {
                0: { cellWidth: 18, halign: 'center', fontStyle: 'bold' },
                1: { cellWidth: 36, font: 'courier' },
                2: { cellWidth: 124 },
              },
              margin: TABLE_MARGIN,
              didParseCell: (data) => {
                if (data.section === 'body' && data.column.index === 0) {
                  const level = data.cell.text[0] as Severity;
                  if (SEVERITY_RGB[level]) data.cell.styles.textColor = SEVERITY_RGB[level];
                }
              }
            });
            let after = (doc as any).lastAutoTable.finalY + 4;
            if (rows.length > 60) {
              /*
                Where the rest are (review of v2.1.3, retest-report idea 2):
                they appeared nowhere. The RETEST CSV is made from one
                archive, so for a document of several it is that archive's
                comparison alone, and the sentence says so.
              */
              const where = '(EXPORT menu, under DATA, with this baseline selected)';
              after = paragraph(
                ascii(`${rows.length - 60} further row(s) in this group are not printed. ${isMulti
                  ? `The RETEST CSV ${where} lists every row for one archive at a time, comparing that archive alone with the baseline.`
                  : `Every row of every group is in the RETEST CSV ${where}.`}`),
                after, { size: 7.5, color: [161, 98, 7] }
              ) + 3;
            }
            return after + 3;
          };

          reY = deltaGroup(reY, 'STILL OPEN SINCE THE BASELINE', retest.still_open, [217, 119, 6],
            'Nothing recorded at the baseline was observed again.');
          reY = deltaGroup(reY, 'NEWLY FOUND SINCE THE BASELINE', retest.newly_found, [37, 99, 235],
            retest.not_checked_then.length > 0
              ? 'Nothing was observed that the baseline did not already hold, apart from what it did not look for or did not read (below).'
              : 'Nothing was observed that the baseline did not already hold.');
          // Next to NEWLY FOUND, because it is the rest of what the baseline does not hold.
          reY = deltaGroup(reY, 'NOT CHECKED IN THE BASELINE', retest.not_checked_then, [100, 116, 139],
            retest.baseline_sweep_mode !== null
              ? 'Nothing was observed on a port the baseline\'s sweep is not known to have probed, by an SMB or TLS check or a check the operator runs by hand that its archive shows did not run on a port it lists open, on a host its archive names as not probed, or among the CVEs on a port it lists open where it did not read what the match rests on.'
              : retest.baseline_kind === 'survey'
                ? 'No finding here is known to rest on something the baseline\'s survey left unread. One on an access point that survey never heard is under NEWLY FOUND.'
                : 'The baseline does not name a LAN sweep this computer holds a record of, so which ports it probed cannot be told: every finding it does not hold is under NEWLY FOUND, unless its own record shows that it did not read what a CVE match rests on.');
          reY = deltaGroup(reY, 'NO LONGER SEEN', retest.no_longer_seen, [13, 148, 136],
            'No baseline finding was absent from a subject that was re-checked.');
          reY = deltaGroup(reY, 'NOT RE-CHECKED', retest.not_rechecked, [100, 116, 139],
            'Every baseline finding was either observed again or re-checked.');

          paragraph(
            'NO LONGER SEEN means the subject was surveyed again by a check that would have raised the issue, that check read what the issue rests on, and it was not observed: an access point\'s security where its mode was read again (with its ciphers and key management, for a finding that rests on them); a rogue access point where it was scored again while heard together with the network it was compared with; on a host, an exposed service only where a retest sweep is known to have probed that port: the ports its sweep record lists, or for a sweep recorded before sweeps listed them, what every version probes in its mode (QUICK and STEALTH probe nine TCP ports; only DEEP probes the database, remote-access and UDP services); a service CVE only where such a sweep read the product again with another version, against CVE data that is no older and not much smaller than the baseline\'s, or, for an advisory inferred from the Windows version, where a DEEP sweep read that version again; an SMB signing, SMBv1 or TLS finding only where the DEEP sweep\'s own check ran on that host and port at the baseline and completed at the retest; and any service CVE or finding of a service check (SMB, TLS, a web file, Telnet, Redis) where a retest sweep that saw the host probed its port and found it closed. That is evidence of remediation, not a record of it: confirm before closing. NOT RE-CHECKED means nothing in this document shows whether the issue is still there -- the subject was not surveyed, the finding came from a check that does not reach every subject and did not reach this one again (WPS, read only where a scan returned the beacon elements of the access point; the default-login test, run only on request), the check ran again but did not complete (a weak cipher family left untested, an HSTS request unanswered, an SMB reading not returned), what the finding rests on was not read again (a service that did not state its version, or stated the same one; an access point whose security was not read; a rogue access point heard without the network it was compared with), no retest sweep is known to have probed that port, or the address answered with another MAC address than at the baseline, so it may be another device. A check run by hand (INSPECT, WEB EXPOSURE, the SMB drawer) that ran again and found nothing also leaves its finding there while the port is open: its record does not tell a service that passed from one that did not answer, so confirm that fix by hand. Neither group is called fixed, because an access point that was switched off or out of range would otherwise look remediated. Hosts are matched by address, not by device: a host given another address since the baseline (a new DHCP lease) appears at its new address as NEWLY FOUND, and its findings at the old one are NOT RE-CHECKED only where both visits recorded the MAC address answering there and the two differ. A port-only Telnet, Redis or MySQL finding and the service check\'s finding that proved the problem on the same host and port are one issue: seen on both visits, it is STILL OPEN whichever visit ran the check, listed as this document holds it. So is one CVE on one host and port that the two visits filed under different evidence (a version match, a possibly backported one, an inference). NOT CHECKED IN THE BASELINE lists what this document found that the baseline lacks on a port the baseline\'s sweep is not known to have probed (an exposed service, a CVE, or a service check\'s finding), an OS-inferred advisory where that sweep was not DEEP, an SMB signing or SMBv1 finding on a host the baseline\'s archive lists with port 445 open but holds no such reading for, a TLS finding on a host and port the baseline\'s archive lists open but holds no TLS record for (QUICK and STEALTH inspect no TLS; DEEP inspects only a host\'s first HTTPS port), a weak cipher accepted only in families the baseline\'s TLS check marked not tested, a finding of a check the operator runs by hand (INSPECT, WEB EXPOSURE, the SMB drawer\'s share check) on a host and port the baseline\'s archive lists open but holds no record of that check for (for the web exposure check, none on that host, as a run can follow a redirect to another port), a CVE on a port the baseline lists open where it did not read another version of the product (it read no version, or the same one), where its CVE data is older or much smaller than this document\'s, or, for an advisory inferred from the Windows version, where it did not read that version, any finding on a host the baseline\'s archive names as not probed, any finding on a host missing from the record of a sweep too large for the baseline to keep whole, or a finding on an access point the baseline heard without reading what the finding rests on (its security, ciphers or key management; its WPS; for a rogue access point, the network it copies, not heard with it then): it is listed apart from NEWLY FOUND because nobody looked for it then, or what it rests on was not read, so it may have been there all along. On Wi-Fi, NEWLY FOUND does not mean an access point was absent at the baseline, only that the baseline\'s survey did not hear it or did not raise the issue: it may have been out of range, switched off, or passed while the Wi-Fi was not scanning. Nor is a finding known to be new where the baseline is from before v2.1.5 and the archive it was recorded from is gone, as nothing then says what it read.',
            fit(reY, 12), { size: 8, color: [110, 110, 110] }
          );
        }
      }
}
