/**
 * LOCKON EWAC — how much of each subnet the sweep actually touched.
 *
 * This section exists because of a specific way the tool could mislead. The LAN
 * sweep pre-filters a /24 with an ARP pass and probes only the addresses that
 * answered — on a wireless guest network that cut 254 addresses to 2 — and the
 * only number that used to leave the module was the filtered one. The report
 * said "swept the subnet, 0 hosts found", which is true of the two addresses it
 * looked at and reads as a statement about 254.
 *
 * So the three populations are kept apart here and never summed into a single
 * "scanned" figure: addresses in range, addresses actually probed, and
 * addresses never contacted at all. "Asked and silent" is a weak observation;
 * "never asked" is not an observation of anything, and a reader has to be able
 * to tell which one a blank line represents.
 *
 * Moved out of `buildAndSavePDF` verbatim by script; `pdfdiff` confirmed the
 * document is unchanged.
 */
import autoTable from 'jspdf-autotable';
import { ascii, dirbusterOf, isWirelessReport, smbEnumsOf, segmentationOf, sweepScopesOf, tlsInspectionsOf, traceroutePathsOf } from '../archive';
import { type Report as IntelReport } from '../../../stores/reportStore';
import { segmentationFindingRating } from '../../riskEngine';
import { probedWholeRange, skippedPrefilter } from '../../sweepScope';
import type { ReportData } from '../assemble';
import { TABLE_MARGIN } from '../geometry';
import { truncateToWidth, type PdfLayout } from '../layout';

/**
 * One subnet's coverage figures, with `null` for a figure the archive does not
 * record.
 *
 * Read as `Number(x) || 0`, a missing figure became a measured zero: a range of
 * unrecorded size printed "In range 0", and with the never-contacted count
 * absent every unprobed address was labelled "asked, silent". A count is read
 * from the stored camelCase key, or the engine's snake_case one in an archive
 * that kept the event as sent.
 */
export interface SweepFigures {
  subnet: string;
  mode: string;
  inRange: number | null;
  probed: number | null;
  neverSwept: number | null;
  /**
   * Planned but not probed because the sweep was stopped: these answered ARP
   * and were never port-probed, so they are neither silent nor never contacted.
   */
  notReached: number | null;
  /** In range, minus probed, never contacted and not reached; null unless all are known. */
  silent: number | null;
  /** Probed over in range; null unless both are known and the range is not empty. */
  ratio: number | null;
  aborted: boolean;
}

function countOf(s: any, camel: string, snake: string): number | null {
  for (const raw of [s?.[camel], s?.[snake]]) {
    if (raw === null || raw === undefined || raw === '') continue;
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 0) return n;
  }
  return null;
}

export function scopeFigures(s: any): SweepFigures {
  const inRange = countOf(s, 'addressesInRange', 'addresses_in_range');
  const probed = countOf(s, 'addressesProbed', 'addresses_probed');
  const neverSwept = countOf(s, 'addressesNeverSwept', 'addresses_never_swept');
  const aborted = s?.aborted === true;
  // Absent on a sweep that ran to its end (nothing was left unreached); on a
  // stopped one an absent figure is unknown, and so is the silent remainder.
  const notReachedRecorded = countOf(s, 'addressesNotReached', 'addresses_not_reached');
  const notReached = notReachedRecorded ?? (aborted ? null : 0);
  return {
    subnet: String(s?.subnet ?? 'unknown'),
    mode: String(s?.scanMode ?? s?.scan_mode ?? ''),
    inRange, probed, neverSwept, notReached,
    silent: inRange !== null && probed !== null && neverSwept !== null && notReached !== null
      ? Math.max(0, inRange - probed - neverSwept - notReached) : null,
    ratio: inRange !== null && probed !== null && inRange > 0 ? probed / inRange : null,
    aborted,
  };
}

/** A figure for a table cell: the number, or "not recorded". Never 0 for absent. */
const shown = (n: number | null) => (n === null ? 'not recorded' : String(n));

export function renderSweepCoverage(layout: PdfLayout, data: ReportData): void {
  const { doc, tocEntries, fit, sectionHeading, paragraph, callout } = layout;
  const { reportsArray } = data;

    // --- 6b. SUBNET SWEEP COVERAGE ---
  //
  // The LAN equivalent of the section above, and it answers the same question:
  // was this subnet swept, or were six addresses out of 253 contacted?
  //
  // The engine has always emitted these figures as `intrusion_scope`, with the
  // caveat that "absence here is not evidence that nothing is there". Nothing
  // subscribed to the event, so the numbers never reached the operator or this
  // document, and a narrow sweep read exactly like a thorough one.
  const lanReports = reportsArray.filter(r => !isWirelessReport(r));
  if (lanReports.length > 0) {
    doc.addPage('a4', 'portrait');
    tocEntries.push({ title: 'SUBNET SWEEP COVERAGE', page: (doc as any).internal.getNumberOfPages() });
    let swY = sectionHeading('SUBNET SWEEP COVERAGE');

    swY = paragraph(
      'A host only appears in this report if it was probed, and a sweep does not necessarily probe every address in a subnet. Outside DEEP mode the engine first asks which addresses answered ARP and probes only those, so a host that is powered on but silent, firewalled against ARP, or slow to answer is skipped. Separately, the sweep that populates the ARP table is capped per subnet — every datagram it sends to an unused address causes an ARP broadcast that the whole segment must process, and on a large range that would degrade the network being assessed. Addresses beyond that cap were never contacted at all. The two are counted separately below, because "asked and silent" is a weak observation while "never asked" is not an observation of anything.',
      swY, { size: 9.5 }
    );
    swY += 4;

    for (const r of lanReports) {
      const scopes = sweepScopesOf(r);
      swY = fit(swY, 24);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10.5);
      doc.setTextColor(30, 41, 59);
      doc.text(truncateToWidth(doc, ascii(`OPERATION: ${r.targetName}`).toUpperCase(), layout.contentWidth()), layout.left(), swY);
      swY += 6;

      /*
        A sweep the operator stopped, said before any figure.

        Its figures are what was probed before the stop, and an address the
        sweep had not reached yet is not an address that was asked and stayed
        silent. Recorded per subnet on the scope (`aborted: true`), or for the
        whole sweep on the archive.
      */
      const stoppedScopes = scopes.filter((s: any) => s?.aborted === true);
      const sweepStopped = (r.rawData as any)?.aborted === true;
      if (stoppedScopes.length > 0 || sweepStopped) {
        const which = stoppedScopes.length > 0
          ? `The sweep of ${stoppedScopes.map((s: any) => String(s?.subnet ?? 'an unnamed subnet')).join(', ')} was stopped`
          : 'This sweep was stopped';
        const unreached = stoppedScopes
          .map(scopeFigures)
          .reduce((n: number | null, f: SweepFigures) => (n === null || f.notReached === null ? null : n + f.notReached), 0);
        const unreachedLine = stoppedScopes.length > 0 && unreached !== null && unreached > 0
          ? ` ${unreached} address(es) had answered ARP and were waiting to be probed when it stopped; they are counted neither as silent nor as never contacted.`
          : '';
        /*
          A stopped subnet whose probed figure was never restated after the stop
          has none: the figure it had was the plan. Said, rather than left to the
          "not recorded" in its row.
        */
        const unknownProbed = stoppedScopes.filter((s: any) => scopeFigures(s).probed === null);
        const unknownLine = unknownProbed.length > 0
          ? ` How many addresses had been probed before the stop was not recorded for ${unknownProbed.map((s: any) => String(s?.subnet ?? 'an unnamed subnet')).join(', ')}, so no coverage figure is given for ${unknownProbed.length === 1 ? 'it' : 'them'}.`
          : '';
        swY = callout(
          swY,
          'THE SWEEP WAS STOPPED BEFORE IT FINISHED',
          ascii(`${which} before it finished. The coverage figures below are what had been probed before the stop, and the host count describes those addresses only.${unknownLine}${unreachedLine} An address the sweep had not reached was never examined, so no statement in this report -- including the absence of findings -- applies to it. Re-run the sweep to completion before treating the range as assessed.`),
          [254, 242, 242], [220, 38, 38], [220, 38, 38]
        );
        swY += 4;
      }

      if (scopes.length === 0) {
        // Older archives predate the recording. Saying so is the point: an
        // absent measurement must not read as a complete sweep.
        swY = callout(
          swY,
          'SWEEP COVERAGE WAS NOT RECORDED FOR THIS ARCHIVE',
          'This archive carries no per-subnet coverage figures, so this report cannot state how much of the subnet was probed. Do not read the host count below as a complete picture of the subnet: the sweep may have contacted only the addresses that answered ARP. Re-run the sweep to capture coverage.',
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        swY += 4;
        continue;
      }

      const figures = scopes.map(scopeFigures);

      autoTable(doc, {
        startY: swY,
        // The shared margins: these four tables set the sides alone, so a
        // continuation page began at 14.1 mm, over the running head, and a page
        // ended at 282.9, past the footer rule (review of v2.1.2).
        margin: TABLE_MARGIN,
        // "Silent" and "never contacted" are separate columns because they are
        // separate claims. An address that was asked and did not answer is a
        // weak observation; one that was never asked is not an observation at
        // all, and only the second kind can be caused by the sweep's own cap.
        head: [['Subnet', 'Mode', 'In range', 'Probed', 'Asked, silent', 'Never contacted', '% probed']],
        body: figures.map(f => [
          ascii(String(f.subnet)),
          ascii(f.mode),
          shown(f.inRange),
          shown(f.probed),
          shown(f.silent),
          shown(f.neverSwept),
          f.ratio !== null ? `${Math.round(f.ratio * 100)}%` : 'n/r',
        ]),
        theme: 'grid',
        styles: { fontSize: 8, cellPadding: 2 },
        headStyles: { fillColor: [30, 41, 59], textColor: 255, fontStyle: 'bold', fontSize: 8 },
        didParseCell: (data: any) => {
          if (data.section !== 'body') return;
          // Flag a materially incomplete sweep in the row itself, so it cannot
          // be skimmed past.
          if (data.column.index === 6) {
            const pct = parseInt(String(data.cell.raw), 10);
            if (Number.isFinite(pct) && pct < 25) {
              data.cell.styles.textColor = [220, 38, 38];
              data.cell.styles.fontStyle = 'bold';
            }
          }
          // Any address that was never contacted is worth the reader's eye.
          if (data.column.index === 5 && parseInt(String(data.cell.raw), 10) > 0) {
            data.cell.styles.textColor = [220, 38, 38];
            data.cell.styles.fontStyle = 'bold';
          }
        },
      });
      swY = (doc as any).lastAutoTable.finalY + 6;

      /*
        Hosts whose probe failed with an error. They answered ARP and were tried,
        so they are neither silent nor never contacted, and the table counts them
        nowhere but in what it leaves out of "Probed". Named, with the first error,
        so the reader can re-check them.
      */
      const withFailures = scopes.filter((s: any) => (countOf(s, 'addressesFailed', 'addresses_failed') ?? 0) > 0);
      if (withFailures.length > 0) {
        const lines = withFailures.map((s: any) => {
          const n = countOf(s, 'addressesFailed', 'addresses_failed') ?? 0;
          const hosts: { ip: string; error: string }[] = Array.isArray(s.failedHosts ?? s.failed_hosts)
            ? (s.failedHosts ?? s.failed_hosts) : [];
          const named = hosts.map(h => h.ip).join(', ');
          const more = n > hosts.length ? ` and ${n - hosts.length} more` : '';
          const why = hosts[0]?.error ? ` (${hosts[0].error})` : '';
          return `${s.subnet}: ${n}${named ? ` -- ${named}${more}` : ''}${why}.`;
        });
        swY = callout(
          swY,
          'SOME ADDRESSES COULD NOT BE PROBED',
          ascii(`The probe of these addresses failed with an error, so nothing is known about them: they are counted neither as probed nor as silent, and no absence of findings applies to them. ${lines.join(' ')} Re-run the sweep, or check these hosts by hand, before treating the range as assessed.`),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        swY += 4;
      }

      // A failed ARP read is not a coverage figure — it invalidates the
      // figures. Said before them, not after.
      //
      // Unless the sweep never used the pre-filter: a DEEP sweep probes the
      // whole range directly, so its ARP failure narrowed nothing, and calling
      // a subnet probed 254 of 254 "only a fallback sample" contradicted the row.
      //
      // And a DEEP sweep that skipped the pre-filter but did not probe the whole
      // range -- stopped, or its probe count not recorded -- is neither: the
      // failure narrowed nothing, and "the whole range was probed directly"
      // would contradict the "Probed 10 of 254" in its row.
      const arpFailuresAll = scopes.filter((s: any) => s.arpReadError);
      const wholeRange = (s: any) => {
        const f = scopeFigures(s);
        return probedWholeRange(f.inRange, f.probed, s?.discovery, f.aborted);
      };
      const arpFailures = arpFailuresAll.filter((s: any) => !wholeRange(s) && !skippedPrefilter(s?.discovery));
      const arpFailuresCovered = arpFailuresAll.filter(wholeRange);
      const arpFailuresUnfinished = arpFailuresAll.filter((s: any) => !wholeRange(s) && skippedPrefilter(s?.discovery));
      if (arpFailures.length > 0) {
        swY = callout(
          swY,
          'THE PRE-FILTER FAILED ON AT LEAST ONE SUBNET',
          ascii(`The ARP table could not be read for ${arpFailures.map((s: any) => s.subnet).join(', ')} `
            + `(${arpFailures[0].arpReadError}). The pre-filter that decides which addresses to probe is built from that table, so `
            + 'those sweeps covered only a fallback sample of the range. The host counts for those '
            + 'subnets describe the sample, not the subnet, and no absence of findings in them '
            + 'means anything. Re-run in DEEP mode, which ignores the pre-filter entirely.'),
          [254, 242, 242], [220, 38, 38], [220, 38, 38]
        );
        swY += 4;
      }
      if (arpFailuresCovered.length > 0) {
        swY = callout(
          swY,
          'THE ARP TABLE COULD NOT BE READ',
          ascii(`The ARP table could not be read for ${arpFailuresCovered.map((s: any) => s.subnet).join(', ')} `
            + `(${arpFailuresCovered[0].arpReadError}). The whole range was probed directly rather than through the ARP pre-filter, `
            + 'so the failure did not narrow the coverage shown above. Hardware addresses, and any comparison with the previous sweep, '
            + 'may be missing for those subnets.'),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        swY += 4;
      }
      if (arpFailuresUnfinished.length > 0) {
        swY = callout(
          swY,
          'THE ARP TABLE COULD NOT BE READ',
          ascii(`The ARP table could not be read for ${arpFailuresUnfinished.map((s: any) => s.subnet).join(', ')} `
            + `(${arpFailuresUnfinished[0].arpReadError}). Those sweeps did not use the ARP pre-filter, so the failure did not narrow what they set out to probe. `
            + 'They did not probe the whole range, though: each was stopped before it finished, or its probe count was not recorded, '
            + 'so the coverage is only what is shown above. Hardware addresses, and any comparison with the previous sweep, '
            + 'may be missing for those subnets.'),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        swY += 4;
      }

      /*
        A range whose size or probe count was not recorded cannot be given a
        coverage figure at all. It was read as 0 in range, and the ratio
        defaulted to 1 -- so the one subnet nobody had measured was the one
        that could never trigger the callout below.
      */
      const unmeasured = figures.filter(f => f.ratio === null);
      if (unmeasured.length > 0) {
        swY = callout(
          swY,
          'THE SIZE OF A SWEPT RANGE OR ITS PROBE COUNT WAS NOT RECORDED',
          ascii(`This archive does not record how many addresses were in range, or how many were probed, for ${unmeasured.map(f => f.subnet).join(', ')}. `
            + 'How much of that range the sweep covered cannot be stated, and the host count for it must not be read as a complete picture of the subnet.'),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        swY += 4;
      }

      const worst = figures
        .filter((f): f is SweepFigures & { ratio: number; inRange: number; probed: number } => f.ratio !== null)
        .reduce<(SweepFigures & { ratio: number; inRange: number; probed: number }) | null>(
          (acc, f) => (f.ratio < (acc?.ratio ?? 1) ? f : acc), null);

      if (worst) {
        swY = callout(
          swY,
          worst.probed === 0
            ? 'AT LEAST ONE SUBNET WAS NOT PROBED AT ALL'
            : 'THIS SWEEP DID NOT COVER EVERY ADDRESS',
          ascii(worst.probed === 0
            ? (worst.aborted
              ? `No address in ${worst.subnet} was probed before the sweep was stopped. Nothing in this report describes what is present on that subnet.`
              : `No address in ${worst.subnet} was probed: nothing answered ARP within the settle window. This is also what a failed ARP read looks like from here. Nothing in this report describes what is present on that subnet.`)
            /*
              The remainder is broken out rather than summed.

              This said "The remaining ${inRange - probed} were never contacted",
              which is `silent + neverSwept` — the two quantities the table sixty
              lines above computes as separate columns, and that this module's own
              header and intro paragraph both say must never be added together. In
              the ordinary ARP-prefilter case (254 in range, 2 probed, 252
              asked-and-silent, 0 never contacted) the callout asserted 252 addresses
              were never contacted while the table on the same page said 0. The
              callout is the part a reader skims, so it was the headline making the
              one claim this section exists to prevent.
            */
            : `${worst.subnet} was the narrowest sweep in this export: ${worst.probed} of ${worst.inRange} addresses were probed`
              /*
                Where the never-contacted figure was not recorded, the remainder
                is not split at all: calling it "asked and stayed silent" would
                assert that every one of them was asked.
              */
              + (worst.neverSwept === null
                  ? `; for the other ${worst.inRange - worst.probed}, this archive does not record how many were asked and stayed silent and how many were never contacted`
                  : (worst.silent ? `, ${worst.silent} were asked and stayed silent` : '')
                    + (worst.neverSwept > 0 ? `, and ${worst.neverSwept} were never contacted at all` : ''))
              + `. No statement in this report — including the absence of findings — applies to the ${worst.inRange - worst.probed} that were not probed.`),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        swY += 4;
      }

      /*
        Every subnet's caveat, against its subnet.

        Only the first scope's was printed, so a second subnet's caveat --
        which can say something different -- never reached the document. Two
        subnets with the same caveat share one line rather than repeating it.
      */
      const caveats = new Map<string, string[]>();
      for (const s of scopes) {
        const text = typeof s?.caveat === 'string' ? s.caveat.trim() : '';
        if (!text) continue;
        const subnets = caveats.get(text);
        if (subnets) subnets.push(String(s?.subnet ?? 'unknown'));
        else caveats.set(text, [String(s?.subnet ?? 'unknown')]);
      }
      if (caveats.size === 0) {
        swY = paragraph(
          'Addresses that did not answer ARP in time were not probed.',
          swY, { size: 8, color: [110, 110, 110] }
        );
      }
      for (const [text, subnets] of caveats) {
        swY = paragraph(
          ascii(`Engine caveat for ${subnets.join(', ')}, recorded at scan time: ${text}`),
          swY, { size: 8, color: [110, 110, 110] }
        );
        swY += 1;
      }
      swY += 5;

      /*
        The same question for directory enumeration: was the wordlist
        exhausted, or stopped?

        A path that responded is evidence either way. A path that is *absent*
        from the results only means something if it was actually requested, and
        an operator who pressed stop has learned nothing about the remainder of
        the list. Recorded here because it is the same kind of claim as sweep
        coverage, and it belongs beside it.
      */
      const db = dirbusterOf(r);
      if (db.hits.length > 0 && db.complete !== true) {
        swY = callout(
          swY,
          db.complete === false
            ? 'A DIRECTORY ENUMERATION WAS STOPPED BEFORE IT FINISHED'
            : 'DIRECTORY ENUMERATION COMPLETENESS WAS NOT RECORDED',
          ascii(db.complete === false
            ? `${db.hits.length} responding path(s) are listed in this report, and each one was observed. The scan was halted before the wordlist was exhausted, so the paths it had not yet requested are unexamined — not absent. Re-run the enumeration to completion before treating this list as the full picture of what is exposed.`
            : `${db.hits.length} responding path(s) are listed in this report, and each one was observed. This archive does not record whether the wordlist was exhausted, so this report cannot state that the list is complete. Treat it as a sample.`),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        swY += 4;
      }

      /*
        And for SMB: which checks failed to answer.

        The engine reports three states per check. `signing_required: null`
        means the negotiation never completed — a firewalled host looks
        identical to a hardened one from here. Those checks produce no
        finding, which is correct, but silence in the findings table would then
        read as a pass. This names them.
      */
      for (const smbForReport of smbEnumsOf(r)) {
      const smbUnanswered: string[] = Array.isArray(smbForReport?.inconclusive)
        ? smbForReport.inconclusive.map((v: any) => String(v))
        : [];
      if (smbUnanswered.length > 0) {
        swY = callout(
          swY,
          'AN SMB CHECK COULD NOT ANSWER',
          ascii(`On ${String(smbForReport.target ?? 'the enumerated host')} the following check(s) did not complete: ${smbUnanswered.join(', ')}`
            + `${smbForReport.error ? ` (${String(smbForReport.error).slice(0, 160)})` : ''}. `
            + 'No finding was raised for them, and none should be read into their absence: a host that refused the negotiation is indistinguishable here from one that is correctly configured. Re-run the enumeration, or verify the setting on the host itself, before recording either answer.'),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        swY += 4;
      }
      }

      /*
        The same for TLS, and it needs saying at least as plainly.

        `ssl_check.py` builds its `inconclusive` list on an explicit rule -- "a
        check that did not run produces an entry in `inconclusive`, never a
        finding" -- because a TLS check that could not complete looks exactly
        like one that found nothing wrong. A port that refused the handshake, a
        cipher enumeration that saw only the negotiated suite, an HSTS probe that
        never got a response: each leaves the findings table empty for a reason
        that is not "this service is sound".

        Entries are objects with `check` and `reason`, unlike SMB's strings, so
        they are rendered as a pair rather than stringified -- `String(obj)`
        would have printed [object Object] into the report.
      */
      for (const tlsForReport of tlsInspectionsOf(r)) {
      const tlsUnanswered: string[] = Array.isArray(tlsForReport?.inconclusive)
        ? tlsForReport.inconclusive.map((v: any) =>
            v && typeof v === 'object'
              ? `${String(v.check ?? 'unnamed check')} (${String(v.reason ?? 'no reason given')})`
              : String(v))
        : [];
      if (tlsUnanswered.length > 0) {
        swY = callout(
          swY,
          'A TLS CHECK COULD NOT ANSWER',
          ascii(`On ${String(tlsForReport.target ?? 'the inspected host')}`
            + `${tlsForReport.port ? ` port ${tlsForReport.port}` : ''}`
            + ` the following check(s) did not complete: ${tlsUnanswered.join('; ')}. `
            + 'No finding was raised for them, and none should be read into their absence. A service that refused the handshake is indistinguishable here from one that is correctly configured, and a cipher audit that saw only the negotiated suite has not established what else the server would accept. Re-run the inspection, or verify at the service itself, before recording either answer.'),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        swY += 4;
      }
      }
    }
  }

  /*
    --- 6b2. NETWORK PATH CONTEXT ---

    Traceroute results, as context rather than as findings.

    The path analysis is genuinely useful to a reader — it says whether the
    target sits behind a NAT boundary, whether something is dropping probes
    partway, and whether the target answered at all — and until now it lived
    only in the operator's session and vanished when the drawer closed.

    It is deliberately kept out of the findings table. "NAT boundary detected
    at hop 4" is a fact about the route, not a weakness in it, and the number
    of findings in this document is a figure management acts on. Padding it
    with routing facts would make the report look worse without making the
    organisation any less safe.
  */
  // Every traced path, one entry each: an archive now carries one per host traced.
  const pathReports = reportsArray
    .flatMap(r => traceroutePathsOf(r).map(path => ({ report: r, path })));

  if (pathReports.length > 0) {
    doc.addPage('a4', 'portrait');
    tocEntries.push({ title: 'NETWORK PATH CONTEXT', page: (doc as any).internal.getNumberOfPages() });
    let ptY = sectionHeading('NETWORK PATH CONTEXT');

    ptY = paragraph(
      'The routes below were traced during the assessment. They are recorded as context, not as findings: a NAT boundary or a filtering hop describes the shape of the network between the operator and the target, and neither is a vulnerability. They matter to a reader for a different reason — they say how much of the path is under the organisation\'s own control, and whether a target that produced no findings was actually reachable at the time. A trace only covers the one host it was aimed at; the absence of a trace for a host says nothing about that host.',
      ptY, { size: 9.5 }
    );
    ptY += 4;

    for (const { report: r, path } of pathReports) {
      const analysis = Array.isArray(path.analysis) ? path.analysis : [];
      const hops = Array.isArray(path.hops) ? path.hops : [];
      const reached = hops.some((h: any) => h?.is_target);

      ptY = fit(ptY, 24);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10.5);
      doc.setTextColor(30, 41, 59);
      doc.text(truncateToWidth(doc, ascii(`${r.targetName.toUpperCase()} — PATH TO ${String(path.target ?? 'UNKNOWN TARGET')}`), layout.contentWidth()), layout.left(), ptY);
      ptY += 6;

      if (hops.length > 0) {
        autoTable(doc, {
          startY: ptY,
          margin: TABLE_MARGIN,
          head: [['Hop', 'Address', 'Reverse name', 'Avg RTT', 'Answered']],
          body: hops.map((h: any) => [
            String(h?.hop ?? '?'),
            ascii(String(h?.ip ?? '(no reply)')),
            ascii(String(h?.hostname ?? '-')),
            // A hop that never answered has no latency. Printing 0 ms for it
            // would invent a measurement.
            // Three states. A figure, an upper bound the tool gave instead of
            // a figure, or no measurement at all — printing 0 ms or a
            // midpoint for either of the last two invents a measurement.
            typeof h?.avg_rtt === 'number' ? `${h.avg_rtt} ms`
              : h?.rtt_below_1ms ? '< 1 ms'
              : 'n/r',
            h?.timeout ? 'no' : (h?.ip ? 'yes' : 'no'),
          ]),
          theme: 'grid',
          styles: { fontSize: 8, cellPadding: 2 },
          headStyles: { fillColor: [30, 41, 59], textColor: 255, fontStyle: 'bold', fontSize: 8 },
          didParseCell: (data: any) => {
            if (data.section === 'body' && data.column.index === 4 && String(data.cell.raw) === 'no') {
              data.cell.styles.textColor = [161, 98, 7];
            }
          },
        });
        ptY = (doc as any).lastAutoTable.finalY + 6;
      }

      if (analysis.length > 0) {
        autoTable(doc, {
          startY: ptY,
          margin: TABLE_MARGIN,
          head: [['Observation', 'Detail']],
          body: analysis.map((a: any) => [
            ascii(String(a?.type ?? 'info').toUpperCase()),
            ascii(String(a?.message ?? '')),
          ]),
          theme: 'plain',
          styles: { fontSize: 8.5, cellPadding: 2 },
          headStyles: { fillColor: [241, 245, 249], textColor: [30, 41, 59], fontStyle: 'bold', fontSize: 8 },
          columnStyles: { 0: { cellWidth: 26, fontStyle: 'bold' } },
        });
        ptY = (doc as any).lastAutoTable.finalY + 6;
      }

      // Said explicitly, because it changes how every other statement about
      // this host should be read.
      if (!reached && hops.length > 0) {
        ptY = callout(
          ptY,
          'THE TRACE DID NOT REACH THIS TARGET',
          ascii(`The path to ${String(path.target ?? 'the target')} stopped before the target answered. Something between the operator and the host dropped the probes, or the host was down at that moment. Findings recorded for this host from other checks still stand on their own evidence, but the absence of findings here does not mean the host is clean — it may simply not have been reachable.`),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        ptY += 4;
      }
    }
  }

  /*
    --- 6b3. NETWORK SEGMENTATION CONTEXT ---

    The same treatment as the path above, and it needs it more.

    Of everything `start_vlan_detect` returns, exactly one field per subnet is a
    measurement: whether the assumed gateway answered a ping. The VLAN id is the
    third octet of the range. The gateway is the first usable address by
    convention, which the engine labels as assumed rather than discovered. A
    table that printed "VLAN 20" beside a real measurement would launder a guess
    into a record, and a reader has no way to tell them apart afterwards -- so
    every inferred value is printed with the basis the engine shipped with it,
    and the section says so before the table rather than in a footnote under it.

    Kept out of the findings table for the reason the traceroute section gives,
    and one more: a flat network is a design choice an organisation may have made
    deliberately, and this check cannot tell a deliberate flat network from an
    accidental one. Two parts are now also raised as findings (`assessSegmentation`):
    rogue DHCP, which IS measured -- two servers answering one Discover -- at
    SUSPECTED, and the flat-network inference at LOW/SUSPECTED. They are still
    printed here, with the map they belong to.
  */
  const segReports = reportsArray
    .map(r => ({ report: r, seg: segmentationOf(r) }))
    .filter((e): e is { report: IntelReport; seg: NonNullable<ReturnType<typeof segmentationOf>> } => !!e.seg);

  if (segReports.length > 0) {
    doc.addPage('a4', 'portrait');
    tocEntries.push({ title: 'NETWORK SEGMENTATION CONTEXT', page: (doc as any).internal.getNumberOfPages() });
    let sgY = sectionHeading('NETWORK SEGMENTATION CONTEXT');

    sgY = paragraph(
      ascii('The segmentation below is inferred from the address ranges that were swept, not read from any switch. The VLAN column is the third octet of each range, which is a common convention and nothing more; the gateway column is the first usable address of each prefix, assumed rather than discovered. Only the final column was measured — one ICMP echo to that assumed address. Nothing here establishes how the network is actually segmented, and a segment this sweep never touched does not appear at all. Confirm against the switch configuration before treating any of it as the network\'s design.'),
      sgY, { size: 9.5 }
    );
    sgY += 4;

    for (const { report: r, seg } of segReports) {
      const map = Array.isArray(seg.vlan_map) ? seg.vlan_map : [];
      const findings = Array.isArray(seg.findings) ? seg.findings : [];

      sgY = fit(sgY, 24);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10.5);
      doc.setTextColor(30, 41, 59);
      doc.text(truncateToWidth(doc, ascii(`${r.targetName.toUpperCase()} — ${map.length} SUBNET(S) ANALYSED`), layout.contentWidth()), layout.left(), sgY);
      sgY += 6;

      if (map.length > 0) {
        autoTable(doc, {
          startY: sgY,
          head: [['Subnet', 'VLAN (inferred)', 'Gateway (assumed)', 'Gateway answered']],
          body: map.map((v: any) => [
            ascii(String(v?.subnet ?? '?')),
            // The basis travels with the number, in the same cell, because a
            // column header can be skimmed past and a cell cannot.
            v?.error ? 'could not be read'
              : v?.vlan_id != null ? ascii(`${v.vlan_id} (${String(v.vlan_id_basis ?? 'basis not stated')})`)
              : 'not inferred',
            v?.error ? '-'
              : v?.gateway ? ascii(String(v.gateway))
              : 'no first usable address',
            // Three states, and the third is not "no". A subnet with no address
            // to probe was never asked, and printing "no" for it would record a
            // gateway that failed to answer.
            v?.gateway_alive === true ? 'yes'
              : v?.gateway_alive === false ? 'no'
              : 'not probed',
          ]),
          theme: 'grid',
          styles: { fontSize: 8, cellPadding: 2 },
          headStyles: { fillColor: [30, 41, 59], textColor: 255, fontStyle: 'bold', fontSize: 8 },
          margin: TABLE_MARGIN,
        });
        sgY = (doc as any).lastAutoTable.finalY + 6;
      }

      const unreadable = map.filter((v: any) => v?.error);
      if (unreadable.length > 0) {
        sgY = callout(
          sgY,
          'A SUBNET COULD NOT BE READ',
          ascii(`${unreadable.length} of the ${map.length} range(s) handed to this check could not be parsed as a CIDR and were analysed no further: ${unreadable.map((v: any) => String(v?.subnet)).join(', ')}. They are listed above rather than dropped, because a map missing a segment reads as a network that has fewer.`),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
        sgY += 4;
      }

      if (findings.length > 0) {
        sgY = fit(sgY, 16);
        doc.setFont('helvetica', 'normal');
        doc.setFontSize(9);
        doc.setTextColor(60, 60, 60);
        for (const f of findings) {
          sgY = fit(sgY, 10);
          /*
            The rule set's severity, never the engine's. `vlan_detect.py` sends
            rogue DHCP as HIGH; the rule set scores it MEDIUM / SUSPECTED, which
            is what FINDINGS prints, so this line contradicted the
            table in the same document. A type the rule set does not score
            (inter-VLAN reachability, a probe that could not run) carries no
            label at all rather than the engine's.
          */
          const rating = segmentationFindingRating(f);
          sgY = paragraph(
            ascii(`${rating ? `[${rating.severity} / ${rating.confidence}] ` : ''}${String(f?.message ?? 'no message')}`),
            sgY, { size: 9 }
          );
        }
        sgY += 2;
      }
    }
  }
}
