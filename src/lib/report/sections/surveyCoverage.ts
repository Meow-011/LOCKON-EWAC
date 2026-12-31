/**
 * Section 6 of the report: survey coverage and the survey figure.
 *
 * Moved out of `buildAndSavePDF` verbatim: the body below is the code that was
 * inline, unchanged. The only edits are the values it now takes as parameters
 * instead of reading them from the closure, and `npm run test:export` was run
 * before and after to confirm the document says exactly what it said.
 */
import autoTable from 'jspdf-autotable';

import { apsOf, ascii } from '../archive';
import { deviceCount, networksFromDevices } from '../../devices';
import { describeUnsure, formatCoverage, formatMetres, formatSpan, outageTotals, spansOf } from '../../coverageDB';
import { sixGhzSupportNote } from '../../bandSupport';
import { SEVERITY_LEVELS, severityRgb } from '../../severityStyle';
import { geometry, TABLE_MARGIN } from '../geometry';
import { basemapNote, describeRoute, type SurveyMapResult } from '../surveyMap';
import { AP_SHAPES } from '../../apMarks';
import { drawPdfMark } from '../pdfMarks';
import type { ReportData } from '../assemble';
import { truncateToWidth, type PdfLayout } from '../layout';
// `computed_at` is SQLite's datetime('now'): UTC with no zone. Printed raw it
// read as local time and named no zone at all.
import { showDbTime } from '../../time';

export interface SurveyCoverageOptions {
  /**
   * The survey figure, already rendered to a bitmap.
   *
   * Drawn by the caller because it needs a live WebGL context and a network
   * round trip for tiles, which has to happen once before any page is laid out;
   * by the time this section runs it is just an image.
   *
   * Always a result, never null: a failed capture comes back with `image: null`
   * and a `reason`, which is an ordinary case the section states and carries on
   * from. A missing figure must never cost the document, and an optional
   * parameter would have let a caller omit the reason along with the figure.
   */
  surveyMap: SurveyMapResult;
}

export function renderSurveyCoverage(
  layout: PdfLayout,
  data: ReportData,
  { surveyMap }: SurveyCoverageOptions,
): void {
  const { doc, tocEntries, fit, sectionHeading, paragraph, callout } = layout;
  const { coverageSections } = data;
      // --- 6. SURVEY COVERAGE ---
      // What was actually surveyed. Without this, "no vulnerable networks on the
      // north side" cannot be distinguished from "never drove the north side", and
      // that is the first hole a sceptical reader finds in a wardrive report.
      if (coverageSections.length > 0) {
        doc.addPage('a4', 'portrait');
        tocEntries.push({ title: 'SURVEY COVERAGE', page: (doc as any).internal.getNumberOfPages() });
        let covY = sectionHeading('SURVEY COVERAGE');

        covY = paragraph(
          'This section states where and for how long the survey physically went. An absence of findings inside the area below is a result; an absence of findings outside it is not, because the area was never observed. Coverage is computed from the recorded GPS track and scan log at export time and then frozen, so it still stands if the underlying rows are later purged.',
          covY, { size: 9.5 }
        );
        covY += 4;

        for (const section of coverageSections) {
          covY = fit(covY, 24);
          doc.setFont('helvetica', 'bold');
          doc.setFontSize(10.5);
          doc.setTextColor(30, 41, 59);
          doc.text(truncateToWidth(doc, ascii(`OPERATION: ${section.report.targetName}`).toUpperCase(), layout.right() - 14), 14, covY);
          covY += 6;

          if (section.error) {
            covY = callout(
              covY,
              'COVERAGE COULD NOT BE COMPUTED',
              ascii(`The survey coverage for mission ${section.missionId} could not be computed or read. Error reported: ${section.error}. Treat the spatial extent of this operation as unestablished: nothing in this document states where the operator did and did not go.`),
              [254, 242, 242], [220, 38, 38], [220, 38, 38]
            );
            continue;
          }

          if (!section.missionId) {
            covY = callout(
              covY,
              'NO COVERAGE DATA FOR THIS OPERATION',
              'This archive carries no mission identifier, so its GPS track and scan log cannot be located and no coverage figures can be given. The distance surveyed, duration, fix quality and GPS dropouts for this operation are therefore unknown. Nothing below should be read as evidence that a given area contains no networks: only that no network was recorded here.',
              [245, 245, 245], [150, 150, 150], [80, 80, 80]
            );
            continue;
          }

          if (!section.row) {
            covY = callout(
              covY,
              'NO COVERAGE DATA WAS RECORDED',
              ascii(`No coverage row exists for mission ${section.missionId} and none could be computed, which normally means no GPS fix was ever logged for it. Spatial coverage cannot be established for this operation.`),
              [254, 252, 232], [234, 179, 8], [161, 98, 7]
            );
            continue;
          }

          // The 6 GHz count carries whether the adapter could tune 6 GHz at all.
          const lines = formatCoverage(section.row, sixGhzSupportNote(data.capabilities), !!section.report.simulated).map(l => ascii(l));
          const down = outageTotals(section.row);
          // What the per-band counts are counts of: networks, from fewer devices.
          const surveyed = apsOf(section.report);
          if (surveyed.length > 0) {
            lines.push(ascii(`Networks recorded: ${networksFromDevices(surveyed.length, deviceCount(surveyed)?.devices ?? null)}`));
          }
          autoTable(doc, {
            startY: covY,
            head: [['COVERAGE EVIDENCE', '']],
            body: lines.map(line => {
              const idx = line.indexOf(':');
              return idx > 0 ? [line.slice(0, idx), line.slice(idx + 1).trim()] : ['Note', line];
            }),
            theme: 'grid',
            headStyles: { fillColor: [15, 23, 42], textColor: 255, fontStyle: 'bold', fontSize: 8.5 },
            styles: { fontSize: 8.5, cellPadding: 2.2, overflow: 'linebreak', textColor: [0, 0, 0] },
            columnStyles: { 0: { cellWidth: 52, fontStyle: 'bold' } },
            margin: TABLE_MARGIN,
            didParseCell: (data) => {
              if (data.section !== 'body') return;
              const label = data.row.cells[0]?.text?.join(' ') ?? '';
              if ((/dropout/i.test(label) && (section.row?.gap_count ?? 0) > 0)
                  || /^(unrecorded stretch|wi-fi outage|wi-fi scanning)$/i.test(label)
                  || (/^time recorded$/i.test(label) && ((section.row?.unrecorded_seconds ?? 0) > 0 || down.seconds > 0))) {
                data.cell.styles.textColor = [161, 98, 7];
                data.cell.styles.fontStyle = 'bold';
              }
            }
          });
          covY = (doc as any).lastAutoTable.finalY + 6;

          /*
            Time that recorded nothing, stated before the GPS gaps: it is the
            larger claim. A paused survey reads in the figures above as a
            survey that found nothing, and only this says otherwise.
          */
          const unrecordedS = section.row.unrecorded_seconds ?? 0;
          if (unrecordedS > 0 && section.row.duration_seconds) {
            const spans = spansOf(section.row);
            const explained = spans.filter(sp => sp.cause !== 'UNEXPLAINED').length;
            covY = callout(
              covY,
              `${formatSpan(unrecordedS).toUpperCase()} OF THIS MISSION RECORDED NOTHING`,
              ascii(`For ${formatSpan(unrecordedS)} of the ${formatSpan(section.row.duration_seconds)} between the start and the end of this mission (${Math.round((100 * unrecordedS) / section.row.duration_seconds)}%), the survey recorded neither a GPS fix nor a reading, in ${spans.length} stretch(es) longer than ${section.row.gap_threshold_seconds}s, listed above${explained > 0 ? ` with the reason logged for ${explained} of them` : ''}. Nothing was surveyed during those stretches: the duration above is the length of the mission, not the time spent surveying, and no conclusion about networks present or absent can be drawn for them.`),
              [254, 252, 232], [234, 179, 8], [161, 98, 7]
            );
          }

          /*
            And the time only the route was recorded. The map draws that route
            like the rest, so this is what says nobody was listening on it.
          */
          if (down.seconds > 0 && section.row.duration_seconds) {
            covY = callout(
              covY,
              `${formatSpan(down.seconds).toUpperCase()} OF THIS MISSION HAD NO WI-FI SCANNING`,
              ascii(`For ${formatSpan(down.seconds)} of the ${formatSpan(section.row.duration_seconds)} (${Math.round((100 * down.seconds) / section.row.duration_seconds)}%), the GPS recorded the route while the Wi-Fi adapter was not scanning, in ${down.outages.length} outage(s), listed above with the reason logged. ${down.metres > 0 ? `The ${formatMetres(down.metres)} driven then is part of the route on the map, and is` : 'What was passed then is'} not surveyed: it is left out of the distance and the area above, and no conclusion about networks present or absent there can be drawn.`),
              [254, 252, 232], [234, 179, 8], [161, 98, 7]
            );
          }

          const quiet = describeUnsure(section.row);
          if (quiet) {
            covY = callout(
              covY,
              `${formatSpan(outageTotals(section.row, true).seconds).toUpperCase()} WHERE WI-FI SCANNING IS NOT KNOWN`,
              ascii(`Whether the Wi-Fi adapter was scanning is ${quiet}. It is not counted as an outage either. No conclusion about networks present or absent there can be drawn.`),
              [254, 252, 232], [234, 179, 8], [161, 98, 7]
            );
          }

          if ((section.row.gap_count ?? 0) > 0) {
            const edges = section.row.recorded_seconds != null
              ? ' This counts the time between the start of the mission and the first fix, and between the last fix and the end of the mission, as gaps too.'
              : '';
            covY = callout(
              covY,
              `${section.row.gap_count} GPS DROPOUT(S) - A COVERAGE LIMITATION`,
              ascii(`The GPS track contains ${section.row.gap_count} gap(s) longer than ${section.row.gap_threshold_seconds}s, the longest ${section.row.max_gap_seconds}s.${edges} Ground covered during a dropout is not represented in the figures above, and distance across a dropout is deliberately excluded rather than drawn as a straight line. A thin patch of results next to a long gap is a gap in observation, not evidence that no networks are present there.`),
              [254, 252, 232], [234, 179, 8], [161, 98, 7]
            );
          }

          covY = paragraph(
            ascii(`Per-band counts above should be read together with the adapter capability report in the method appendix: a band this hardware cannot tune will always show zero access points, which is a limit of the equipment and not a property of the environment. Coverage computed at ${showDbTime(section.row.computed_at, { zone: true, fallback: 'an unrecorded time' })} for mission ${section.missionId}.`),
            covY, { size: 8, color: [110, 110, 110] }
          );
          covY += 6;
        }
      }

      /*
        --- 6a2. SURVEY MAP ---

        A wardriving report had no picture of the drive. Every position was in a
        table and in the KML, and a reader who wanted to know where the survey
        actually went had to open a second file in another application. The route
        and the access points against it are the most legible thing this document
        can show, and they were the one thing it did not.

        The figure is rendered offscreen from the archived data, not captured from
        the preview map — see `surveyMap.ts` for why that distinction matters. It
        is drawn once for the whole export rather than per target, because the
        question it answers ("where did this go?") is about the survey.
      */
      if (!surveyMap.image && surveyMap.failed) {
        /*
          A figure that was attempted and not produced says so, where the figure
          would have been. It used to be skipped exactly like a LAN export's, so
          the reader could not tell a failed render from a survey with no map.
        */
        doc.addPage('a4', 'portrait');
        tocEntries.push({ title: 'SURVEY MAP', page: (doc as any).internal.getNumberOfPages() });
        const failY = sectionHeading('SURVEY MAP');
        callout(
          failY,
          'SURVEY MAP COULD NOT BE PRODUCED',
          ascii(
            `The figure of the survey could not be rendered when this document was generated `
            + `(${surveyMap.reason ?? 'no reason was reported'}). Nothing else in this document `
            + 'depends on it: every position it would have shown, with its radius, is in the CSV '
            + 'export and is carried by the KML and GeoJSON exports. '
            + 'Exporting again on a machine with working graphics produces it.'
          ),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
      }

      if (surveyMap.image) {
        doc.addPage('a4', 'portrait');
        tocEntries.push({ title: 'SURVEY MAP', page: (doc as any).internal.getNumberOfPages() });
        let mapY = sectionHeading('SURVEY MAP');

        const geo = geometry(doc);
        const drawW = geo.contentWidth;
        const drawH = Math.min(
          drawW * (surveyMap.height / Math.max(1, surveyMap.width)),
          geo.bottom - mapY - 34,
        );
        doc.addImage(surveyMap.image, 'JPEG', geo.left, mapY, drawW, drawH);
        doc.setDrawColor(180, 180, 180);
        doc.setLineWidth(0.3);
        doc.rect(geo.left, mapY, drawW, drawH, 'S');
        mapY += drawH + 6;

        /*
          The key is drawn, not described.

          It used to be a sentence naming the colours ("blue where ... amber
          where ..."), which asks a reader to hold a colour in their head, look
          back at the figure and match it. Severity has five levels; a sentence
          doing that is a sentence nobody finishes. Drawing the mark beside its
          label means the comparison is already made on the page.

          Only levels that actually occur are listed, with their counts, so the key
          doubles as the figure's own census and cannot imply a severity is present
          when it is not.
        */
        /*
          Only levels that occur, worst first, with 'no finding' last.

          It is last and it is grey rather than green on purpose. Green would read
          as "this one is safe", and that is a claim this document spends a whole
          appendix refusing to make: a survey is a short pass, and the method
          section says in terms that the absence of a finding is not evidence of
          absence. Grey says what actually happened - nothing was raised against
          this radio - and leaves green for a LOW finding, which is a judgment the
          rule set did reach.
        */
        /*
          What the GPS log actually shows, which is not always a drive.

          `routeFixes` counts samples and `routeSpanM` measures ground. They came
          apart badly on the survey this was written against - 280 fixes, 7.6 m of
          ground - and the figure used to report the first as if it were the
          second. A stationary survey is a legitimate thing to have done; printing
          it as a route is not, and the distinction is the explanation for most of
          the position quality section.
        */
        /*
          Measured one archive at a time. The figure used to join every
          archive's fixes into one line and measure that, so two stationary
          surveys 3 km apart read as a 3 km drive. See `describeRoute`.
        */
        const routeSentence = describeRoute(surveyMap.route);

        const presentLevels = [...SEVERITY_LEVELS, 'NONE' as const]
          .filter(l => (surveyMap.counts[l] ?? 0) > 0);
        doc.setFont('helvetica', 'bold');
        doc.setFontSize(6.5);
        doc.setTextColor(110, 110, 110);
        doc.text('KEY', geo.left, mapY + 2.6);
        let keyX = geo.left + 11;
        doc.setFont('helvetica', 'normal');
        doc.setFontSize(7.5);
        for (const level of presentLevels) {
          const [r, g, b] = severityRgb(level);
          doc.setFillColor(r, g, b);
          doc.circle(keyX + 1.3, mapY + 1.6, 1.3, 'F');
          doc.setTextColor(60, 60, 60);
          const label = `${level === 'NONE' ? 'no finding' : level} ${surveyMap.counts[level]}`;
          doc.text(label, keyX + 4, mapY + 2.6);
          keyX += 4 + doc.getTextWidth(label) + 6;
        }

        /*
          Second row: the four shapes, every one of them, with how many are drawn
          in each. Shape is the kind of an access point's worst finding, and it
          is the channel that survives a greyscale printer, so the key draws
          them in one neutral grey: the colour row above is for severity.

          All four even at zero, unlike the colours. A shape is vocabulary the
          reader needs before reading the figure, and the count beside it says
          whether any are there.
        */
        let keyY = mapY + 7;
        let kx = geo.left + 11;
        for (const row of AP_SHAPES) {
          doc.setFillColor(71, 85, 105);
          drawPdfMark(doc, row.shape, kx + 1.3, keyY + 1.6, 1.2, 'F');
          doc.setTextColor(60, 60, 60);
          doc.setFontSize(7.5);
          const label = `${row.label.toLowerCase()} ${surveyMap.shapes?.[row.shape] ?? 0}`;
          doc.text(label, kx + 4, keyY + 2.6);
          kx += 4 + doc.getTextWidth(label) + 6;
        }

        // Third row: the two marks that are about certainty rather than severity,
        // plus the route - and the route only when one was actually recorded.
        keyY += 5.5;
        kx = geo.left + 11;
        const keyItem = (draw: () => void, label: string) => {
          draw();
          doc.setTextColor(60, 60, 60);
          doc.setFontSize(7.5);
          doc.text(label, kx + 4, keyY + 2.6);
          kx += 4 + doc.getTextWidth(label) + 6;
        };
        keyItem(() => {
          doc.setDrawColor(120, 120, 120);
          doc.setLineWidth(0.4);
          doc.circle(kx + 1.3, keyY + 1.6, 1.3, 'S');
        }, surveyMap.unresolved > 0 && surveyMap.ambiguous === 0
          ? 'position not resolved'
          : 'hollow: mirror candidate, or not resolved');
        keyItem(() => {
          doc.setDrawColor(150, 150, 150);
          doc.setLineWidth(0.3);
          doc.circle(kx + 1.3, keyY + 1.6, 1.8, 'S');
        }, '95% radius');
        if (surveyMap.hasRoute) {
          keyItem(() => {
            doc.setDrawColor(21, 128, 61);
            doc.setLineWidth(0.9);
            doc.line(kx, keyY + 1.6, kx + 2.6, keyY + 1.6);
          }, 'route driven');
        }
        mapY = keyY + 7;
        mapY = paragraph(
          ascii(
            `${surveyMap.plotted} access point(s) plotted, coloured by the same severity `
            + `the findings table gives them. Each is drawn in the shape of its worst finding: `
            + `a triangle is an open network, a diamond a possible rogue or evil twin, a square `
            + `WPS enabled, and a circle any other finding or none. `
            /*
              `mirrorsDrawn`, not `ambiguous`.

              `ambiguous` counts the APs the estimator flagged, and the flag column is
              independent of the mirror coordinate columns - which is why
              `isMirrorAmbiguous` ORs them. A twin is only drawn when both coordinates
              are present and finite, so this sentence used to claim more double dots
              than the figure has, and a reader counting them found the caption wrong.
              The flagged-but-undrawable case is named separately rather than folded in.
            */
            + (surveyMap.mirrorsDrawn > 0
              ? `${surveyMap.mirrorsDrawn} are mirror-ambiguous and so are drawn twice - a filled `
                + `mark and a hollow twin of the same shape - because the measurements fit either position equally well `
                + `and this tool will not pick one for you. `
              : '')
            + (surveyMap.ambiguous > surveyMap.mirrorsDrawn
              ? `${surveyMap.ambiguous - surveyMap.mirrorsDrawn} further access point(s) are flagged `
                + `mirror-ambiguous but carry no second coordinate, so only one mark is drawn for each `
                + `- that mark is one of two equally good answers and the other was not recorded. `
              : '')
            + (surveyMap.unresolved > 0
              ? `${surveyMap.unresolved} are drawn hollow because no position could be derived for them `
                + `at all - the receiver never moved far enough, or heard them from only two places, for any `
                + `estimator to run, so the mark is where it stood, or the middle of the two places, and the `
                + `radius is the only claim being made. `
              : '')
            // Not plotted at all, and said in the words the position tables use
            // (MOVING_FLAG): driving on would never have placed them.
            + ((surveyMap.moving ?? 0) - (surveyMap.apart ?? 0) > 0
              ? `${(surveyMap.moving ?? 0) - (surveyMap.apart ?? 0)} mobile device(s) moved with the survey vehicle and are not plotted: `
                + `they have no position, and their findings are in the tables. `
              : '')
            // APART_FLAG: the readings do not fit one fixed transmitter, so nowhere to plot either.
            + ((surveyMap.apart ?? 0) > 0
              ? `${surveyMap.apart} access point(s) were heard at places too far apart for one fixed transmitter `
                + `and are not plotted: they have no position, and their findings are in the tables. `
              : '')
            + `${routeSentence} `
            + `No mark is a surveyed position; every one is inferred from signal strength `
            + `measured ${surveyMap.hasRoute ? 'along the route' : 'from where the receiver stood'}, `
            + `and the radius is the part to read. An area with no marks was not necessarily `
            + `empty - it may simply not have been ${surveyMap.hasRoute ? 'driven' : 'within range of the receiver'}.`
            + (surveyMap.ringsOmitted > 0
              ? ` ${surveyMap.ringsOmitted} radius ring(s) are wider than 120 m and are not drawn: at this scale each would span more of the frame than the survey does and hide the map. Those positions are still plotted, and every radius - drawn or not - is in the CSV export.`
              : '')
          ),
          mapY, { size: 8, color: [110, 110, 110], lead: 3.4 }
        );

        // Which backdrop the reader is looking at: the online cartography needs
        // no comment; the installed archive and the grid each say what they are,
        // whether there was a connection to fetch the online map at all, and for
        // the grid whether an archive was read and would not load.
        const note = basemapNote(
          surveyMap.basemap, surveyMap.basemapCover,
          !!surveyMap.basemapNoNetwork, !!surveyMap.basemapArchiveFailed, surveyMap.basemapIncomplete,
        );
        if (note) {
          mapY += 2;
          if (note.warn) {
            callout(mapY, note.title, ascii(note.body), [254, 252, 232], [234, 179, 8], [161, 98, 7]);
          } else {
            callout(mapY, note.title, ascii(note.body), [241, 245, 249], [148, 163, 184], [51, 65, 85]);
          }
        }
      }
}
