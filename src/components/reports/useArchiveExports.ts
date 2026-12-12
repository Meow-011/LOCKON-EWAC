/**
 * Every export of an archive: the PDF (and its in-app preview), CSV, JSON to
 * the clipboard, KMZ and GeoJSON.
 */
import { useEffect, useRef, useState } from 'react';
import jsPDF from 'jspdf';
import type { Report as IntelReport } from '../../stores/reportStore';
import type { RetestDelta } from '../../lib/findingsDB';
import { sha256Hex, recordExport } from '../../lib/reportDB';
import { exportBaseName } from '../../lib/report/exports/apRows';
import { buildCsv } from '../../lib/report/exports/csv';
import { buildKml } from '../../lib/report/exports/kml';
import { buildGeoJson } from '../../lib/report/exports/geojson';
import { assembleReportData } from '../../lib/report/assemble';
import { kmz, assetBytes } from '../../lib/report/kmz';
import kmlCircleIcon from '../../assets/kml/placemark-circle.png';
import kmlDiamondIcon from '../../assets/kml/mirror-diamond.png';
import { createLayout } from '../../lib/report/layout';
import { installThaiText } from '../../lib/report/thaiFont';
import { renderCoverPage } from '../../lib/report/sections/coverPage';
import { renderIntegrityStamp } from '../../lib/report/sections/integrityStamp';
import { renderTableOfContents } from '../../lib/report/sections/tableOfContents';
import { renderPageFooter } from '../../lib/report/sections/pageFooter';
import { renderRetestDelta } from '../../lib/report/sections/retestDelta';
import { renderPerReportDetail } from '../../lib/report/sections/perReportDetail';
import { renderWpsExposure } from '../../lib/report/sections/wpsExposure';
import { renderRogueAssessment } from '../../lib/report/sections/rogueAssessment';
import { renderPrioritisedFindings } from '../../lib/report/sections/prioritisedFindings';
import { renderSurveyCoverage } from '../../lib/report/sections/surveyCoverage';
import { renderExecutiveSummary } from '../../lib/report/sections/executiveSummary';
import { renderMethodAppendix } from '../../lib/report/sections/methodAppendix';
import { renderPositionQuality } from '../../lib/report/sections/positionQuality';
import { renderSweepCoverage } from '../../lib/report/sections/sweepCoverage';
import { captureSurveyMap, EMPTY_ROUTE, noShapes } from '../../lib/report/surveyMap';
import { markBySubject } from '../../lib/apMarks';
import { surveyTracksFor } from '../../lib/report/surveyTracks';
import { apsOf, dedupeApsByBssid, downloadBlob, errText, isWirelessReport, stableSelectionId } from '../../lib/report/archive';
import type { ShowNotification } from './useReportNotice';

export type ExportState = 'IDLE' | 'PDF_LOADING' | 'PDF_DONE' | 'CSV_DONE' | 'JSON_DONE';

export function useArchiveExports({ showNotification, baselineId, baselineDelta }: {
  showNotification: ShowNotification;
  baselineId: number | null;
  baselineDelta: RetestDelta | null;
}) {
  const [exportState, setExportState] = useState<ExportState>('IDLE');
  const [previewPdfUrl, setPreviewPdfUrl] = useState<string | null>(null);
  /** The blob URL of the most recent export, so the one before it can be released. */
  const lastPdfBlobUrlRef = useRef<string | null>(null);
  /** What the preview is showing right now, readable from a stale closure. */
  const previewUrlRef = useRef<string | null>(null);
  // Fired and forgotten once, so an export-state reset could land after the
  // page unmounted.
  const exportStateTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (exportStateTimer.current) clearTimeout(exportStateTimer.current);
      exportStateTimer.current = null;
    };
  }, []);

  const resetExportStateSoon = () => {
    if (exportStateTimer.current) clearTimeout(exportStateTimer.current);
    exportStateTimer.current = setTimeout(() => {
      exportStateTimer.current = null;
      setExportState('IDLE');
    }, 2000);
  };

  useEffect(() => { previewUrlRef.current = previewPdfUrl; }, [previewPdfUrl]);

  /*
    Release the last export's blob when the page goes away.

    Only the *superseded* URL is revoked during a session, so the newest one outlives
    the component — a few MB for a report carrying the survey-map image, held for the
    life of a SPA that never reloads.
  */
  useEffect(() => () => {
    const url = lastPdfBlobUrlRef.current;
    if (url) {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Already released by the browser. Nothing to do.
      }
    }
  }, []);

  const handleCopyRaw = async (report: IntelReport) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(report.rawData, null, 2));
    } catch (err) {
      showNotification(`CLIPBOARD WRITE FAILED: ${errText(err)}`, 'error');
      return;
    }
    setExportState('JSON_DONE');
    showNotification('RAW JSON COPIED TO CLIPBOARD', 'info');
    resetExportStateSoon();
  };

  /** Base name for any file exported from one archive. */
  // `exportBaseName` and `apExportRows` live in `src/lib/report/exports/apRows.ts`.

  const handleExportCSV = (report: IntelReport) => {
    // The old toast claimed "SAVED TO DOWNLOADS" before anything was written.
    // We can only honestly report that the file was handed to the browser's
    // download handler, and we must report it when even that fails.
    const fileName = `${exportBaseName(report)}.csv`;

    try {
      // Lives in `src/lib/report/exports/csv.ts`.
      const csvContent = buildCsv(report);

      // The BOM stays: Excel reads a UTF-8 CSV as the local codepage without it.
      downloadBlob(new Blob(['﻿' + csvContent], { type: 'text/csv;charset=utf-8;' }), fileName);
    } catch (err) {
      showNotification(`CSV EXPORT FAILED: ${errText(err)}`, 'error');
      return;
    }

    setExportState('CSV_DONE');
    showNotification(`CSV HANDED TO DOWNLOAD HANDLER: ${fileName} (check your browser download location)`, 'success');
    resetExportStateSoon();
  };

  /**
   * KMZ, which is the format a GIS analyst or Google Earth actually opens. Every
   * value is XML-escaped: an SSID is attacker-controlled text and must never be
   * able to close a tag.
   *
   * Async because the archive is built here: the icons are read from the app's
   * own assets and the document is deflated, both of which return promises. The
   * caller already handles this one as a promise.
   */
  const handleExportKML = async (report: IntelReport) => {
    if (!isWirelessReport(report)) {
      showNotification('KML EXPORT IS FOR WIRELESS SURVEYS: this archive is a LAN sweep and carries no coordinates.', 'info');
      return;
    }
    const fileName = `${exportBaseName(report)}.kmz`;

    try {
      // Lives in `src/lib/report/exports/kml.ts`.
      const kml = buildKml(report);
      if (kml === null) {
        showNotification('NO POSITIONED ACCESS POINTS: nothing in this archive carries an estimated coordinate, so no KML was written.', 'error');
        return;
      }

      /*
        Written as KMZ, with the two icons inside it.

        `assetBytes` handles both forms the bundler can produce. Vite inlines a
        small asset as a `data:` URI and emits a larger one as a file, and
        fetching the inlined form is refused by the shipped `connect-src` -- which
        would have blocked both of these in a built copy while working under
        `tauri dev`. A failure to read one is reported rather than silently
        producing an archive whose pins do not resolve: that failure is exactly
        what this change exists to remove, and an export that quietly
        reintroduced it would be worse than the URLs were, because nothing would
        say so.
      */
      const icons = await Promise.all(
        [
          { path: 'icons/placemark-circle.png', url: kmlCircleIcon },
          { path: 'icons/mirror-diamond.png', url: kmlDiamondIcon },
        ].map(async ({ path, url }) => {
          try {
            return { path, data: await assetBytes(url) };
          } catch (e) {
            throw new Error(`icon ${path} could not be read: ${e instanceof Error ? e.message : String(e)}`);
          }
        })
      );
      downloadBlob(await kmz(kml, icons), fileName);
    } catch (err) {
      showNotification(`KML EXPORT FAILED: ${errText(err)}`, 'error');
      return;
    }

    showNotification(`KML HANDED TO DOWNLOAD HANDLER: ${fileName}`, 'success');
  };

  /** GeoJSON, for anything that speaks it rather than KML. */
  const handleExportGeoJSON = (report: IntelReport) => {
    if (!isWirelessReport(report)) {
      showNotification('GEOJSON EXPORT IS FOR WIRELESS SURVEYS: this archive is a LAN sweep and carries no coordinates.', 'info');
      return;
    }
    const fileName = `${exportBaseName(report)}.geojson`;

    try {
      /*
        The same rule as the KML, which it did not use.

        This filtered on `typeof === 'number' && Number.isFinite`, so an access
        point at exactly `0, 0` -- the value a NULL column decays into -- was
        exported as a position in the Gulf of Guinea, and a corrupted latitude of
        95 would have been exported too. The KML dropped both. One archive, two
        geospatial exports, two different sets of located transmitters.
      */
      // Lives in `src/lib/report/exports/geojson.ts`.
      const collection = buildGeoJson(report);
      if (collection === null) {
        showNotification('NO POSITIONED ACCESS POINTS: nothing in this archive carries an estimated coordinate, so no GeoJSON was written.', 'error');
        return;
      }

      downloadBlob(
        new Blob([JSON.stringify(collection, null, 2)], { type: 'application/geo+json' }),
        fileName
      );
    } catch (err) {
      showNotification(`GEOJSON EXPORT FAILED: ${errText(err)}`, 'error');
      return;
    }

    showNotification(`GEOJSON HANDED TO DOWNLOAD HANDLER: ${fileName}`, 'success');
  };

  const handleExportPDF = async (reportsArray: IntelReport[]) => {
    if (reportsArray.length === 0) return;
    setExportState('PDF_LOADING');
    try {
      await buildAndSavePDF(reportsArray);
    } catch (err) {
      setExportState('IDLE');
      showNotification(`PDF GENERATION FAILED: ${errText(err)} — no file was written.`, 'error');
    }
  };

  /*
    Where the document's sections live, because they are in two places.

    All fourteen are modules under `src/lib/report/sections/`, in the order the
    document draws them:

      - 1.  COVER PAGE                    -> sections/coverPage.ts
      - 3.  EXECUTIVE SUMMARY             -> sections/executiveSummary.ts
      - 6.  SURVEY COVERAGE               -> sections/surveyCoverage.ts
      - 6b. SUBNET SWEEP COVERAGE         -> sections/sweepCoverage.ts
      - 7.  PRIORITISED FINDINGS          -> sections/prioritisedFindings.ts
      - 8.  ROGUE AP / EVIL TWIN          -> sections/rogueAssessment.ts
      - 9.  WPS EXPOSURE                  -> sections/wpsExposure.ts
      - 9b. POSITION QUALITY              -> sections/positionQuality.ts
      - 10. PER-ARCHIVE DETAIL            -> sections/perReportDetail.ts
      - 12. RETEST / REMEDIATION DELTA    -> sections/retestDelta.ts
      - 13. METHOD AND LIMITATIONS        -> sections/methodAppendix.ts
      - 14. FOOTER ON ALL PAGES           -> sections/pageFooter.ts
      - 15. POPULATE TOC PAGE             -> sections/tableOfContents.ts
      - 16. EXPORT INTEGRITY              -> sections/integrityStamp.ts

    Section 2 is thirteen lines that reserve a page and remember its number, which
    is bookkeeping rather than a section, so it stays.

    What is left here is the order they run in, the values that travel between
    them, and the save. Two sections return something a later one needs -- the
    filename and the pre-stamp digest -- and
    those were `let`s in a 2,700-line closure, read hundreds of lines from where
    they were set. They are parameters and return values now, which is the part of
    this that was worth more than navigability.

    This note used to say the remaining sections were staying, because "moving
    them buys navigability and not testability". The first half is right and the
    second half stopped being the point. `pdfdiff` is what made the move safe
    rather than brave: each section was extracted verbatim, the real app
    re-exported, and the document compared string by string before the next one
    was touched -- against a LAN archive *and* a wireless one, because the two
    draw different halves of this list.
  */
  const buildAndSavePDF = async (reportsArray: IntelReport[]) => {
    // A string containing Thai is measured and drawn in the bundled Thai font;
    // everything else exactly as before. See `thaiFont.ts`.
    const doc = installThaiText(new jsPDF());
    /*
      Everything this document states, gathered before a single page is drawn.

      The seven labelled blocks that used to sit here — provenance, the
      authorization record and its audit trail, the one set of severity numbers,
      rogue/WPS grouping, the evidence register, survey coverage and the method
      appendix inputs — moved to `src/lib/report/assemble.ts` unchanged. They are
      where every figure a manager reads is decided, and inside this closure
      nothing could assert against them.
    */
    const reportData = await assembleReportData(reportsArray, { baselineId, baselineDelta });

    /*
      The survey figure, rendered before any page is drawn.

      It needs a live WebGL context and a network round trip for tiles, so it is
      done once, up front, and the result is just a bitmap by the time the
      document is being laid out. Failure is not fatal: `image` comes back null
      with a reason, the SURVEY MAP section states that reason in place of the
      figure, and the rest of the report is unaffected — a missing figure must
      never cost the document, and must never pass for a survey with no map.
    */
    const wirelessReports = reportsArray.filter(r => isWirelessReport(r));
    // Deduplicated, like every other population figure in the document. A plain
    // flatMap plotted the same radio once per archive and double-counted it in the
    // figure's KEY census.
    const surveyAps = dedupeApsByBssid(wirelessReports.flatMap(r => apsOf(r)));
    // One track per archive, split at GPS dropouts. A flatMap of every archive's
    // path drew one line joining surveys that never touched, and measured it as
    // one drive. See `surveyTracks.ts`.
    const surveyTracks = await surveyTracksFor(wirelessReports);
    // Each radio's shape, from the same findings `worstFor` reads.
    const markFor = markBySubject(reportData.allFindings);
    const surveyMap = wirelessReports.length > 0
      // `worstFor` is the report's own verdict for a radio, so the figure
      // colours a dot with exactly the severity the findings table prints for
      // it. Deriving a second opinion here is how a figure ends up contradicting
      // the table on the facing page.
      ? await captureSurveyMap(surveyAps, surveyTracks, {
          /*
            `worstFor` answers INFO for two different situations: a radio that
            earned an INFO finding, and a radio that earned no finding at all.
            On a map those must not share a colour. 102 of the 172 access points
            here raised nothing, and letting them render as INFO would put the
            report's own "we had no opinion" in the same ink as "we looked and
            said something mild".

            `confidence` is null only in the unmatched case, so it is what
            separates them.
          */
          severityFor: (ap: any) => {
            const worst = reportData.worstFor(ap?.bssid);
            return worst.confidence === null ? 'NONE' : worst.severity;
          },
          shapeFor: (ap: any) => markFor(ap?.bssid).shape,
        })
      : { image: null, width: 0, height: 0, plotted: 0, ambiguous: 0, ringsOmitted: 0, hasRoute: false, routeSpanM: 0, routeFixes: 0, route: EMPTY_ROUTE, basemap: 'offline-grid' as const, counts: {}, shapes: noShapes(), unresolved: 0, mirrorsDrawn: 0, reason: 'no wireless report in this export' };
    if (!surveyMap.image && surveyMap.reason) {
      console.warn('[report] survey map not included:', surveyMap.reason);
    }
    const {
      allSimulated, isMixedProvenance,
      methodology, cveData, capabilities, evilTwinMethod, appVersion, engineVersion,
      preparedBy,
    } = reportData;

    /*
      The document's own identifier.

      Derived here rather than inside the cover because the page header and the
      exported filename print the same string, and a second derivation is a second
      chance to disagree. It was `MULTI-${Date.now().toString().slice(-6)}` once:
      a number recorded nowhere, which a recipient could not look up and which
      differed between two exports of the same selection. Hashing the sorted
      archive ids makes it stable, and those ids are listed in the executive
      summary so it can be traced back.
    */
    const reportIdStr = reportData.isMulti
      ? `MULTI-${stableSelectionId(reportData.reportsArray.map(r => r.id))}`
      : reportData.reportsArray[0].id;

    // --- 1. COVER PAGE ---
    // Lives in `src/lib/report/sections/coverPage.ts`.
    await renderCoverPage({ doc, data: reportData, reportIdStr });

    // --- 2. TABLE OF CONTENTS ALLOCATION ---
    doc.addPage();
    const tocPageNum = (doc as any).internal.getNumberOfPages();
    /*
      Page furniture, bound to this document.

      `fit`, `sectionHeading`, `paragraph` and `callout` moved to
      `src/lib/report/layout.ts`. They enforce the one rule every body
      section depends on — nothing runs off the bottom of a page — and they
      were defined in this closure, so a section could not become a module
      without them.
    */
    const layout = createLayout(doc);
    // --- 3. EXECUTIVE SUMMARY PAGE ---
    // Lives in `src/lib/report/sections/executiveSummary.ts`.
    renderExecutiveSummary(layout, reportData, { reportIdStr });

    // --- 6. SURVEY COVERAGE ---
    // Lives in `src/lib/report/sections/surveyCoverage.ts`.
    renderSurveyCoverage(layout, reportData, { surveyMap });

    // --- 6b. SUBNET SWEEP COVERAGE ---
    // Lives in `src/lib/report/sections/sweepCoverage.ts`.
    renderSweepCoverage(layout, reportData);

    // --- 7. PRIORITISED FINDINGS ---
    // Lives in `src/lib/report/sections/prioritisedFindings.ts`.
    renderPrioritisedFindings(layout, reportData);

    // --- 8. ROGUE ACCESS POINT / EVIL TWIN ASSESSMENT ---
    // Lives in `src/lib/report/sections/rogueAssessment.ts`.
    renderRogueAssessment(layout, reportData);

    // --- 9. WPS EXPOSURE ---
    // Lives in `src/lib/report/sections/wpsExposure.ts`.
    renderWpsExposure(layout, reportData);

    // --- 9b. POSITION QUALITY ---
    // Lives in `src/lib/report/sections/positionQuality.ts`.
    renderPositionQuality(layout, reportData);

    // --- 10. LOOP THROUGH REPORTS ---
    // Lives in `src/lib/report/sections/perReportDetail.ts`.
    renderPerReportDetail(layout, reportData);

    // --- 12. RETEST / REMEDIATION DELTA ---
    // Lives in `src/lib/report/sections/retestDelta.ts`.
    renderRetestDelta(layout, reportData, { baselineId });

    // --- 13. METHOD AND LIMITATIONS APPENDIX ---
    // What makes every severity above auditable. Lives in
    // `src/lib/report/sections/methodAppendix.ts`.
    renderMethodAppendix(layout, reportData);

    // --- 14. FOOTER ON ALL PAGES ---
    // Lives in `src/lib/report/sections/pageFooter.ts`.
    renderPageFooter(layout, reportData, { reportIdStr });

    // --- 15. POPULATE TOC PAGE ---
    // Lives in `src/lib/report/sections/tableOfContents.ts`.
    const saveName = renderTableOfContents(layout, reportData, { tocPageNum, reportIdStr });

    // --- 16. EXPORT INTEGRITY ---
    // Lives in `src/lib/report/sections/integrityStamp.ts`.
    const stamp = await renderIntegrityStamp(doc, sha256Hex, errText);
    const interimDigest = stamp.interimDigest;
    // Still a `let`: the save below records the first reason a digest could
    // not be produced, and a failure there must not overwrite one from here.
    let digestError = stamp.digestError;

    // Report what actually happened. The old toast announced success before the
    // save had been attempted at all.
    /*
      One outstanding preview blob at a time.

      `URL.revokeObjectURL` appeared nowhere in this file. A blob URL was created on
      every export, before the save was even attempted, and used only inside two
      notification click handlers — so each export pinned its whole PDF in memory for
      the document's lifetime. This is a SPA with no reload, so that is the rest of the
      session; a report carrying the survey-map JPEG is several MB, and ten exports
      retained tens of MB with no way to release them short of restarting.

      Revoking the *previous* one here rather than this one on close: the notification
      that opens the preview stays clickable for a while, and a revoked URL would make
      it open a blank frame. A new export supersedes the old notification, so by this
      point the earlier blob has no remaining route to it.
    */
    const pdfBlobUrl = (doc as any).output('bloburl') as string;
    const supersededUrl = lastPdfBlobUrlRef.current;
    if (supersededUrl && supersededUrl !== pdfBlobUrl) {
      /*
        A ref, not the state value.

        Everything above this line is `await`-heavy, so `previewPdfUrl` here is the
        value captured when this closure was created. An operator who opens the
        previous export's preview *while* this one assembles would have had its URL
        revoked out from under the iframe, with the modal left open on a blank frame,
        because the closure still saw null.
      */
      if (previewUrlRef.current === supersededUrl) setPreviewPdfUrl(null);
      try {
        URL.revokeObjectURL(supersededUrl);
      } catch {
        // A URL the browser has already released. Nothing to do.
      }
    }
    lastPdfBlobUrlRef.current = pdfBlobUrl;
    try {
      await doc.save(saveName, { returnPromise: true });
    } catch (err) {
      setExportState('IDLE');
      showNotification(
        `PDF SAVE FAILED: ${errText(err)} — the report was built but not written to disk. CLICK TO VIEW IT IN-APP.`,
        'error',
        () => setPreviewPdfUrl(pdfBlobUrl)
      );
      return;
    }

    // Digest of the delivered file, recorded against every archive that went into
    // it so the operator can quote it without regenerating anything.
    let deliveredDigest: string | null = null;
    let recordError: string | null = null;
    try {
      deliveredDigest = await sha256Hex((doc as any).output('arraybuffer') as ArrayBuffer);
    } catch (err) {
      digestError = digestError ?? errText(err);
    }
    if (deliveredDigest) try {
      for (const r of reportsArray) {
        await recordExport(r.id, {
          sha256: deliveredDigest,
          filename: saveName,
          // Null rather than a fabricated 'OP-LOCKON'. This row is the durable
          // provenance record for a delivered document; inventing an operator
          // identity in it makes the record assert something nobody stated. An
          // unrecorded operator is a gap to be filled, not a name to invent.
          exported_by: preparedBy,
          app_version: appVersion ?? null,
          engine_version: engineVersion,
          cve_data_date: cveData?.generated_at ?? null,
          methodology: {
            risk: methodology,
            rogue_ap: evilTwinMethod,
            cve_data: cveData,
            capabilities_summary: (capabilities as any)?.summary ?? null,
            unavailable_features: (capabilities as any)?.unavailable_features ?? null,
            pre_stamp_sha256: interimDigest,
          },
        });
      }
    } catch (err) {
      recordError = errText(err);
    }

    setExportState('PDF_DONE');
    const flags = [
      allSimulated ? 'SIMULATED' : isMixedProvenance ? 'MIXED PROVENANCE' : null,
    ].filter(Boolean).join(' / ');
    // "(recorded)" only when every archive's row took it. A digest computed and
    // then refused by the database is still worth showing, but not as recorded.
    const recorded = !!deliveredDigest && !recordError;
    const digestNote = deliveredDigest
      ? ` SHA-256 ${deliveredDigest.slice(0, 16).toUpperCase()} ${recorded ? '(recorded)' : `(NOT RECORDED: ${recordError})`}`
      : ` INTEGRITY DIGEST NOT RECORDED${digestError ? `: ${digestError}` : ''}`;
    showNotification(
      `PDF WRITTEN: ${saveName}${flags ? ` [${flags}]` : ''}.${digestNote} — CLICK TO VIEW`,
      recorded ? 'success' : 'error',
      () => setPreviewPdfUrl(pdfBlobUrl)
    );
    resetExportStateSoon();
  };

  return {
    exportState, previewPdfUrl, setPreviewPdfUrl,
    handleCopyRaw, handleExportCSV, handleExportKML, handleExportGeoJSON, handleExportPDF,
  };
}

export type ArchiveExports = ReturnType<typeof useArchiveExports>;
