/**
 * Section 1 of the report: the cover.
 *
 * Moved out of `buildAndSavePDF` verbatim. The body below is the code that was
 * inline, unchanged -- the only edits are the parameters it now takes instead of
 * reading them from the closure, and `scripts/export-smoke-test.mjs` was run
 * before and after to confirm the document says exactly what it said.
 *
 * It was the largest single block in a 2,700-line function and it is also the
 * most self-contained: it draws the artwork, paints out the supplied lettering
 * and writes the identification panel over it, and it touches nothing the rest
 * of the document builds up. That combination is why it went first.
 */
import type jsPDF from 'jspdf';

import { ascii, provenanceOf } from '../archive';
import { MARGIN_X } from '../geometry';
import { truncateToWidth } from '../layout';
import { formatLocal, formatLocalDate, formatLocalWithZone, zoneLabel } from '../../time';
import type { ReportData } from '../assemble';

export interface CoverPageOptions {
  doc: jsPDF;
  data: ReportData;
  /**
   * The document's own identifier, printed here and in every page header.
   *
   * Passed in rather than derived here because the header and the filename use
   * the same string, and a second derivation is a second chance to disagree.
   */
  reportIdStr: string;
}

export async function renderCoverPage(
  { doc, data, reportIdStr }: CoverPageOptions
): Promise<void> {
  const {
    reportsArray, isMulti, simulatedReports, anySimulated, allSimulated,
    isMixedProvenance, preparedBy,
  } = data;
      // --- 1. COVER PAGE ---
      /*
        The cover is a supplied artwork with the document's own text drawn over it.

        `public/report/lockon-ewac-report.jpg` is exactly A4 (1414x2000, 0.7071), so it is
        placed edge to edge. Everything that varies per report — the title block and
        the identification panel — is drawn as real text on top rather than baked
        into the image. Three reasons: a reader can select and search it, it stays
        sharp when the document is printed, and `pdfdiff` can see it. A cover whose
        report id is a picture of a report id is not checkable by anything.

        Both regions were measured from the artwork rather than guessed:
          - the black title panel spans x 71.3..209.7mm, y 60.7..123.1mm, and its
            background is pure (0,0,0), so the supplied lettering is painted out
            with a matching rectangle and reset below;
          - the clear area at the foot of the page runs y 194..285mm with the left
            column free from x 8mm, which is where the identification panel goes.
      */
      /*
        The cover artwork, with a deadline.

        This awaited `onload` or `onerror` and nothing else, so a load that settles
        neither leaves the promise pending for ever -- and with it the whole export,
        which sits at RENDERING with no message and no way back. A browser fires
        `onerror` promptly for a missing local file, which is why this has never
        been seen in the field; but "the platform always calls one of my callbacks"
        is an assumption, and this one gates the only control the operator has.

        Five seconds is far beyond what a file in the application's own bundle
        takes, and the fallback is a path the export already supports: `coverOnArt`
        is false and the identification panel is drawn on a plain page. A document
        without its cover photograph is a complete document; an export that never
        finishes is not.
      */
      const coverArt = await new Promise<string | null>((resolve) => {
        const settle = (value: string | null) => { clearTimeout(deadline); resolve(value); };
        const deadline = setTimeout(() => settle(null), 5000);
        const img = new Image();
        img.crossOrigin = 'anonymous';
        img.onload = () => {
          const canvas = document.createElement('canvas');
          canvas.width = img.naturalWidth || 1414;
          canvas.height = img.naturalHeight || 2000;
          const ctx = canvas.getContext('2d');
          if (!ctx) return settle(null);
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          // JPEG, not PNG: the artwork is a photograph and PNG would add several
          // megabytes to a document that is already 16 MB.
          settle(canvas.toDataURL('image/jpeg', 0.92));
        };
        img.onerror = () => settle(null);
        img.src = '/report/lockon-ewac-report.jpg';
      });

      /** Where the identification panel sits, and whether the page under it is dark. */
      const coverOnArt = !!coverArt;

      if (coverArt) {
        doc.addImage(coverArt, 'JPEG', 0, 0, 210, 297);
      } else {
        /*
          Fallback, for when the artwork cannot be read.

          The cover carries the classification, the provenance and the report id;
          a page that failed to draw is not an acceptable outcome for any of them.
          This is the previous cover, kept so the document is always complete.
        */
        doc.setFillColor(13, 16, 23);
        doc.rect(0, 0, 210, 297, 'F');
        doc.setFillColor(220, 38, 38);
        doc.rect(0, 20, 210, 4, 'F');
        doc.rect(20, 0, 4, 297, 'F');
      }

      /*
        The title is set in the artwork, not here.

        It was drawn in Helvetica over a black patch while the supplied cover still
        carried the previous wording. The artwork now carries "Field Survey" in its
        own display face, so drawing over it would replace a designed title with a
        substitute one. The trade is deliberate and worth stating: the title is no
        longer selectable or searchable in the PDF, and `pdfdiff` cannot see it.
        Everything that varies per report — the target, the timestamp, the report
        id, the operator and the provenance — is still real text below, which is
        the part that has to be checkable.
      */

      /*
        Identification panel.

        On the artwork this sits in the clear area at the foot of the page — the
        band measured at y 194..285mm with the left column free from x 8mm — so it
        has to be dark on light, the opposite of the old dark cover. `LABEL` and
        `VALUE` carry that, and the fallback cover keeps the original light-on-dark
        treatment, because a panel styled for the wrong background is unreadable
        rather than merely ugly.

        It is a left accent rule and type rather than a filled box: a panel drawn
        over supplied artwork should sit on it, not cut a hole in it.
      */
      /*
        Measured against the artwork rather than nudged by eye. The lower band is
        clear from y 207 to 259mm; below that the artwork sets its own strapline at
        263..271 and the classification line at 279, so the panel has 52mm to live
        in and starts far enough down to sit under the map rather than beside it.
      */
      const PANEL_X = 26;
      const PANEL_LABEL_X = 26;
      const PANEL_VALUE_X = 60;
      /** The right margin, which nothing on the panel may cross. */
      const COVER_RIGHT = 210 - MARGIN_X;
      let panelY = coverOnArt ? 214 : 135;
      const LABEL: [number, number, number] = coverOnArt ? [100, 116, 139] : [156, 163, 175];
      const VALUE: [number, number, number] = coverOnArt ? [15, 23, 42] : [255, 255, 255];

      if (coverOnArt) {
        doc.setFillColor(220, 38, 38);
        doc.rect(PANEL_X - 5, panelY - 7, 1.6, 48, 'F');
      } else {
        doc.setDrawColor(220, 38, 38);
        doc.setFillColor(30, 41, 59);
        // From the red rule to the right margin, so the labels at PANEL_LABEL_X
        // sit inside it. It was drawn from x = 35, which left every label
        // hanging out of its left edge.
        doc.rect(PANEL_X - 2, 120, COVER_RIGHT - PANEL_X + 6, 60, 'FD');
      }

      doc.setFontSize(10);
      doc.setTextColor(LABEL[0], LABEL[1], LABEL[2]);
      // "CLASSIFIED TARGET" was v1's framing: nothing here is classified, and
      // "N NETWORKS" counted archives, which may be several of one network.
      // TARGET then read as an attack word on an audit's cover: it is the site.
      doc.text(isMulti ? 'SITES:' : 'SITE:', PANEL_LABEL_X, panelY);
      panelY += 10;
      doc.setFontSize(14);
      doc.setTextColor(VALUE[0], VALUE[1], VALUE[2]);
      doc.setFont('helvetica', 'bold');
      if (isMulti) {
        doc.text(`${reportsArray.length} ARCHIVES CONSOLIDATED`, PANEL_LABEL_X, panelY);
      } else {
        /*
          Transliterated and cut to the panel, like every other free text here.

          It was printed as typed. jsPDF's built-in fonts are WinAnsi, and one
          character outside that set -- a Thai name, say -- makes it re-encode the
          whole string as UTF-16, so "TARGET: <Thai>" came out as "\0T\0A\0R...".
          The document carries no font that can draw Thai, so `ascii()` gives the
          same `?` an SSID gets. And a long name ran off the cover.
        */
        doc.text(
          truncateToWidth(doc, ascii(reportsArray[0].targetName).toUpperCase(), COVER_RIGHT - PANEL_LABEL_X),
          PANEL_LABEL_X, panelY,
        );
      }
      panelY += 11;

      doc.setFontSize(10);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(LABEL[0], LABEL[1], LABEL[2]);
      /*
        The span this report covers, not just the first archive's timestamp.

        This printed `reportsArray[0].timestamp` with no indication that it was
        only one archive's, so a consolidated report spanning three weeks looked
        like a single afternoon's work. The range is the honest label for a
        multi-archive export, and a reader comparing it against the operations
        listed in the executive summary needs it to match.
      */
      /*
        Gregorian, 24-hour, with the zone named.

        `toLocaleString()` printed the machine's local time with no zone -- and
        the Buddhist year on a Thai-locale Windows -- while the method appendix
        printed UTC. One document, two clocks, neither labelled. Every time
        printed for a reader now goes through `formatLocalWithZone`.
      */
      const stamps = reportsArray.map(r => r.timestamp).filter(t => typeof t === 'number');
      const earliest = new Date(stamps.length ? Math.min(...stamps) : data.generatedAt.getTime());
      const latest = new Date(stamps.length ? Math.max(...stamps) : data.generatedAt.getTime());
      const sameDay = formatLocalDate(earliest) === formatLocalDate(latest)
        && zoneLabel(earliest) === zoneLabel(latest);
      const timestampLabel = stamps.length <= 1 || earliest.getTime() === latest.getTime()
        ? formatLocalWithZone(earliest)
        : sameDay
          ? `${formatLocal(earliest)} - ${formatLocal(latest).slice(11)} ${zoneLabel(latest)}`
          : `${formatLocalWithZone(earliest)} - ${formatLocalWithZone(latest)}`;

      doc.text(stamps.length > 1 && earliest.getTime() !== latest.getTime() ? 'COVERS:' : 'TIMESTAMP:', PANEL_LABEL_X, panelY);
      doc.setTextColor(VALUE[0], VALUE[1], VALUE[2]);
      doc.text(truncateToWidth(doc, timestampLabel, COVER_RIGHT - PANEL_VALUE_X), PANEL_VALUE_X, panelY);
      panelY += 7;

      doc.setTextColor(LABEL[0], LABEL[1], LABEL[2]);
      doc.text('REPORT ID:', PANEL_LABEL_X, panelY);
      doc.setTextColor(VALUE[0], VALUE[1], VALUE[2]);
      /*
        A consolidated report's identifier is derived from what it contains, not
        invented at export time.

        This was `MULTI-${Date.now().toString().slice(-6)}`: a number recorded
        nowhere, which a recipient could not look up, and which differed between
        two exports of the same selection. It is printed in every page header and
        in the filename, so it reads exactly like a reference.

        Hashing the sorted archive ids makes it stable — the same selection always
        produces the same id, a different selection produces a different one — and
        the archive ids it is built from are listed in the executive summary, so it
        can actually be traced back.
      */
      doc.text(reportIdStr, PANEL_VALUE_X, panelY);
      panelY += 7;

      // Who prepared it, as set under Settings -> Report. Unset is said plainly
      // rather than left blank, so a missing name cannot read as a redaction.
      const operatorLabel = preparedBy
        ? { text: preparedBy, color: [255, 255, 255] as [number, number, number] }
        : { text: 'NOT RECORDED', color: [234, 179, 8] as [number, number, number] };

      doc.setTextColor(LABEL[0], LABEL[1], LABEL[2]);
      doc.text('PREPARED BY:', PANEL_LABEL_X, panelY);
      doc.setTextColor(operatorLabel.color[0], operatorLabel.color[1], operatorLabel.color[2]);
      doc.setFont('courier', 'bold');
      // An operator name is free text, so it is transliterated like every other
      // string on this page and capped so it cannot run out of the cover box.
      doc.text(ascii(operatorLabel.text).slice(0, 44), PANEL_VALUE_X, panelY);
      panelY += 7;
      doc.setFont('helvetica', 'normal');

      // Provenance line inside the target box — the same slot the operator line
      // uses, so a reader scanning the cover cannot miss it.
      doc.setFontSize(10);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(LABEL[0], LABEL[1], LABEL[2]);
      doc.text('DATA SOURCE:', PANEL_LABEL_X, panelY);
      doc.setFont('courier', 'bold');
      /*
        An imported archive is not field data, and "LIVE HARDWARE [FIELD DATA]" is
        the strongest provenance claim on this page.

        `origin` was written to the database and read only one report at a time by
        `getExportProvenance`, which this path never called — so an archive that
        arrived as a file printed here as though this rig had gathered it. Checked
        before the simulated branches because it is the broader statement: an
        imported file's contents cannot be vouched for at all, simulated or not.
      */
      const importedReports = reportsArray.filter(r => provenanceOf(r) === 'IMPORTED');
      if (importedReports.length === reportsArray.length && reportsArray.length > 0) {
        doc.setTextColor(234, 179, 8); // amber
        doc.text('IMPORTED ARCHIVE [NOT FIELD DATA]', PANEL_VALUE_X, panelY);
      } else if (importedReports.length > 0) {
        doc.setTextColor(234, 179, 8);
        doc.text(ascii(`MIXED: ${importedReports.length} OF ${reportsArray.length} IMPORTED`), PANEL_VALUE_X, panelY);
      } else if (allSimulated) {
        doc.setTextColor(234, 179, 8);
        doc.text('HARDWARE SIMULATOR [SIMULATED]', PANEL_VALUE_X, panelY);
      } else if (isMixedProvenance) {
        doc.setTextColor(234, 179, 8);
        doc.text('MIXED: FIELD + SIMULATED', PANEL_VALUE_X, panelY);
      } else {
        doc.setTextColor(16, 185, 129);
        doc.text('LIVE HARDWARE [FIELD DATA]', PANEL_VALUE_X, panelY);
      }
      doc.setFont('helvetica', 'normal');

      // ── Cover banners: unmissable markers for anything that limits how this
      //    document may be relied on or handled. ──
      const BANNER_GAP = 6;
      const bannerBody = (body: string): string[] => {
        doc.setFont('courier', 'bold');
        doc.setFontSize(7.5);
        return doc.splitTextToSize(body, 132);
      };
      const bannerHeight = (body: string) => 14 + bannerBody(body).length * 3.2;

      // Imported data gets its own banner, and it comes first.
      //
      // A simulated archive at least came from this rig's own simulator, whose
      // behaviour is known. An imported one is a file: nothing in this document
      // can vouch for how it was produced, by what, or by whom. That is the
      // broadest limitation on the page, so it leads.
      const AMBER: [number, number, number] = [234, 179, 8];
      const INK: [number, number, number] = [13, 16, 23];
      const banners: Array<{ title: string; body: string }> = [];
      if (importedReports.length > 0) {
        banners.push({
          title: importedReports.length === reportsArray.length
            ? '!! IMPORTED DATA - NOT GATHERED BY THIS TOOL !!'
            : '!! CONTAINS IMPORTED DATA !!',
          body: importedReports.length === reportsArray.length
            ? 'EVERY ARCHIVE IN THIS REPORT WAS IMPORTED FROM A FILE. NOTHING HERE WAS OBSERVED BY THIS INSTALLATION, AND ITS PROVENANCE CANNOT BE ESTABLISHED FROM THIS DOCUMENT.'
            : ascii(`${importedReports.length} OF ${reportsArray.length} ARCHIVES WERE IMPORTED FROM A FILE RATHER THAN OBSERVED BY THIS INSTALLATION. THEIR PROVENANCE CANNOT BE ESTABLISHED FROM THIS DOCUMENT.`),
        });
      }
      if (allSimulated) {
        banners.push({
          title: '!! SIMULATED DATA !!',
          body: 'EVERY OPERATION IN THIS REPORT WAS PRODUCED BY THE HARDWARE SIMULATOR. THESE FINDINGS ARE NOT FIELD-VERIFIED AND ARE NOT EVIDENCE OF REAL EXPOSURE.',
        });
      } else if (isMixedProvenance) {
        banners.push({
          title: '!! CONTAINS SIMULATED DATA !!',
          body: `${simulatedReports.length} OF ${reportsArray.length} OPERATIONS CAME FROM THE HARDWARE SIMULATOR AND ARE NOT FIELD-VERIFIED. SEE THE EXECUTIVE SUMMARY FOR WHICH IS WHICH.`,
        });
      }

      /*
        Where the banners go.

        On the artwork they sit over the foot of the photograph, ending at
        ART_BANNER_FLOOR, 4 mm above its lower edge at 194 mm. They were drawn
        below the identification panel, and there is no room there: the
        artwork's strapline is at 263..271 and its classification line at 279,
        so the first banner covered "LOCKON: Built by Heart" and ran on to the red
        bar. The photograph is the one part of the artwork with nothing on it
        that has to be read. The tallest stack -- a three-line imported banner
        over a simulated one, 50 mm -- starts at 140, clear of the title panel,
        which ends at 123.

        On the fallback cover they start at 195, under the panel, as before.
      */
      const ART_BANNER_FLOOR = 190;
      const stackHeight = banners.reduce((sum, b) => sum + bannerHeight(b.body), 0)
        + BANNER_GAP * Math.max(0, banners.length - 1);
      let coverBannerY = coverOnArt ? ART_BANNER_FLOOR - stackHeight : 195;
      const coverBanner = (
        title: string,
        body: string,
        fill: [number, number, number],
        textColor: [number, number, number]
      ) => {
        const bodyLines = bannerBody(body);
        const height = 14 + bodyLines.length * 3.2;

        doc.setFillColor(fill[0], fill[1], fill[2]);
        doc.rect(16, coverBannerY, 178, height, 'F');
        doc.setDrawColor(255, 255, 255);
        doc.setLineWidth(0.6);
        doc.rect(16, coverBannerY, 178, height, 'S');

        doc.setFont('helvetica', 'bold');
        doc.setFontSize(13);
        doc.setTextColor(textColor[0], textColor[1], textColor[2]);
        doc.text(title, 105, coverBannerY + 9, { align: 'center' });

        doc.setFont('courier', 'bold');
        doc.setFontSize(7.5);
        doc.text(bodyLines, 105, coverBannerY + 15, { align: 'center' });

        coverBannerY += height + BANNER_GAP;
        doc.setFont('helvetica', 'normal');
        doc.setLineWidth(0.5);
      };

      for (const banner of banners) coverBanner(banner.title, banner.body, AMBER, INK);

      /*
        Classification footer.

        Drawn only on the fallback cover. The artwork sets it at the foot of the
        page itself, and printing a second one over it would double the line — the
        one marking on this page that must be unambiguous.
      */
      if (!coverOnArt) {
        doc.setFontSize(12);
        doc.setTextColor(220, 38, 38);
        doc.setFont('helvetica', 'bold');
        doc.text('CONFIDENTIAL // DO NOT DISTRIBUTE', 105, 280, { align: 'center' });
      }
      if (anySimulated) {
        const marker = allSimulated ? 'SIMULATED DATA // NOT FIELD-VERIFIED' : 'CONTAINS SIMULATED DATA // NOT FIELD-VERIFIED';
        doc.setFontSize(10);
        if (coverOnArt) {
          /*
            On the artwork, y 288 is the top edge of its red bar (285..297), and
            amber on red could barely be read. White, centred in the bar's height,
            and set to the right end: the integrity stamp is written later at the
            left end of the same bar, from x 35 to about 83.
          */
          doc.setFont('helvetica', 'bold');
          doc.setTextColor(255, 255, 255);
          doc.text(marker, COVER_RIGHT, 292.5, { align: 'right' });
        } else {
          doc.setTextColor(AMBER[0], AMBER[1], AMBER[2]);
          doc.text(marker, 105, 288, { align: 'center' });
        }
      }
}
