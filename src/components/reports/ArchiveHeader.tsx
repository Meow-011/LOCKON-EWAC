/** The selected archive's name (renameable), its exports, PURGE, and where it came from. */
import { useEffect, useState } from 'react';
import { useReportStore, type Report as IntelReport } from '../../stores/reportStore';
import { isWirelessReport } from '../../lib/report/archive';
import { visibleText } from '../../lib/html';
// One clock for every stamp on screen: Gregorian, 24-hour, local, and a
// baseline's `created_at` read as the UTC SQLite wrote it.
import { showDbTime } from '../../lib/time';
import { archiveKind } from '../../lib/report/archiveLabels';
import { ExportMenu } from './ExportMenu';
import type { ArchiveExports } from './useArchiveExports';
import type { Baselines } from './useBaselines';

export function ArchiveHeader({ selectedReport, exports, baselines: baselineState, handleDelete }: {
  selectedReport: IntelReport;
  exports: ArchiveExports;
  baselines: Baselines;
  handleDelete: (id: string) => void;
}) {
  const renameReport = useReportStore(s => s.renameReport);
  const { exportState, handleExportPDF, handleExportCSV, handleExportRetestCSV, handleCopyRaw, handleExportKML, handleExportGeoJSON } = exports;
  const { baselineId, setBaselineId, baselines, baselineError, refreshBaselines, handleCreateBaseline } = baselineState;

  const [isEditingTitle, setIsEditingTitle] = useState(false);
  const [editTitleValue, setEditTitleValue] = useState("");

  // Leave title editing when another archive is selected.
  useEffect(() => {
    setIsEditingTitle(false);
  }, [selectedReport.id]);

  const handleSaveTitle = () => {
    if (selectedReport && editTitleValue.trim() && editTitleValue.trim() !== selectedReport.targetName) {
      renameReport(selectedReport.id, editTitleValue.trim());
    }
    setIsEditingTitle(false);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') handleSaveTitle();
    if (e.key === 'Escape') setIsEditingTitle(false);
  };

  return (
    <div className="p-6 border-b border-space-500/20 bg-space-900/80">
      {/*
        Title and buttons share the top line; the metadata gets its
        own full-width row beneath them.

        It used to sit in the left column, competing with the button
        row for horizontal space, and lost — "DATETIME: 9/27/2026,
        5:19:36 PM" broke across two lines while the right half of the
        header was empty. Nothing about these three fields needs to be
        beside the title, and given the whole width they fit on one
        line at any sensible window size.
      */}
      <div className="flex justify-between items-start gap-6">
        <div className="min-w-0 flex-1">
          <h3 className="text-2xl font-bold font-mono text-white flex items-center gap-3 h-10 w-full min-w-[300px]">
            {isEditingTitle ? (
              <input
                autoFocus
                type="text"
                value={editTitleValue}
                onChange={(e) => setEditTitleValue(e.target.value)}
                onBlur={handleSaveTitle}
                onKeyDown={handleKeyDown}
                className="bg-space-800 text-white border border-neon-500/50 rounded-md px-3 py-1 font-mono text-xl w-80 max-w-full outline-none focus:border-neon-400"
              />
            ) : (
              <>
                <span className="truncate">{visibleText(selectedReport.targetName)}</span>
                <button
                  onClick={() => {
                    setEditTitleValue(selectedReport.targetName);
                    setIsEditingTitle(true);
                  }}
                  className="p-1.5 rounded-md hover:bg-space-700/50 text-gray-500 hover:text-neon-400 transition-colors shrink-0"
                  title="Rename Report"
                >
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M17 3a2.828 2.828 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z" /></svg>
                </button>
              </>
            )}
          </h3>
        </div>
        <div className="flex flex-nowrap items-center gap-2 justify-end shrink-0">
          {/*
            Two controls, and PURGE sits outside the export menu on
            purpose: it is irreversible, and a destructive action sitting one
            row below "JSON to clipboard" in a list of exports is how an
            engagement gets deleted by someone who meant to send it.
          */}
          <ExportMenu
            busy={exportState === 'PDF_LOADING' || exportState === 'RETEST_CSV_LOADING'}
            busyLabel={exportState === 'RETEST_CSV_LOADING' ? 'COMPARING' : 'RENDERING'}
            groups={[
              {
                title: 'DOCUMENT',
                items: [{
                  id: 'pdf',
                  label: 'PDF REPORT',
                  hint: 'The assessment as management reads it: findings, methodology and coverage.',
                  onSelect: () => handleExportPDF([selectedReport]),
                  done: exportState === 'PDF_DONE',
                  doneLabel: 'PDF EXPORTED',
                }],
              },
              {
                title: 'DATA',
                items: [
                  {
                    id: 'csv',
                    label: 'CSV',
                    hint: 'One row per access point or host, for a spreadsheet.',
                    onSelect: () => handleExportCSV(selectedReport),
                    done: exportState === 'CSV_DONE',
                    doneLabel: 'CSV EXPORTED',
                  },
                  {
                    /*
                      The retest, every row of it: the PDF prints at most
                      60 a group. Its own file, so the CSV above stays one
                      row per access point or host whatever is chosen
                      under COMPARE AGAINST.
                    */
                    id: 'retest-csv',
                    label: 'RETEST CSV',
                    hint: 'Every finding of the comparison with the chosen baseline, one row each with its group.',
                    onSelect: () => { void handleExportRetestCSV(selectedReport); },
                    done: exportState === 'RETEST_CSV_DONE',
                    doneLabel: 'RETEST CSV EXPORTED',
                    disabledReason: baselineId === null
                      ? 'Choose a baseline under COMPARE AGAINST first.'
                      : null,
                  },
                  {
                    id: 'json',
                    label: 'JSON TO CLIPBOARD',
                    hint: 'The raw archive, unmodified, for another tool or a bug report.',
                    onSelect: () => handleCopyRaw(selectedReport),
                    done: exportState === 'JSON_DONE',
                    doneLabel: 'COPIED',
                  },
                ],
              },
              {
                title: 'SPATIAL',
                /*
                  Disabled rather than clickable for a LAN sweep.

                  Both handlers already refuse and answer with a
                  toast, which tells the operator only after they have
                  asked. A LAN archive has no coordinates in it, and
                  that is knowable before the click.
                */
                items: [
                  {
                    id: 'kml',
                    label: 'KMZ',
                    hint: 'Google Earth / GIS placemarks: SSID, BSSID, vendor, encryption, severity, first seen. The pin artwork travels inside the file, so it opens with no network.',
                    // `void`, because the handler became async when the
                    // archive began being built here. Its own try/catch
                    // reports a failure; this says the promise is
                    // deliberately not awaited.
                    onSelect: () => { void handleExportKML(selectedReport); },
                    disabledReason: isWirelessReport(selectedReport)
                      ? null
                      : 'This archive is a LAN sweep and carries no coordinates.',
                  },
                  {
                    id: 'geojson',
                    label: 'GEOJSON',
                    hint: 'The same attributes as a FeatureCollection, for anything that does not read KML.',
                    onSelect: () => handleExportGeoJSON(selectedReport),
                    disabledReason: isWirelessReport(selectedReport)
                      ? null
                      : 'This archive is a LAN sweep and carries no coordinates.',
                  },
                ],
              },
              {
                /*
                  The retest baseline.

                  A setting rather than an export: every item here
                  decides what the *next* PDF contains, so they mark
                  the current choice and leave the menu open. Those two
                  fields already existed on `ExportItem` and named this
                  feature as the reason they were there; nothing used
                  them, because the group had been removed.

                  It sits last, under DOCUMENT and DATA, because an
                  operator reaches for an export and discovers the
                  comparison, not the other way round.
                */
                title: 'COMPARE AGAINST',
                items: [
                  {
                    id: 'baseline-none',
                    label: 'No comparison',
                    hint: 'Export the findings as they stand. The document claims no remediation progress, which is the right output when there is no baseline to claim it against.',
                    onSelect: () => setBaselineId(null),
                    selected: baselineId === null,
                    keepOpen: true,
                  },
                  ...baselines.map(b => ({
                    id: `baseline-${b.id}`,
                    label: b.label,
                    // The count is the denominator of every percentage
                    // the retest section prints, so it is shown at the
                    // moment of choosing rather than only inside the
                    // document that resulted.
                    hint: `${b.finding_count} finding(s) recorded ${showDbTime(b.created_at, { dateOnly: true })}. Findings are matched on a fingerprint of the subject and the issue, so the same issue is recognised across visits rather than counted as new.`,
                    onSelect: () => setBaselineId(b.id),
                    selected: baselineId === b.id,
                    keepOpen: true,
                  })),
                  {
                    id: 'baseline-record',
                    label: 'Record this as a baseline',
                    hint: 'Stores the current findings so a later visit can show what was fixed. It does not become the selected comparison: a set of findings compared against itself produces a delta of zero, which reads as "nothing changed" on the day the work starts.',
                    onSelect: () => { void handleCreateBaseline(selectedReport); },
                    keepOpen: true,
                  },
                  // A read failure is offered as a disabled row rather
                  // than left out. An empty list and a list that could
                  // not be read look identical in a menu, and the
                  // difference decides whether "No comparison" means
                  // "you have not taken one" or "this export may be
                  // missing one you did".
                  ...(baselineError ? [{
                    id: 'baseline-error',
                    label: 'Stored baselines could not be read',
                    hint: baselineError,
                    onSelect: () => { void refreshBaselines(); },
                    disabledReason: baselineError,
                    keepOpen: true,
                  }] : []),
                ],
              },
            ]}
          />

          {/* Separated from the exports, deliberately. */}
          <span className="w-px h-6 bg-space-500/30 mx-1" aria-hidden="true" />
          <button
            onClick={() => handleDelete(selectedReport.id)}
            title="Permanently delete this archive and everything in it. This cannot be undone."
            className="px-4 py-2 bg-risk-critical/10 hover:bg-risk-critical/20 border border-risk-critical/30 rounded text-xs font-tactical tracking-wider text-risk-critical transition-colors"
          >
            PURGE
          </button>
        </div>
      </div>

      {/* Wraps as whole fields, never mid-value: a timestamp split
          across two lines reads as two facts. */}
      <div className="mt-3 flex flex-wrap items-center gap-x-8 gap-y-1 text-xs font-mono text-gray-400">
        <span className="whitespace-nowrap">DATETIME: {showDbTime(selectedReport.timestamp, { zone: true })}</span>
        <span className="whitespace-nowrap">TYPE: {archiveKind(selectedReport).toUpperCase()}</span>
        {/*
          Three sources, not two.

          This read `simulated ? 'HARDWARE SIMULATOR' : 'LIVE
          HARDWARE'`, so an archive imported from a file — whose
          provenance this installation cannot vouch for at all —
          announced itself as LIVE HARDWARE. An IMPORTED badge
          elsewhere used to cover for that; it is gone now, so the
          line says it itself. The PDF has always flagged imported
          archives on the cover and in a banner; this is the screen
          catching up with the document.
        */}
        <span className={`whitespace-nowrap ${
          selectedReport.simulated || selectedReport.origin === 'IMPORTED'
            ? 'text-amber-300 font-bold'
            : 'text-signal-strong'
        }`}>
          SOURCE: {
            selectedReport.simulated && selectedReport.origin === 'IMPORTED'
              ? 'IMPORTED SIMULATOR ARCHIVE'
              : selectedReport.simulated ? 'HARDWARE SIMULATOR'
              : selectedReport.origin === 'IMPORTED' ? 'IMPORTED — NOT FROM THIS TOOL'
              : 'LIVE HARDWARE'
          }
        </span>
      </div>
    </div>
  );
}
