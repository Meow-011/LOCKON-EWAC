/**
 * The selected archive: its header, strips, summary and data views, and what
 * is drawn instead when its data cannot be.
 *
 * Its own component so it can sit inside its own error boundary. Everything
 * here is derived from the archive's stored data, and that data can be wrong in
 * ways nothing this app writes would produce -- an archive imported before
 * imports were checked, a row edited by hand. It used to be computed in the
 * page's own body, under the one boundary that wraps the whole app, so a bad
 * archive replaced every screen with SYSTEM FAULT. The page opens on the newest
 * archive, so REINITIALIZE opened the same one and faulted again, and PURGE --
 * deleting every archive -- was the only way back.
 */
import { useRef } from 'react';
import type { Report as IntelReport } from '../../stores/reportStore';
import { summarise, countsInHeadline, type Finding } from '../../lib/riskEngine';
import { apsOf, assessReport, hostsOf, worstBySubject } from '../../lib/report/archive';
import { ArchiveHeader } from './ArchiveHeader';
import { SimulatedStrip } from './SimulatedStrip';
import { ArchiveSummary } from './ArchiveSummary';
import { ArchiveDataViews, type ViewMode, type SortConfig } from './ArchiveDataViews';
import type { ArchiveExports } from './useArchiveExports';
import type { Baselines } from './useBaselines';

export function ArchiveDetail({
  selectedReport, exports, baselines, handleDelete,
  viewMode, setViewMode, searchQuery, setSearchQuery, sortConfig, setSortConfig, focusBssid, setFocusBssid,
}: {
  selectedReport: IntelReport;
  exports: ArchiveExports;
  baselines: Baselines;
  handleDelete: (id: string) => void;
  viewMode: ViewMode;
  setViewMode: (mode: ViewMode) => void;
  searchQuery: string;
  setSearchQuery: (q: string) => void;
  sortConfig: SortConfig;
  setSortConfig: (s: SortConfig) => void;
  focusBssid: string | null;
  setFocusBssid: (bssid: string | null) => void;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);

  // ── Derived Table Data ── //
  //
  // Severity comes from `riskEngine` and nowhere else. The two counts here used
  // to disagree with the document: the WLAN tile read the engine's binary
  // `is_vulnerable` (which calls WPA1 vulnerable) while the PDF table recomputed
  // `WEP || OPEN`, and the LAN tile filtered `risk_score >= 7.0` on a column
  // nothing has ever written, so it was permanently zero.
  let tableData: any[] = [];
  let computedTotal = 0;

  const selectedFindings: Finding[] = assessReport(selectedReport);
  const selectedSummary = summarise(selectedFindings);

  /** Worst severity per subject, keyed upper-case, for the on-screen table. */
  // One rule, shared with the PDF and every export. See worstBySubject.
  const subjectSeverity = worstBySubject(selectedFindings);

  /**
   * Subjects carrying at least one HIGH or CRITICAL finding.
   *
   * Counted from the findings rather than from a Map of labels, so the on-screen
   * dial uses the same definition of "significant" as `summarise()` does for the
   * headline figure.
   */
  const significantSubjectCount = new Set(
    selectedFindings
      .filter(countsInHeadline)
      .map(f => f.subject_id.toUpperCase())
  ).size;

  if (selectedReport.type === 'INTRUSION') {
    tableData = [...hostsOf(selectedReport)];
  } else {
    tableData = [...apsOf(selectedReport)];
  }
  computedTotal = tableData.length;
  /** CRITICAL + HIGH, which is the only honest reading of a headline figure. */
  const computedSignificant = selectedSummary.significant;

  if (searchQuery) {
    const q = searchQuery.toLowerCase();
    tableData = tableData.filter(item =>
      Object.values(item).some(val => String(val).toLowerCase().includes(q))
    );
  }

  if (sortConfig) {
    tableData.sort((a, b) => {
      let valA = a[sortConfig.key];
      let valB = b[sortConfig.key];
      // Handle undefined or null
      if (valA === undefined || valA === null) valA = '';
      if (valB === undefined || valB === null) valB = '';

      if (valA < valB) return sortConfig.direction === 'asc' ? -1 : 1;
      if (valA > valB) return sortConfig.direction === 'asc' ? 1 : -1;
      return 0;
    });
  }

  const handleSort = (key: string) => {
    let direction: 'asc' | 'desc' = 'desc';
    if (sortConfig && sortConfig.key === key && sortConfig.direction === 'desc') {
      direction = 'asc';
    }
    setSortConfig({ key, direction });
  };

  return (
    <>
      <ArchiveHeader
        selectedReport={selectedReport}
        exports={exports}
        baselines={baselines}
        handleDelete={handleDelete}
      />

      {/* PROVENANCE / DISCLOSURE STRIPS — a simulated archive must never
          read as field evidence, in the UI or in the PDF. */}
      <SimulatedStrip selectedReport={selectedReport} />
      {/* The one box on this side that scrolls: the summary scrolls away and
          the data views below fill exactly its height. Nothing between it and
          the tab row clips. See ArchiveDataViews. */}
      <div ref={scrollRef} data-testid="archive-scroll" className="flex-1 min-h-0 overflow-y-auto no-scrollbar p-6 space-y-6 flex flex-col">

        <ArchiveSummary
          selectedReport={selectedReport}
          computedTotal={computedTotal}
          computedSignificant={computedSignificant}
          selectedSummary={selectedSummary}
          significantSubjectCount={significantSubjectCount}
        />

        {/* Data View Tabs */}
        <ArchiveDataViews
          selectedReport={selectedReport}
          viewMode={viewMode}
          setViewMode={setViewMode}
          searchQuery={searchQuery}
          setSearchQuery={setSearchQuery}
          sortConfig={sortConfig}
          handleSort={handleSort}
          focusBssid={focusBssid}
          setFocusBssid={setFocusBssid}
          tableData={tableData}
          subjectSeverity={subjectSeverity}
          scrollRef={scrollRef}
        />
      </div>
    </>
  );
}

/**
 * Drawn in place of an archive whose data threw while being shown.
 *
 * The list beside it is untouched, so another archive can be picked, and this
 * one can be deleted from here: its own header, with the DELETE button, is part
 * of what failed to draw.
 */
export function ArchiveFault({ report, error, handleDelete }: {
  report: IntelReport;
  error: Error;
  handleDelete: (id: string) => void;
}) {
  return (
    <div data-testid="archive-fault" className="h-full flex flex-col items-center justify-center p-10 text-center gap-4">
      <h3 className="text-lg font-tactical text-risk-critical tracking-widest">THIS ARCHIVE COULD NOT BE DISPLAYED</h3>
      <p className="text-sm font-mono text-gray-400 max-w-md">
        Its stored data is not in a shape this version can read. Pick another archive from the list, or delete this one.
      </p>
      <code className="block text-xs font-mono text-risk-critical bg-space-900 border border-space-500/20 rounded p-3 max-w-md max-h-32 overflow-y-auto text-left">
        {error.message || 'Unknown error'}
      </code>
      <p className="text-[11px] font-mono text-gray-500 break-all">ID: {report.id}</p>
      <button
        onClick={() => handleDelete(report.id)}
        title="Permanently delete this archive and everything in it. This cannot be undone."
        className="px-4 py-2 bg-risk-critical/10 hover:bg-risk-critical/20 border border-risk-critical/30 rounded text-xs font-tactical tracking-wider text-risk-critical transition-colors"
      >
        DELETE THIS ARCHIVE
      </button>
    </div>
  );
}
