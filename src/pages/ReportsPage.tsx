/**
 * INTEL ARCHIVE: the saved archives, the selected one's summary and data, and
 * everything it can be exported as.
 *
 * The page holds what more than one part reads -- which archive is selected,
 * the data view and its search and sort, and the figures derived from the
 * archive -- and the order of the parts. They live in `components/reports/`:
 * the list, the header with its exports, the summary, the data views, and the
 * hooks for exports, import, baselines and the notice.
 */
import { useEffect, useRef, useState } from 'react';
import 'maplibre-gl/dist/maplibre-gl.css';
import { useReportStore, useArchiveData, withRawDataAll, type Report } from '../stores/reportStore';
import { useUIStore } from '../stores/uiStore';
import { summarise, countsInHeadline, type Finding } from '../lib/riskEngine';
import { apsOf, assessReport, hostsOf, worstBySubject } from '../lib/report/archive';
import { ArchiveList } from '../components/reports/ArchiveList';
import { ArchiveHeader } from '../components/reports/ArchiveHeader';
import { SimulatedStrip } from '../components/reports/SimulatedStrip';
import { ArchiveSummary } from '../components/reports/ArchiveSummary';
import { ArchiveDataViews, type ViewMode, type SortConfig } from '../components/reports/ArchiveDataViews';
import { ReportToast } from '../components/reports/ReportToast';
import { PdfPreviewModal } from '../components/reports/PdfPreviewModal';
import { useReportNotice } from '../components/reports/useReportNotice';
import { useBaselines } from '../components/reports/useBaselines';
import { useArchiveExports } from '../components/reports/useArchiveExports';
import { useArchiveImport } from '../components/reports/useArchiveImport';

export function ReportsPage() {
  const { reports, deleteReport } = useReportStore();

  /*
    Where a panel that saved something sent the operator: the archive it saved,
    or it and another ticked for a merge. Read once, as the page opens.
  */
  const [intent] = useState(() => {
    const it = useUIStore.getState().reportsIntent;
    if (!it) return null;
    const select = it.select.filter(id => reports.some(r => r.id === id));
    return select.length ? { ...it, select } : null;
  });

  const [selectedReportId, setSelectedReportId] = useState<string | null>(() => {
    if (intent) return intent.select[0];
    return reports.length > 0 ? reports[0].id : null;
  });

  const [viewMode, setViewMode] = useState<ViewMode>('TABLE');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortConfig, setSortConfig] = useState<SortConfig>(null);
  const [focusBssid, setFocusBssid] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const { notification, showNotification, dismissNotification } = useReportNotice();
  const baselines = useBaselines(showNotification);
  const exports = useArchiveExports({
    showNotification, baselineId: baselines.baselineId, baselineDelta: baselines.baselineDelta,
  });
  const { fileInputRef, handleImportClick, handleFileChange } = useArchiveImport({ showNotification, setSelectedReportId });

  /*
    A PDF of listed archives: their data read first, since the list holds none
    (`listReports`). A read that fails is said, and nothing is built from an
    archive that came back empty.
  */
  const exportPdf = async (picked: Report[]) => {
    let full: Report[];
    try {
      full = await withRawDataAll(picked);
    } catch (err) {
      showNotification(`PDF GENERATION FAILED: ${err instanceof Error ? err.message : String(err)} — no file was written.`, 'error');
      return;
    }
    await exports.handleExportPDF(full);
  };

  // Consumed once. The ref keeps a second effect run from exporting twice.
  const intentDone = useRef(false);
  useEffect(() => {
    if (intentDone.current) return;
    intentDone.current = true;
    useUIStore.getState().setReportsIntent(null);
    if (intent?.exportPdf) {
      exportPdf(reports.filter(r => intent.select.includes(r.id))).catch(console.error);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /*
    The selected archive with its data, read when it is selected: the list
    holds none (`listReports`). Null for the moment it takes to read, so the
    figures below are never those of an empty survey.
  */
  const listedReport = reports.find(r => r.id === selectedReportId) || null;
  const { report: selectedReport, error: selectedError } = useArchiveData(listedReport);

  // ── Derived Table Data ── //
  //
  // Severity comes from `riskEngine` and nowhere else. The two counts here used
  // to disagree with the document: the WLAN tile read the engine's binary
  // `is_vulnerable` (which calls WPA1 vulnerable) while the PDF table recomputed
  // `WEP || OPEN`, and the LAN tile filtered `risk_score >= 7.0` on a column
  // nothing has ever written, so it was permanently zero.
  let tableData: any[] = [];
  let computedTotal = 0;

  const selectedFindings: Finding[] = selectedReport ? assessReport(selectedReport) : [];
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

  if (selectedReport) {
    if (selectedReport.type === 'INTRUSION') {
      tableData = [...hostsOf(selectedReport)];
    } else {
      tableData = [...apsOf(selectedReport)];
    }
    computedTotal = tableData.length;
  }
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

  const handleDelete = (id: string) => {
    const isCurrentlySelected = id === selectedReportId;
    deleteReport(id);

    // If we deleted the active one, pick the next available
    if (isCurrentlySelected) {
      const remaining = reports.filter(r => r.id !== id);
      setSelectedReportId(remaining.length > 0 ? remaining[0].id : null);
    }
  };

  return (
    <div className="h-full flex flex-col p-4 overflow-hidden [&_p:not(.text-center)]:text-justify [&_p]:hyphens-auto">
      <div className="mb-6">
        <h2 className="text-2xl font-bold text-white text-tactical tracking-wider flex items-center gap-3">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-6 h-6 text-risk-info" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z" />
            <path d="M14 2v4a2 2 0 0 0 2 2h4" /><path d="M10 9H8" /><path d="M16 13H8" /><path d="M16 17H8" />
          </svg>
          ARCHIVE
        </h2>
        <p className="text-sm text-gray-500 font-mono mt-1">Classified scan reports and historical tactical data.</p>
      </div>

      <div className="flex-1 flex gap-4 min-h-0">

        <ArchiveList
          reports={reports}
          selectedReportId={selectedReportId}
          setSelectedReportId={setSelectedReportId}
          fileInputRef={fileInputRef}
          handleFileChange={handleFileChange}
          handleImportClick={handleImportClick}
          handleExportPDF={exportPdf}
          exportState={exports.exportState}
          initialMultiIds={intent && intent.select.length > 1 ? intent.select : undefined}
        />

    {/* Right Column: Report Details */}
    <div className="flex-1 glass-card border-space-500/20 flex flex-col overflow-hidden relative bg-space-900/20">
      {selectedReport ? (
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
        ) : listedReport ? (
          <div className="h-full flex flex-col items-center justify-center p-10 text-center" data-testid="archive-loading">
            <p className={`text-sm font-mono ${selectedError ? 'text-risk-critical' : 'text-gray-500'}`}>
              {selectedError ? `This archive could not be read: ${selectedError}` : 'Reading the archive…'}
            </p>
          </div>
        ) : (
          <div className="h-full flex flex-col items-center justify-center p-10 text-center">
            <img src="/illustrations/cat-intel-archive.svg" alt="No Archive Selected" className="w-24 h-24 opacity-40 mb-6" />
            <h3 className="text-xl font-tactical text-gray-500 tracking-widest mb-2">NO ARCHIVE SELECTED</h3>
            <p className="text-sm font-mono text-gray-600 max-w-sm">Select a classified report from the index on the left to view detailed tactical telemetry and raw data dumps.</p>
          </div>
        )}
      </div>
    </div>

      <ReportToast notification={notification} onDismiss={dismissNotification} />

      <PdfPreviewModal previewPdfUrl={exports.previewPdfUrl} onClose={() => exports.setPreviewPdfUrl(null)} />
    </div>
  );
}
