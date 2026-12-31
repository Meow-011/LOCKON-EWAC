/**
 * INTEL ARCHIVE: the saved archives, the selected one's summary and data, and
 * everything it can be exported as.
 *
 * The page holds what more than one part reads -- which archive is selected,
 * the data view and its search and sort -- and the order of the parts. The
 * figures derived from the selected archive are worked out in ArchiveDetail,
 * inside an error boundary of its own, so one archive's bad data cannot take
 * the page down with it. The parts live in `components/reports/`:
 * the list, the header with its exports, the summary, the data views, and the
 * hooks for exports, import, baselines and the notice.
 */
import { useEffect, useRef, useState } from 'react';
import 'maplibre-gl/dist/maplibre-gl.css';
import { useReportStore, useArchiveData, withRawDataAll, type Report } from '../stores/reportStore';
import { useUIStore } from '../stores/uiStore';
import { ArchiveList } from '../components/reports/ArchiveList';
import { ArchiveDetail, ArchiveFault } from '../components/reports/ArchiveDetail';
import { ErrorBoundary } from '../components/common/ErrorBoundary';
import { type ViewMode, type SortConfig } from '../components/reports/ArchiveDataViews';
import { ReportToast } from '../components/reports/ReportToast';
import { PdfPreviewModal } from '../components/reports/PdfPreviewModal';
import { useReportNotice } from '../components/reports/useReportNotice';
import { useBaselines } from '../components/reports/useBaselines';
import { useArchiveExports } from '../components/reports/useArchiveExports';
import { useArchiveImport } from '../components/reports/useArchiveImport';

export function ReportsPage() {
  const { reports, deleteReport, loadReports, loadError } = useReportStore();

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

  const handleDelete = async (id: string) => {
    const isCurrentlySelected = id === selectedReportId;
    try {
      await deleteReport(id);
    } catch (err) {
      console.error('Failed to delete report', err);
      showNotification(`The archive was not deleted: ${err instanceof Error ? err.message : String(err)}`, 'error');
      return;
    }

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
          loadError={loadError}
          onRetryLoad={loadReports}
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
        /*
          Keyed on the archive, so picking another one starts a fresh boundary
          rather than staying on the fault of the last.
        */
        <ErrorBoundary
          key={selectedReport.id}
          fallback={error => <ArchiveFault report={selectedReport} error={error} handleDelete={handleDelete} />}
        >
          <ArchiveDetail
            selectedReport={selectedReport}
            exports={exports}
            baselines={baselines}
            handleDelete={handleDelete}
            viewMode={viewMode}
            setViewMode={setViewMode}
            searchQuery={searchQuery}
            setSearchQuery={setSearchQuery}
            sortConfig={sortConfig}
            setSortConfig={setSortConfig}
            focusBssid={focusBssid}
            setFocusBssid={setFocusBssid}
          />
        </ErrorBoundary>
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
