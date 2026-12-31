/** SAVED ARCHIVES: the index, import, and the multi-select merge into one PDF. */
import { useState, type ChangeEvent, type RefObject } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import type { Report as IntelReport } from '../../stores/reportStore';
import type { ExportState } from './useArchiveExports';
// Gregorian and zero-padded: `toLocaleDateString()` printed the Buddhist year
// on a Thai-locale Windows, beside the Gregorian dates everywhere else.
import { showDbTime } from '../../lib/time';
import { archiveFacts, archiveKind } from '../../lib/report/archiveLabels';
import { visibleText } from '../../lib/html';

export function ArchiveList({
  reports, loadError, onRetryLoad, selectedReportId, setSelectedReportId,
  fileInputRef, handleFileChange, handleImportClick,
  handleExportPDF, exportState, initialMultiIds,
}: {
  reports: IntelReport[];
  /** Why the archives could not be read, when they could not: an empty list is then not an empty archive. */
  loadError: string | null;
  onRetryLoad: () => void;
  selectedReportId: string | null;
  setSelectedReportId: (id: string) => void;
  fileInputRef: RefObject<HTMLInputElement | null>;
  handleFileChange: (e: ChangeEvent<HTMLInputElement>) => void;
  handleImportClick: () => void;
  handleExportPDF: (reports: IntelReport[]) => Promise<void>;
  exportState: ExportState;
  /** Open in MULTI with these ticked: COMBINE in a next-steps panel sent the operator here to merge them. */
  initialMultiIds?: string[];
}) {
  // Multi-select state
  const [isMultiSelect, setIsMultiSelect] = useState(() => !!initialMultiIds?.length);
  const [selectedIds, setSelectedIds] = useState<string[]>(() => initialMultiIds ?? []);

  return (
    <div className="w-72 lg:w-80 shrink-0 flex flex-col glass-card border-space-500/20 overflow-hidden relative">
      <div className="px-4 py-3 border-b border-space-500/20 bg-space-900/50 flex justify-between items-center">
        <h3 className="text-xs font-tactical text-gray-400 tracking-widest">SAVED ARCHIVES ({reports.length})</h3>

        <input
          type="file"
          accept=".json"
          ref={fileInputRef}
          onChange={handleFileChange}
          className="hidden"
        />
        <div className="flex gap-2">
          <button
            onClick={() => { setIsMultiSelect(!isMultiSelect); setSelectedIds([]); }}
            className={`text-[10px] font-tactical px-2 py-0.5 rounded border transition-colors flex items-center gap-1 ${isMultiSelect ? 'bg-signal-strong/20 border-signal-strong/50 text-signal-strong' : 'border-space-500/30 text-gray-400 hover:text-white hover:bg-space-800'}`}
          >
            <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M9 11l3 3L22 4" /><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" /></svg>
            MULTI
          </button>
          {!isMultiSelect && (
            <button
              onClick={handleImportClick}
              className="text-[10px] font-tactical px-2 py-0.5 rounded border border-space-500/30 text-gray-400 hover:text-white hover:bg-space-800 transition-colors flex items-center gap-1"
            >
              <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" /><polyline points="17 8 12 3 7 8" /><line x1="12" y1="3" x2="12" y2="15" /></svg>
              IMPORT
            </button>
          )}
        </div>
      </div>

      <div className="flex-1 overflow-y-auto no-scrollbar p-2 space-y-2">
        {loadError && (
          <div role="alert" className="rounded border border-risk-critical/40 bg-risk-critical/10 p-3 text-xs font-mono text-risk-critical">
            Could not read the saved archives: {loadError}
            <button
              type="button"
              onClick={onRetryLoad}
              className="block mt-2 px-3 py-1 rounded border border-space-500/30 text-[10px] font-tactical tracking-widest text-gray-300 hover:text-white hover:bg-space-800"
            >
              TRY AGAIN
            </button>
          </div>
        )}
        {loadError && reports.length === 0 ? null : reports.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center p-6 text-center">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-12 h-12 text-space-600 mb-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
              <polyline points="17 8 12 3 7 8" />
              <line x1="12" y1="3" x2="12" y2="15" />
            </svg>
            <p className="text-sm font-mono text-gray-500">No reports generated yet.</p>
          </div>
        ) : (
          <AnimatePresence>
            {reports.map((r) => (
              <motion.button
                key={r.id}
                layout
                /*
                  A stable hook for `scripts/export-smoke-test.mjs`, which has
                  to select a report before it can export one. Matching on
                  Tailwind classes instead would make the harness pass
                  silently the moment the styling changed — it would find no
                  row, export nothing, and report a clean run. This is the
                  one path `npm test` cannot reach, so the harness must fail
                  loudly or not at all.
                */
                data-report-row={r.id}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, scale: 0.95 }}
                onClick={() => {
                  if (isMultiSelect) {
                    setSelectedIds(prev => prev.includes(r.id) ? prev.filter(id => id !== r.id) : [...prev, r.id]);
                  } else {
                    setSelectedReportId(r.id);
                  }
                }}
                className={`w-full text-left p-4 rounded-lg border transition-all relative ${isMultiSelect
                    ? (selectedIds.includes(r.id) ? 'bg-space-800 border-signal-strong/50' : 'bg-space-900/40 border-space-500/10 hover:bg-space-800/80 hover:border-space-500/30')
                    : (selectedReportId === r.id ? 'bg-space-800 border-risk-info/50' : 'bg-space-900/40 border-space-500/10 hover:bg-space-800/80 hover:border-space-500/30')
                  }`}
              >
                <div className="flex gap-3">
                  {isMultiSelect && (
                    <div className="pt-0.5 shrink-0">
                      <div className={`w-4 h-4 rounded border flex items-center justify-center transition-colors ${selectedIds.includes(r.id) ? 'bg-signal-strong border-signal-strong' : 'border-space-500'}`}>
                        {selectedIds.includes(r.id) && <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 text-white" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>}
                      </div>
                    </div>
                  )}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between mb-2 gap-2">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className={`text-[10px] font-tactical tracking-wider uppercase px-2 py-0.5 rounded shrink-0 ${r.type === 'INTRUSION' ? 'bg-neon-500/20 text-neon-400' : 'bg-risk-high/20 text-risk-high'}`}>
                          {archiveKind(r)}
                        </span>
                        {r.simulated && (
                          <span
                            title="This report was produced by the hardware simulator. Its findings are not field-verified."
                            className="text-[9px] font-tactical px-1.5 py-0.5 rounded bg-amber-400/20 text-amber-300 border border-amber-400/50 tracking-wider shrink-0"
                          >
                            SIMULATED
                          </span>
                        )}
                      </div>
                      <span className="text-[11px] font-mono text-gray-400 shrink-0 tabular-nums">
                        {showDbTime(r.timestamp)}
                      </span>
                    </div>
                    <div className="text-sm font-bold text-white font-mono truncate">{visibleText(r.targetName)}</div>
                    {/* What tells two archives apart; the id stays in the tooltip. */}
                    <div className="text-xs font-mono text-gray-400 mt-1 truncate" title={`ID: ${r.id}`} data-testid="archive-facts">
                      {archiveFacts(r) || `ID: ${r.id}`}
                    </div>
                    {r.simulated && (
                      <div className="text-[10px] font-mono text-amber-400/80 mt-1 truncate">NOT FIELD-VERIFIED</div>
                    )}
                  </div>
                </div>
              </motion.button>
            ))}
          </AnimatePresence>
        )}
      </div>

      {isMultiSelect && selectedIds.length > 0 && (
        <div className="p-3 border-t border-space-500/20 bg-space-900/80 backdrop-blur space-y-2">
          {(() => {
            const picked = reports.filter(r => selectedIds.includes(r.id));
            const simCount = picked.filter(r => r.simulated).length;
            if (simCount === 0) return null;
            return (
              <div className="text-[10px] font-mono text-amber-300 bg-amber-400/10 border border-amber-400/40 rounded px-2 py-1.5 leading-snug">
                {simCount === picked.length
                  ? `ALL ${picked.length} SELECTED OPERATIONS ARE SIMULATED — the PDF will be marked NOT FIELD-VERIFIED.`
                  : `MIXED SELECTION: ${simCount} of ${picked.length} operations are SIMULATED — the PDF will name which is which.`}
              </div>
            );
          })()}
          <button
            onClick={() => handleExportPDF(reports.filter(r => selectedIds.includes(r.id)))}
            // One export that takes time at once: the retest CSV assembles the PDF's data too.
            disabled={exportState === 'PDF_LOADING' || exportState === 'RETEST_CSV_LOADING'}
            className="w-full py-2 bg-red-900/20 hover:bg-red-900/40 border border-red-500/30 text-red-400 rounded text-xs font-tactical tracking-wider flex items-center justify-center gap-2 transition-colors"
          >
            {exportState === 'PDF_LOADING' ? (
              <>
                <svg className="w-4 h-4 animate-spin text-red-400" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path></svg>
                MERGING...
              </>
            ) : (
              <>
                <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><polyline points="14 2 14 8 20 8" /><line x1="16" y1="13" x2="8" y2="13" /><line x1="16" y1="17" x2="8" y2="17" /><polyline points="10 9 9 9 8 9" /></svg>
                MERGE TO PDF ({selectedIds.length})
              </>
            )}
          </button>
        </div>
      )}
    </div>
  );
}
