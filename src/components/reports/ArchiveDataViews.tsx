/** DATA TABLE / SURVEY MAP / RAW JSON: one box, one height, for all three. */
import { useEffect, useRef } from 'react';
import type { Report as IntelReport } from '../../stores/reportStore';
import type { worstBySubject } from '../../lib/report/archive';
import { ReportMap } from './ReportMap';
import { ArchiveTable } from './ArchiveTable';

export type ViewMode = 'TABLE' | 'JSON' | 'MAP';
export type SortConfig = { key: string, direction: 'asc' | 'desc' } | null;

export function ArchiveDataViews({
  selectedReport, viewMode, setViewMode, searchQuery, setSearchQuery,
  sortConfig, handleSort, focusBssid, setFocusBssid, tableData, subjectSeverity,
}: {
  selectedReport: IntelReport;
  viewMode: ViewMode;
  setViewMode: (mode: ViewMode) => void;
  searchQuery: string;
  setSearchQuery: (q: string) => void;
  sortConfig: SortConfig;
  handleSort: (key: string) => void;
  focusBssid: string | null;
  setFocusBssid: (bssid: string | null) => void;
  tableData: any[];
  subjectSeverity: ReturnType<typeof worstBySubject>;
}) {
  /*
    The map's controls sit along its bottom edge, and the box starts part way
    down a scrolling page: opening SURVEY MAP left the controls, and the middle
    of the map, below the window. Choosing the map now brings the whole box
    into view. `nearest` moves the page only as far as that takes.
  */
  const paneRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (viewMode === 'MAP') paneRef.current?.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
  }, [viewMode, selectedReport.id]);

  return (
    <>
      {/*
        One box, one height, for all three views.

        DATA TABLE, SURVEY MAP and RAW JSON each render with
        `h-full` inside the pane below, so they are the same height by
        construction and switching tabs cannot make the page jump.
        What was wrong was the box: a 300px floor inside a scrolling
        column left about a third of a screen for a table of 167
        access points and for a map you are meant to read positions
        off.

        Viewport-relative so it uses a large display, with a floor so
        it stays usable on a small one. The parent scrolls, so a tall
        pane on a short window costs a scroll rather than a clipped
        view.
      */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Fixed height: the search box renders only on the table
            tab and is taller than the tab buttons, so the row grew
            there and took the difference out of the pane below —
            the three views came out 478 / 483 / 483. */}
        <div className="flex justify-between items-end mb-2 h-10 shrink-0 border-space-500/50">
          <div className="flex gap-2">
            <button onClick={() => setViewMode('TABLE')} className={`px-4 py-1.5 text-xs font-tactical tracking-widest rounded-t-lg border-t border-l border-r transition-colors ${viewMode === 'TABLE' ? 'bg-[#0d1017] border-space-500/50 text-white' : 'bg-transparent border-transparent hover:bg-space-800 text-gray-500 hover:text-gray-300'}`}>DATA TABLE</button>
            <button onClick={() => setViewMode('MAP')} className={`px-4 py-1.5 text-xs font-tactical tracking-widest rounded-t-lg border-t border-l border-r transition-colors ${viewMode === 'MAP' ? 'bg-[#0d1017] border-space-500/50 text-white' : 'bg-transparent border-transparent hover:bg-space-800 text-gray-500 hover:text-gray-300'}`}>SURVEY MAP</button>
            <button onClick={() => setViewMode('JSON')} className={`px-4 py-1.5 text-xs font-tactical tracking-widest rounded-t-lg border-t border-l border-r transition-colors ${viewMode === 'JSON' ? 'bg-[#0d1017] border-space-500/50 text-white' : 'bg-transparent border-transparent hover:bg-space-800 text-gray-500 hover:text-gray-300'}`}>RAW JSON</button>
          </div>
          {viewMode === 'TABLE' && (
            <div className="relative mb-1 mr-1">
              <input
                type="text"
                placeholder="Search targets..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="bg-space-900/80 border border-space-500/50 rounded pl-8 pr-3 py-1.5 text-xs font-mono text-white focus:border-neon-500 focus:bg-space-900 outline-none w-48 md:w-56 lg:w-64 transition-colors shadow-sm"
              />
              <svg className="w-3.5 h-3.5 text-gray-500 absolute left-2.5 top-1/2 -translate-y-1/2" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="11" cy="11" r="8" /><path d="m21 21-4.3-4.3" /></svg>
            </div>
          )}
        </div>

        <div ref={paneRef} className="flex-1 min-h-[max(520px,60vh)] border border-space-500/50 rounded-b-lg rounded-tr-lg overflow-hidden bg-[#0d1017] relative">
          {viewMode === 'MAP' && (
            <ReportMap report={selectedReport} focusBssid={focusBssid} onClearFocus={() => setFocusBssid(null)} />
          )}
          {viewMode === 'JSON' && (
            <div className="p-4 overflow-y-auto text-xs font-mono text-neon-400/80 leading-relaxed whitespace-pre h-full custom-scrollbar">
              {JSON.stringify(selectedReport.rawData, null, 2)}
            </div>
          )}
          {viewMode === 'TABLE' && (
            <ArchiveTable
              selectedReport={selectedReport}
              tableData={tableData}
              sortConfig={sortConfig}
              handleSort={handleSort}
              subjectSeverity={subjectSeverity}
              setFocusBssid={setFocusBssid}
              setViewMode={setViewMode}
            />
          )}
        </div>
      </div>
    </>
  );
}
