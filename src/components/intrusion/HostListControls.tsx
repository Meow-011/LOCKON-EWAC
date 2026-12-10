/**
 * Above the host list: the recon summary, and the filter and search that decide
 * which cards are shown. The counts are the rule set's, the same figures the
 * report states.
 */
import type { ReactNode } from 'react';

/*
  Filtered by what the rule set says, not by operating system.

  WINDOWS and LINUX/UNIX matched a substring of a fingerprint that is a guess in
  the first place, and answered a question nobody triaging an audit asks first.
  The question is "what is worst": each chip is a host's worst severity, with
  how many hosts it holds. LOW takes INFO with it, and NONE is a host the rule
  set raised nothing about. The OS is still searchable.
*/
export type FilterType = 'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';
export const FILTERS: FilterType[] = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'];

/** Worst first, or by address. */
export type SortType = 'RISK' | 'ADDRESS';

/** Which chip a host with this worst severity belongs under. */
export function filterOf(worst: string | null): Exclude<FilterType, 'ALL'> {
  if (worst === 'CRITICAL' || worst === 'HIGH' || worst === 'MEDIUM') return worst;
  return worst ? 'LOW' : 'NONE';
}

export function ReconSummary({ totalHosts, vulnerableHosts, criticalHosts, totalPorts, children }: {
  totalHosts: number;
  vulnerableHosts: number;
  criticalHosts: number;
  totalPorts: number;
  /** An action at the right end of the row (the segmentation check). */
  children?: ReactNode;
}) {
  return (
    <>
      {totalHosts > 0 && (
        <div className="flex items-center gap-1 mb-3 py-2 px-3 bg-space-900/60 rounded border border-space-500/15">
          <span className="text-[9px] font-tactical text-gray-500 tracking-wider mr-2">RECON SUMMARY</span>
          <div className="w-px h-4 bg-space-500/30" />
          <div className="flex items-center gap-1.5 px-3">
            <span className="text-sm font-mono font-bold text-white">{totalHosts}</span>
            <span className="text-[9px] font-tactical text-gray-500">HOSTS</span>
          </div>
          <div className="w-px h-4 bg-space-500/30" />
          <div className="flex items-center gap-1.5 px-3">
            <span className={`text-sm font-mono font-bold ${vulnerableHosts > 0 ? 'text-risk-high' : 'text-gray-500'}`}>{vulnerableHosts}</span>
            <span className="text-[9px] font-tactical text-gray-500">VULN</span>
          </div>
          <div className="w-px h-4 bg-space-500/30" />
          <div className="flex items-center gap-1.5 px-3">
            <span className={`text-sm font-mono font-bold ${criticalHosts > 0 ? 'text-risk-critical animate-pulse' : 'text-gray-500'}`}>{criticalHosts}</span>
            <span className="text-[9px] font-tactical text-gray-500">CRITICAL</span>
          </div>
          <div className="w-px h-4 bg-space-500/30" />
          <div className="flex items-center gap-1.5 px-3">
            <span className="text-sm font-mono font-bold text-amber-400">{totalPorts}</span>
            <span className="text-[9px] font-tactical text-gray-500">PORTS</span>
          </div>
          {children}
        </div>
      )}
    </>
  );
}

export function HostFilters({ show, filterType, onFilterType, counts, sortType, onSortType, searchQuery, onSearchQuery, shownCount }: {
  show: boolean;
  filterType: FilterType;
  onFilterType: (f: FilterType) => void;
  /** Hosts under each chip, before the search. */
  counts: Record<FilterType, number>;
  sortType: SortType;
  onSortType: (s: SortType) => void;
  searchQuery: string;
  onSearchQuery: (q: string) => void;
  shownCount: number;
}) {
  return (
    <>
      {show && (
        <div className="flex items-center gap-2 mb-4 border-b border-space-500/20 pb-3">
          {FILTERS.map((f) => {
            // A severity no host has is shown, dimmed: "0 CRITICAL" is a result.
            const empty = f !== 'ALL' && counts[f] === 0;
            return (
              <button
                key={f}
                onClick={() => onFilterType(f)}
                aria-pressed={filterType === f}
                className={`px-3 py-1.5 rounded-sm text-[10px] font-tactical tracking-wider border transition-colors whitespace-nowrap ${filterType === f
                  ? 'bg-space-700 text-white border-space-400'
                  : `bg-transparent border-space-500/30 hover:bg-space-800 hover:text-gray-300 ${empty ? 'text-gray-600' : 'text-gray-500'}`
                  }`}
              >
                {f} <span className="opacity-70">{counts[f]}</span>
              </button>
            );
          })}

          <button
            onClick={() => onSortType(sortType === 'RISK' ? 'ADDRESS' : 'RISK')}
            title="Change the order of the cards"
            className="px-3 py-1.5 rounded-sm text-[10px] font-tactical tracking-wider border border-space-500/30 text-gray-400 hover:bg-space-800 hover:text-gray-200 whitespace-nowrap"
          >
            SORT: {sortType === 'RISK' ? 'WORST FIRST' : 'ADDRESS'}
          </button>

          {/* Search — fills remaining space */}
          <div className="relative flex-1 ml-1">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-gray-500 absolute left-2.5 top-1/2 -translate-y-1/2" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" /></svg>
            <input
              type="text"
              placeholder="Search IP, hostname, port, service..."
              value={searchQuery}
              onChange={(e) => onSearchQuery(e.target.value)}
              className="w-full bg-space-900 border border-space-500/30 rounded pl-8 pr-8 py-1.5 text-xs font-mono text-gray-300 placeholder-gray-600 focus:border-neon-500/50 focus:outline-none transition-colors"
            />
            {searchQuery && (
              <button onClick={() => onSearchQuery('')} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-gray-500 hover:text-gray-300">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" /></svg>
              </button>
            )}
          </div>
          <span className="text-[10px] text-gray-500 font-mono whitespace-nowrap">{shownCount} Nodes</span>
        </div>
      )}
    </>
  );
}
