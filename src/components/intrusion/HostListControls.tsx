/**
 * Above the host list: the recon summary, and the filter and search that decide
 * which cards are shown. The counts are the rule set's, the same figures the
 * report states.
 */

export type FilterType = 'ALL' | 'WINDOWS' | 'LINUX/UNIX' | 'VULNERABLE';

export function ReconSummary({ totalHosts, vulnerableHosts, criticalHosts, totalPorts }: {
  totalHosts: number;
  vulnerableHosts: number;
  criticalHosts: number;
  totalPorts: number;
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
        </div>
      )}
    </>
  );
}

export function HostFilters({ show, filterType, onFilterType, searchQuery, onSearchQuery, shownCount }: {
  show: boolean;
  filterType: FilterType;
  onFilterType: (f: FilterType) => void;
  searchQuery: string;
  onSearchQuery: (q: string) => void;
  shownCount: number;
}) {
  return (
    <>
      {show && (
        <div className="flex items-center gap-2 mb-4 border-b border-space-500/20 pb-3">
          {(['ALL', 'WINDOWS', 'LINUX/UNIX', 'VULNERABLE'] as FilterType[]).map((f) => (
            <button
              key={f}
              onClick={() => onFilterType(f)}
              className={`px-4 py-1.5 rounded-sm text-[10px] font-tactical tracking-wider border transition-colors whitespace-nowrap ${filterType === f
                ? 'bg-space-700 text-white border-space-400'
                : 'bg-transparent text-gray-500 border-space-500/30 hover:bg-space-800 hover:text-gray-300'
                }`}
            >
              {f}
            </button>
          ))}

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
