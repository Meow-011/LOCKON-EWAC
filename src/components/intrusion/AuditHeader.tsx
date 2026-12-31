/**
 * The top of the LAN audit page: the ACTIVE / PASSIVE switch, which network and
 * subnet the sweep is on, the temporary Wi-Fi profiles left to remove, and the
 * sweep's own controls.
 */
import { motion } from 'framer-motion';
import { forgetProfile } from '../../lib/joinNetwork';
import { formatLocal } from '../../lib/time';
import { visibleText } from '../../lib/html';

export type ViewMode = 'ACTIVE' | 'PASSIVE';
/** SAVE TO ARCHIVE: nothing in hand, the write in flight, or the write done. */
export type ArchiveState = 'IDLE' | 'SAVING' | 'ARCHIVED';

/*
  What the sweep is doing, from the engine's own counts.

  This named a phase from the percentage alone -- under 30% "HOST DISCOVERY",
  under 85% "PORT SCANNING", above it "VULNERABILITY ASSESSMENT" -- but the
  engine's percentage is hosts probed out of hosts planned, and each host is
  discovered, port-scanned and assessed in one go. At 90% the engine was still
  port-scanning the last tenth of the hosts while the bar claimed a third phase.
  Before the first count arrives the engine is filling and reading the ARP
  table, which is the one phase that really does come first.
*/
export function sweepStatusText(scanned: number, total: number) {
  if (total <= 0) return 'FINDING LIVE ADDRESSES (ARP)';
  return `PROBING HOSTS: ${scanned} OF ${total}`;
}

function WifiIcon() {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M5 12.55a11 11 0 0 1 14.08 0"></path><path d="M1.42 9a16 16 0 0 1 21.16 0"></path><path d="M8.53 16.11a6 6 0 0 1 6.95 0"></path><circle cx="12" cy="20" r="1"></circle></svg>
  );
}

/** "19:42", local, 24-hour; empty when not known. */
function savedLabel(at: number | null | undefined): string {
  if (at == null || !Number.isFinite(at)) return '';
  return formatLocal(new Date(at)).slice(11);
}

export function AuditHeader({
  viewMode, onViewMode,
  activeSsid, subnetSsids = {}, subnets, targetSubnet, activeSubnet, onSubnet,
  sweepInterrupted, sweepStopped, auditProfiles,
  isActive, progress, scannedCount = 0, totalCount = 0, allSubnetsProgress = null, hasHosts, archiveState, savedAt = null,
  onHistory, onArchive, onToggle,
}: {
  viewMode: ViewMode;
  onViewMode: (m: ViewMode) => void;
  activeSsid: string | null;
  /**
   * The SSID each subnet of the sweep was reached through, shown on its chip.
   * One SSID was shown for the whole sweep, so with two adapters the second
   * network's subnet sat beside the first network's name.
   */
  subnetSsids?: Record<string, string | null>;
  subnets: string[];
  targetSubnet: string | null;
  activeSubnet: string | null;
  onSubnet: (subnet: string) => void;
  sweepInterrupted: boolean;
  /** The last sweep was stopped (HALT, or the engine said aborted) before it finished. */
  sweepStopped: boolean;
  auditProfiles: string[] | null;
  isActive: boolean;
  progress: number;
  /** Hosts the engine has probed, and planned to, on the primary subnet. */
  scannedCount?: number;
  totalCount?: number;
  /**
   * Progress across every subnet, once the primary has drained and the run is
   * waiting for the additional subnets. Said beside the bar, which stays the
   * primary's and so never goes backwards.
   */
  allSubnetsProgress?: { scanned: number; total: number } | null;
  hasHosts: boolean;
  archiveState: ArchiveState;
  /** When the archive the page still matches was written, epoch ms. */
  savedAt?: number | null;
  onHistory: () => void;
  onArchive: () => void;
  onToggle: () => void;
}) {
  const modeButton = (mode: ViewMode, label: string) => (
    <button
      onClick={() => onViewMode(mode)}
      className={`px-3 py-1 rounded text-xs font-tactical tracking-wider transition-colors border ${viewMode === mode ? 'bg-neon-500/20 text-neon-400 border-neon-500/50' : 'bg-transparent text-gray-500 border-space-500/30 hover:text-gray-300'}`}
    >
      {label}
    </button>
  );

  return (
    /*
      The left side takes what is left and wraps inside it; the controls keep
      their own width. Both sides were content-sized, so five subnet chips
      pushed against the buttons and SCAN HISTORY and SAVE TO ARCHIVE broke onto
      two lines each.
    */
    <div className="flex justify-between items-end gap-6 mb-4">
      <div className="min-w-0 flex-1">
        <h2 className="text-2xl font-bold text-white text-tactical tracking-wider flex items-center gap-3">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-6 h-6 text-neon-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
          </svg>
          LAN AUDIT
        </h2>
        <div className="flex gap-2 mt-2">
          {modeButton('ACTIVE', 'ACTIVE RECON')}
          {modeButton('PASSIVE', 'PASSIVE SIGINT')}
        </div>
        {viewMode === 'ACTIVE' && <p className="text-sm text-gray-500 font-mono mt-2">Audits the hosts and services on the networks this machine is joined to.</p>}

        {/* Subnet Selector: each subnet with the SSID it was reached through.
            The network this machine is on is shown alone until a sweep has
            subnets to name. */}
        {(() => {
          const chips = subnets.length > 0 ? subnets : targetSubnet ? [targetSubnet] : [];
          const perChip = chips.some(c => subnetSsids[c]);
          const loneSsid = perChip ? null : activeSsid;
          if (chips.length === 0 && !loneSsid) return null;
          return (
            <div className="flex flex-wrap items-center gap-2 mt-3">
              {loneSsid && (
                <div data-testid="active-ssid" className="px-3 py-1 bg-neon-500/10 border border-neon-500/30 text-neon-400 rounded text-[10px] font-tactical flex items-center gap-2">
                  <WifiIcon />
                  {visibleText(loneSsid)}
                </div>
              )}
              {loneSsid && chips.length > 0 && (
                <div className="w-px h-4 bg-space-500/50 mx-1"></div>
              )}
              {chips.map(sub => (
                <button
                  key={sub}
                  onClick={() => onSubnet(sub)}
                  className={`px-3 py-1 rounded text-[10px] font-mono tracking-wider transition-colors border flex items-center gap-2 ${activeSubnet === sub
                    ? 'bg-neon-500/20 text-neon-400 border-neon-500/50'
                    : 'bg-space-800 text-gray-400 border-space-500/30 hover:bg-space-700 hover:text-gray-200'
                    }`}
                >
                  {subnetSsids[sub] && (
                    <span className="font-tactical flex items-center gap-1">
                      <WifiIcon />
                      {`${visibleText(subnetSsids[sub])} `}
                      <span className="text-gray-500">{'· '}</span>
                    </span>
                  )}
                  {sub}
                </button>
              ))}
            </div>
          );
        })()}

        {/* A reload restarts the engine, which stops a running sweep. What it
            had found is kept, and said to be partial. */}
        {sweepInterrupted && !isActive && (
          <p data-testid="sweep-interrupted" className="mt-2 text-[10px] font-mono text-risk-high leading-relaxed max-w-xl">
            The last sweep was cut short by a reload: the hosts below are what it had found by then.
            Start the sweep again for a complete result.
          </p>
        )}

        {/* HALT, or a sweep the engine says it tore down: the same partial
            result, said for as long as it is on screen. */}
        {sweepStopped && !sweepInterrupted && !isActive && (
          <p data-testid="sweep-stopped" className="mt-2 text-[10px] font-mono text-risk-high leading-relaxed max-w-xl">
            The last sweep was stopped before it finished: the hosts below are what it had reached by then,
            and an address it never probed says nothing about what is there.
          </p>
        )}

        {/* The profile CONNECT & AUDIT added stays in Windows until removed
            here, set to connect manually. Removing it is the "afterwards"
            the join promised; Windows then rejoins its usual network. Not
            during a sweep: it would drop the network being swept. */}
        {auditProfiles && auditProfiles.length > 0 && (
          <div data-testid="audit-profiles" className="flex flex-wrap items-center gap-2 mt-2 text-[10px] font-mono">
            <span className="text-gray-500">TEMPORARY WI-FI PROFILE{auditProfiles.length > 1 ? 'S' : ''}:</span>
            {auditProfiles.map(name => (
              <span key={name} className="flex items-center gap-1 px-2 py-0.5 rounded border border-risk-high/40 bg-risk-high/10 text-risk-high">
                {name}
                <button
                  onClick={() => forgetProfile(name).catch(console.error)}
                  disabled={isActive}
                  title={isActive ? 'Stop the sweep first: removing the profile leaves the network.' : 'Remove this profile. Windows then rejoins its usual network.'}
                  className="ml-1 font-tactical tracking-wider underline hover:text-white disabled:opacity-40 disabled:no-underline"
                >
                  FORGET
                </button>
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="flex gap-4 items-center shrink-0 whitespace-nowrap">
        {isActive ? (
          <div className="text-right mr-4">
            <div className="text-[10px] font-mono text-neon-400 mb-1.5 flex items-center justify-end gap-2">
              <span data-testid="sweep-status" className="animate-pulse">{sweepStatusText(scannedCount, totalCount)}</span>
              <span className="text-white">[{progress.toFixed(0)}%]</span>
            </div>
            <div className="w-64 h-1.5 bg-space-800 rounded overflow-hidden relative border border-space-500/30">
              <motion.div
                className="absolute top-0 bottom-0 left-0 bg-neon-500"
                initial={{ width: 0 }}
                animate={{ width: `${progress}%` }}
              />
            </div>
            {allSubnetsProgress && (
              <div data-testid="additional-subnets" className="text-[10px] font-mono text-gray-400 mt-1.5 whitespace-normal max-w-64 ml-auto">
                PRIMARY SUBNET DONE. STILL SWEEPING ADDITIONAL SUBNETS: {allSubnetsProgress.scanned} OF {allSubnetsProgress.total} ADDRESSES PROBED ACROSS ALL SUBNETS
              </div>
            )}
          </div>
        ) : (
          <div className="flex gap-3">
            <button
              onClick={onHistory}
              className="px-4 py-2 rounded text-sm font-tactical uppercase tracking-wider transition-colors border flex items-center gap-2 bg-space-800 text-gray-300 border-space-500/30 hover:bg-space-700 hover:text-white"
            >
              <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
              SCAN HISTORY
            </button>

            {hasHosts && (
              <button
                onClick={onArchive}
                // Pressed again while SAVED, it writes nothing and shows where the archive is.
                disabled={archiveState === 'SAVING'}
                title={archiveState === 'ARCHIVED'
                  ? `In the ARCHIVE since ${savedLabel(savedAt)}. Nothing on this page has changed since; press to see what can be done with it.`
                  : undefined}
                className={`px-4 py-2 rounded text-sm font-tactical uppercase tracking-wider transition-colors border flex items-center gap-2 ${archiveState === 'ARCHIVED'
                  ? 'bg-risk-info/20 border-risk-info/50 text-risk-info hover:bg-risk-info/30'
                  : archiveState === 'SAVING'
                    ? 'bg-space-800 border-space-500/30 text-gray-400 cursor-wait animate-pulse'
                    : 'bg-space-800 border-space-500/30 text-gray-300 hover:bg-space-700 hover:text-white'
                  }`}
              >
                <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  {archiveState === 'ARCHIVED' ? (
                    <polyline points="20 6 9 17 4 12" />
                  ) : (
                    <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"></path>
                  )}
                </svg>
                {/* SAVED only once the write resolved; SAVING… while it is in flight. */}
                {archiveState === 'ARCHIVED' ? `SAVED ${savedLabel(savedAt)}`.trim() : archiveState === 'SAVING' ? 'SAVING…' : 'SAVE TO ARCHIVE'}
              </button>
            )}
          </div>
        )}

        <button
          onClick={onToggle}
          className={`px-6 py-2 rounded text-sm font-tactical uppercase tracking-wider transition-all shadow-lg ${isActive
            ? 'bg-space-800 border border-neon-500 text-neon-400 hover:bg-space-700'
            : 'bg-neon-600 border border-neon-400 text-white hover:bg-neon-500'
            }`}
        >
          {isActive ? 'STOP SWEEP' : 'START SWEEP'}
        </button>
      </div>
    </div>
  );
}
