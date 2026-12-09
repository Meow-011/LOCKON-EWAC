/**
 * INSPECTION & ACTIONS, at the foot of the host drawer: every check that can be
 * run against this host, and the node report.
 */
import { motion, AnimatePresence } from 'framer-motion';
import type { DiscoveredHost } from '../../../stores/intrusionStore';
import type { Inspections } from '../useInspections';
import { WebExposureCheck } from './WebExposureCheck';
import { TlsInspection } from './TlsInspection';
import { SmbEnumeration } from './SmbEnumeration';

export function InspectionActions({ selectedHost, insp, open, onToggle, onExportNode }: {
  selectedHost: DiscoveredHost;
  insp: Inspections;
  open: boolean;
  onToggle: () => void;
  onExportNode: () => void;
}) {
  const { startVulnScan, toggleTraceroute, ownsResult } = insp;
  /*
    A finished scan reads as finished only on the host it ran on. The labels
    followed the state alone, so after scanning one host every other host's
    button read SCAN COMPLETED and TRACE AGAIN for checks never run on it.
  */
  const vulnScanState = insp.vuln.state === 'SUCCESS' && !ownsResult('vuln', selectedHost.ip) ? 'IDLE' : insp.vuln.state;
  const tracerouteState = insp.trace.state === 'DONE' && !ownsResult('traceroute', selectedHost.ip) ? 'IDLE' : insp.trace.state;
  const tracerouteHops = insp.trace.hops;
  return (
    <div className="border-t border-space-500/20 bg-space-950/80">
      <button
        onClick={onToggle}
        className="w-full p-4 flex items-center justify-between text-xs font-tactical tracking-wider text-gray-400 hover:text-white hover:bg-space-800/30 transition-colors focus:outline-none"
      >
        <span className="flex items-center gap-2">
          <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-neon-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"></polygon><polyline points="2 17 12 22 22 17"></polyline><polyline points="2 12 12 17 22 12"></polyline></svg>
          INSPECTION & ACTIONS
        </span>
        <svg xmlns="http://www.w3.org/2000/svg" className={`w-4 h-4 transition-transform duration-300 ${open ? 'rotate-180 text-neon-400' : ''}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.3, ease: 'easeInOut' }}
            className="overflow-hidden"
          >
            <div className="p-4 pt-0 space-y-2">
              {/* VULN SCAN BUTTON */}
              <button
                onClick={() => startVulnScan(selectedHost)}
                disabled={vulnScanState === 'SCANNING'}
                className={`w-full py-3 text-xs font-tactical tracking-widest rounded transition-all border flex items-center justify-center gap-2 ${vulnScanState === 'SCANNING'
                  ? 'bg-neon-500/20 text-neon-400 border-neon-500/50 animate-pulse'
                  : vulnScanState === 'SUCCESS' ? 'bg-risk-info/20 text-risk-info border-risk-info/50' : 'bg-space-800 hover:bg-space-700 text-gray-300 border-space-500/30'
                  }`}
              >
                {vulnScanState === 'SCANNING' ? (
                  <>
                    <svg className="w-4 h-4 animate-spin" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path></svg>
                    SCANNING VULNERABILITIES...
                  </>
                ) : vulnScanState === 'SUCCESS' ? (
                  <>
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>
                    SCAN COMPLETED
                  </>
                ) : (
                  <>
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                    ANALYZE VULNERABILITIES
                  </>
                )}
              </button>

              {/* TRACEROUTE BUTTON — doubles as STOP while a trace is running.
                  A trace is one blocking subprocess whose timeout is derived
                  from its own parameters, so without this the only way out
                  was to wait it out. */}
              <button
                onClick={() => toggleTraceroute(selectedHost.ip)}
                className={`w-full py-3 text-xs font-tactical tracking-widest rounded transition-all border flex items-center justify-center gap-2 ${
                  tracerouteState === 'TRACING'
                    ? 'bg-neon-500/20 text-neon-400 border-neon-500/50 animate-pulse'
                    : tracerouteState === 'DONE' ? 'bg-risk-info/20 text-risk-info border-risk-info/50' : 'bg-space-800 hover:bg-space-700 text-gray-300 border-space-500/30'
                }`}
              >
                {tracerouteState === 'TRACING' ? (
                  <>
                    <svg className="w-4 h-4 animate-spin" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path></svg>
                    TRACING ROUTE... (CLICK TO STOP)
                  </>
                ) : tracerouteState === 'DONE' ? (
                  <>
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                    TRACE AGAIN ({tracerouteHops.length} HOPS)
                  </>
                ) : (
                  <>
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                    TRACE ROUTE
                  </>
                )}
              </button>

              {/* WEB EXPOSURE CHECK — one button per web port, results beneath. */}
              <WebExposureCheck selectedHost={selectedHost} insp={insp} />

              <TlsInspection selectedHost={selectedHost} insp={insp} />

              {/* SMB / AD ENUM */}
              <SmbEnumeration selectedHost={selectedHost} insp={insp} />

              <button
                onClick={onExportNode}
                className="w-full py-3 bg-space-800 hover:bg-space-700 text-gray-300 text-xs font-tactical tracking-widest rounded transition-colors border border-space-500/30 flex items-center justify-center gap-2"
              >
                <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line><polyline points="10 9 9 9 8 9"></polyline></svg>
                EXPORT NODE REPORT
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
