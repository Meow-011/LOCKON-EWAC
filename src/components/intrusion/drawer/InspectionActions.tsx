/**
 * CHECKS, in the body of the host drawer: every check that can be run against
 * this host. The node report is the drawer's footer (`ExportNodeButton`).
 *
 * These sat in a panel folded shut at the foot of the drawer, under a header
 * reading INSPECTION & ACTIONS. Nothing in the drawer said the checks were
 * there, so an operator who did not think to unfold it never ran one -- and the
 * drawer's own findings text points at "the checks below".
 */
import type { DiscoveredHost } from '../../../stores/intrusionStore';
import type { Inspections } from '../useInspections';
import { WebExposureCheck } from './WebExposureCheck';
import { TlsInspection } from './TlsInspection';
import { SmbEnumeration } from './SmbEnumeration';

export function ExportNodeButton({ onExportNode }: { onExportNode: () => void }) {
  return (
    <div className="p-4 border-t border-space-500/20 bg-space-950/80">
      <button
        onClick={onExportNode}
        className="w-full py-3 bg-space-800 hover:bg-space-700 text-gray-300 text-xs font-tactical tracking-widest rounded transition-colors border border-space-500/30 flex items-center justify-center gap-2"
      >
        <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line><polyline points="10 9 9 9 8 9"></polyline></svg>
        EXPORT NODE REPORT
      </button>
    </div>
  );
}

export function InspectionActions({ selectedHost, insp }: {
  selectedHost: DiscoveredHost;
  insp: Inspections;
}) {
  const { startVulnScan, stopVulnScan, toggleTraceroute, ownsResult } = insp;
  /*
    A finished scan reads as finished only on the host it ran on. The labels
    followed the state alone, so after scanning one host every other host's
    button read SCAN COMPLETED and TRACE AGAIN for checks never run on it.
  */
  const vulnScanState = insp.vuln.state === 'SUCCESS' && !ownsResult('vuln', selectedHost.ip) ? 'IDLE' : insp.vuln.state;
  const tracerouteState = insp.trace.state === 'DONE' && !ownsResult('traceroute', selectedHost.ip) ? 'IDLE' : insp.trace.state;
  const tracerouteHops = insp.trace.hops;
  return (
    <div data-testid="host-checks">
      <h3 className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider">Checks</h3>
            <div className="space-y-2">
              {/* VULN SCAN BUTTON — doubles as STOP while a scan is running,
                  like the trace's. */}
              <button
                onClick={() => (vulnScanState === 'SCANNING' ? stopVulnScan() : startVulnScan(selectedHost))}
                className={`w-full py-3 text-xs font-tactical tracking-widest rounded transition-all border flex items-center justify-center gap-2 ${vulnScanState === 'SCANNING'
                  ? 'bg-neon-500/20 text-neon-400 border-neon-500/50 animate-pulse'
                  : vulnScanState === 'SUCCESS' ? 'bg-risk-info/20 text-risk-info border-risk-info/50' : 'bg-space-800 hover:bg-space-700 text-gray-300 border-space-500/30'
                  }`}
              >
                {vulnScanState === 'SCANNING' ? (
                  <>
                    <svg className="w-4 h-4 animate-spin" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path></svg>
                    SCANNING VULNERABILITIES... (CLICK TO STOP)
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
            </div>
    </div>
  );
}
