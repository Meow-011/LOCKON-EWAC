/**
 * The host drawer: everything known about one host, and every check that can be
 * run against it.
 *
 * Always mounted, with the animation inside, so what the operator opened in it
 * (the action panel) stays open from one host to the next, as it always did.
 */
import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import type { DiscoveredHost } from '../../../stores/intrusionStore';
import type { HostAssessment } from '../hostAssessment';
import type { Inspections } from '../useInspections';
import { SightingHistory } from './SightingHistory';
import { HostFindings } from './HostFindings';
import { VulnerabilityMatrix } from './VulnerabilityMatrix';
import { RouteTrace } from './RouteTrace';
import { HostEvidence } from './HostEvidence';
import { VulnScanResults } from './VulnScanResults';
import { InspectionActions } from './InspectionActions';

export function HostDrawer({ selectedHost, insp, portSeverity, hostFindings, onClose, onDismiss, onExportNode }: {
  selectedHost: DiscoveredHost | null;
  insp: Inspections;
  portSeverity: HostAssessment['portSeverity'];
  hostFindings: HostAssessment['hostFindings'];
  /** The close button. */
  onClose: () => void;
  /** A click on the backdrop, which also clears the route trace on screen. */
  onDismiss: () => void;
  onExportNode: (host: DiscoveredHost) => void;
}) {
  const [showActionPanel, setShowActionPanel] = useState(false);
  return (
    <AnimatePresence>
      {selectedHost && (
        <>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onDismiss}
            className="fixed inset-0 z-[100] bg-space-950/60 backdrop-blur-sm"
          />
          <motion.div
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ type: 'spring', damping: 25, stiffness: 200 }}
            className="fixed top-0 right-0 bottom-0 w-full max-w-[34rem] bg-space-900 border-l border-space-500/30 z-[110] shadow-[-20px_0_50px_rgba(0,0,0,0.5)] flex flex-col"
          >
            <div className="p-6 border-b border-space-500/20 bg-space-950/50 flex justify-between items-start">
              <div>
                <div className="text-[10px] font-mono text-neon-500 mb-1">HOST DETAIL</div>
                <h2 className="text-2xl font-mono font-bold text-white tracking-wider">{selectedHost.ip}</h2>
                <p className="text-sm font-tactical text-gray-400 mt-1">{selectedHost.hostname}</p>
              </div>
              <button onClick={onClose} className="p-2 text-gray-500 hover:text-white bg-space-800 border border-space-500/20 hover:border-space-500/50 rounded transition-colors">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-6">
              {/* OS Fingerprint */}
              <div className="bg-space-950/30 rounded-lg border border-space-500/20 p-4">
                <h3 className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider">Fingerprint Data</h3>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <div className="text-[10px] font-tactical text-gray-600 mb-1">OPERATING SYSTEM</div>
                    <div className="text-sm font-mono text-gray-300">{selectedHost.os}</div>

                    <div className="text-[10px] font-tactical text-gray-600 mt-3 mb-1">HARDWARE VENDOR</div>
                    <div className="text-sm font-mono text-gray-300">{selectedHost.vendor || 'Unknown / Unassigned'}</div>
                  </div>
                  <div>
                    <div className="text-[10px] font-tactical text-gray-600 mb-1">MAC ADDRESS</div>
                    {/* No MAC is a fact about where the host is, not a value: a
                        row of X's read as a masked address that had been seen. */}
                    {selectedHost.mac
                      ? <div className="text-sm font-mono text-gray-300">{selectedHost.mac.toUpperCase()}</div>
                      : (
                        <div data-testid="mac-unknown" className="text-xs font-mono text-gray-500 leading-relaxed">
                          Not seen. The ARP table had no entry for this address: the host is
                          beyond a router, or did not answer ARP.
                        </div>
                      )}
                  </div>
                </div>
              </div>

              <HostFindings selectedHost={selectedHost} hostFindings={hostFindings} />

              {selectedHost.mac && <SightingHistory mac={selectedHost.mac} />}

              <VulnerabilityMatrix selectedHost={selectedHost} portSeverity={portSeverity} />

              {/* Results are shown only under the host that owns them; see `resultOwner`. */}
              {insp.trace.state !== 'IDLE' && insp.ownsResult('traceroute', selectedHost.ip) && (
                <RouteTrace trace={insp.trace} />
              )}

              <HostEvidence selectedHost={selectedHost} />

              {insp.vuln.state === 'SUCCESS' && insp.ownsResult('vuln', selectedHost.ip) && (
                <VulnScanResults target={selectedHost.ip} findings={insp.vuln.findings} scan={insp.vuln.byTarget[selectedHost.ip]} />
              )}
            </div>

            <InspectionActions
              selectedHost={selectedHost}
              insp={insp}
              open={showActionPanel}
              onToggle={() => setShowActionPanel(o => !o)}
              onExportNode={() => onExportNode(selectedHost)}
            />
          </motion.div>
        </>
      )}
    </AnimatePresence>
  );
}
