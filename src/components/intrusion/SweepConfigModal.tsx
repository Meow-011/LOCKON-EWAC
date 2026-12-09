/** Choosing how to sweep: QUICK, DEEP or STEALTH, and DEEP's optional credential check. */
import { motion, AnimatePresence } from 'framer-motion';

export type ScanMode = 'QUICK' | 'DEEP' | 'STEALTH';

export function SweepConfigModal({
  open, subnets, activeSubnet, targetSubnet,
  scanMode, onScanMode, checkDefaultCreds, onCheckDefaultCreds, onClose, onStart,
}: {
  open: boolean;
  subnets: string[];
  activeSubnet: string | null;
  targetSubnet: string | null;
  scanMode: ScanMode;
  onScanMode: (mode: ScanMode) => void;
  /** DEEP only, off by default: try a short list of factory logins per host. */
  checkDefaultCreds: boolean;
  onCheckDefaultCreds: (on: boolean) => void;
  onClose: () => void;
  onStart: () => void;
}) {
  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="absolute inset-0 z-50 flex items-center justify-center bg-space-950/80 backdrop-blur-sm p-4"
        >
          <motion.div
            initial={{ scale: 0.95, y: 20 }}
            animate={{ scale: 1, y: 0 }}
            exit={{ scale: 0.95, y: 20 }}
            className="bg-space-900 border border-neon-500/30 rounded-xl shadow-2xl max-w-lg w-full overflow-hidden"
          >
            <div className="bg-space-950/50 px-6 py-4 border-b border-space-500/20 flex justify-between items-center">
              <div className="flex items-center gap-3">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-neon-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="3"></circle>
                  <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
                </svg>
                <h3 className="text-white font-tactical tracking-wider">SWEEP CONFIGURATOR</h3>
              </div>
              <button onClick={onClose} className="text-gray-500 hover:text-white transition-colors">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
              </button>
            </div>

            <div className="p-6">
              <div className="mb-6 bg-space-950/30 p-4 rounded-lg border border-space-500/20">
                <div className="text-[10px] font-mono text-gray-500 mb-1">TARGET NETWORK</div>
                <div className="text-neon-400 font-mono flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-risk-low animate-pulse"></span>
                  {subnets.length > 1
                    ? `Auto-scanning ${subnets.length} subnets...`
                    : activeSubnet || targetSubnet || "Auto-detecting local subnet..."
                  }
                </div>
                {subnets.length > 1 && (
                  <div className="flex flex-wrap gap-1.5 mt-2">
                    {subnets.map(s => (
                      <span key={s} className="text-[9px] font-mono text-gray-400 bg-space-800/80 border border-space-500/20 px-1.5 py-0.5 rounded">{s}</span>
                    ))}
                  </div>
                )}
              </div>

              <div className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider">Sweep Mode</div>
              <div className="space-y-3">
                <button
                  onClick={() => onScanMode('QUICK')}
                  className={`w-full flex items-center gap-4 p-4 rounded-lg border transition-all text-left ${scanMode === 'QUICK' ? 'bg-space-800 border-neon-500' : 'bg-space-950/30 border-space-500/20 hover:border-space-500/50 hover:bg-space-800/50'}`}
                >
                  <div className={`p-2 rounded ${scanMode === 'QUICK' ? 'bg-neon-500/20 text-neon-400' : 'bg-space-800 text-gray-400'}`}>
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon></svg>
                  </div>
                  <div className="flex-1">
                    <div className="flex items-center justify-between">
                      <div className={`font-tactical tracking-wider ${scanMode === 'QUICK' ? 'text-white' : 'text-gray-300'}`}>QUICK SWEEP</div>
                      <span className="text-[9px] font-mono text-gray-600 bg-space-950/50 px-1.5 py-0.5 rounded">9 PORTS</span>
                    </div>
                    <div className="text-xs font-mono text-gray-500 mt-1">Scans top 9 common ports (FTP, SSH, Telnet, HTTP, HTTPS, SMB, NetBIOS, RDP, HTTP-Alt).</div>
                  </div>
                </button>

                {/*
                  Port counts are stated to the operator and end up in the
                  report as the scope of the sweep, so they have to match
                  TARGET_PORTS and the DEEP block in engine/scanner/lan.py.
                  They drifted once already: seventeen ports were added for
                  extended VA coverage and this card still said 30 TCP.
                */}
                <button
                  onClick={() => onScanMode('DEEP')}
                  className={`w-full flex items-center gap-4 p-4 rounded-lg border transition-all text-left ${scanMode === 'DEEP' ? 'bg-space-800 border-risk-high' : 'bg-space-950/30 border-space-500/20 hover:border-space-500/50 hover:bg-space-800/50'}`}
                >
                  <div className={`p-2 rounded ${scanMode === 'DEEP' ? 'bg-risk-high/20 text-risk-high' : 'bg-space-800 text-gray-400'}`}>
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><circle cx="12" cy="12" r="6"></circle><circle cx="12" cy="12" r="2"></circle></svg>
                  </div>
                  <div className="flex-1">
                    <div className="flex items-center justify-between">
                      <div className={`font-tactical tracking-wider ${scanMode === 'DEEP' ? 'text-white' : 'text-gray-300'}`}>DEEP SCAN</div>
                      <span className="text-[9px] font-mono text-gray-600 bg-space-950/50 px-1.5 py-0.5 rounded">43 PORTS</span>
                    </div>
                    <div className="text-xs font-mono text-gray-500 mt-1">36 TCP + 7 UDP ports. Includes databases, APIs, AD/Kerberos and SSL analysis. SNMP is read with six common community strings (public, private …), which a monitored device may log as failed authentications. Default-credential check is optional, below.</div>
                  </div>
                </button>

                <button
                  onClick={() => onScanMode('STEALTH')}
                  className={`w-full flex items-center gap-4 p-4 rounded-lg border transition-all text-left ${scanMode === 'STEALTH' ? 'bg-space-800 border-gray-400' : 'bg-space-950/30 border-space-500/20 hover:border-space-500/50 hover:bg-space-800/50'}`}
                >
                  <div className={`p-2 rounded ${scanMode === 'STEALTH' ? 'bg-gray-700 text-gray-300' : 'bg-space-800 text-gray-400'}`}>
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M2 12h3l3 -9l5 18l3 -9h5"></path></svg>
                  </div>
                  <div className="flex-1">
                    <div className="flex items-center justify-between">
                      <div className={`font-tactical tracking-wider ${scanMode === 'STEALTH' ? 'text-white' : 'text-gray-300'}`}>STEALTH MODE</div>
                      <span className="text-[9px] font-mono text-gray-600 bg-space-950/50 px-1.5 py-0.5 rounded">9 PORTS</span>
                    </div>
                    <div className="text-xs font-mono text-gray-500 mt-1">Ports shuffled and probed one at a time, with randomized gaps between ports and hosts. Quieter and far less bursty than a normal sweep — but a full-subnet scan is still a pattern an IDS correlates, so read this as lower-noise, not invisible.</div>
                    {scanMode === 'STEALTH' && (
                      <div className="mt-2 space-y-1.5">
                        <div className="flex items-start gap-1.5 text-[10px] font-mono text-amber-400/80 bg-amber-500/5 border border-amber-500/15 rounded px-2 py-1.5">
                          <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                          <span>10× slower than Quick Sweep. Ports are probed one at a time with random gaps, so it tests whether your IDS/IPS notices a slow, spread-out sweep.</span>
                        </div>
                        <div className="flex items-start gap-1.5 text-[10px] font-mono text-gray-500 bg-space-950/50 border border-space-500/15 rounded px-2 py-1.5">
                          <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
                          <span>May find fewer hosts than QUICK/DEEP. Use it to check your own monitoring; compare what your IDS logged against this run.</span>
                        </div>
                      </div>
                    )}
                  </div>
                </button>
              </div>

              {scanMode === 'DEEP' && (
                <label className="mt-4 flex items-start gap-3 p-3 rounded-lg bg-space-950/40 border border-space-500/15 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={checkDefaultCreds}
                    onChange={e => onCheckDefaultCreds(e.target.checked)}
                    className="mt-0.5 accent-amber-500"
                    data-testid="default-creds-toggle"
                  />
                  <span>
                    <span className="block text-[11px] font-tactical tracking-wider text-gray-200">CHECK DEFAULT CREDENTIALS</span>
                    <span className="block text-[10px] font-mono text-gray-500 mt-0.5 leading-relaxed">
                      Tries a short list of factory logins (admin/admin, root/root …) on SSH, FTP and
                      HTTP Basic auth. These are real login attempts: they appear in device logs and
                      can trip a lockout policy. Off by default.
                    </span>
                  </span>
                </label>
              )}

              {/* Estimated Time Indicator */}
              <div className="mt-4 p-3 rounded-lg bg-space-950/40 border border-space-500/15 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
                  <span className="text-[10px] font-mono text-gray-500">ESTIMATED TIME {subnets.length > 1 ? `(${subnets.length} SUBNETS)` : ''}</span>
                </div>
                <span className={`text-[10px] font-tactical tracking-wider ${scanMode === 'QUICK' ? 'text-neon-400' : scanMode === 'DEEP' ? 'text-risk-high' : 'text-gray-400'}`}>
                  {scanMode === 'QUICK'
                    ? subnets.length > 2 ? '~1 — 2 MIN' : '~30 SEC — 1 MIN'
                    : scanMode === 'DEEP'
                      ? subnets.length > 2 ? '~5 — 10 MIN' : '~3 — 5 MIN'
                      : subnets.length > 2 ? '~10 — 30 MIN' : '~5 — 15 MIN'
                  }
                </span>
              </div>
            </div>

            <div className="p-4 bg-space-950/80 border-t border-space-500/20 flex justify-end gap-3">
              <button
                onClick={onClose}
                className="px-4 py-2 text-xs font-tactical text-gray-400 hover:text-white transition-colors"
              >
                CANCEL
              </button>
              <button
                onClick={onStart}
                className="px-6 py-2 bg-neon-600 hover:bg-neon-500 text-white text-xs font-tactical tracking-wider rounded transition-colors"
              >
                START SWEEP
              </button>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
