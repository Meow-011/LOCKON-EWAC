/**
 * Choosing what and how to sweep: the networks (`SweepTargetPicker`), QUICK,
 * DEEP or STEALTH, and DEEP's optional credential check. The choices are on the
 * left; the right explains the selected mode.
 *
 * The panel is held inside the page: header and buttons stay put and each column
 * scrolls on its own. It used to grow with its text and was centred, so with DEEP
 * or STEALTH selected on a short window its title and START SWEEP went off both
 * edges.
 */
import { motion, AnimatePresence } from 'framer-motion';
import type { ReactNode } from 'react';
import {
  CRED_HTTP_PORTS, DEFAULT_CRED_PAIRS, DISCOVERY, MODE_DETAIL,
  estimatedTime, portCount, tcpPorts, udpPorts, type Port,
} from './sweepModes';
import { SweepTargetPicker } from './SweepTargetPicker';
import type { SweepTarget } from '../../types/engine';

export type ScanMode = 'QUICK' | 'DEEP' | 'STEALTH';

const MODES: ScanMode[] = ['QUICK', 'DEEP', 'STEALTH'];

/** Selected border, icon well and time colour per mode. */
const ACCENT: Record<ScanMode, { border: string; icon: string; text: string }> = {
  QUICK: { border: 'border-neon-500', icon: 'bg-neon-500/20 text-neon-400', text: 'text-neon-400' },
  DEEP: { border: 'border-risk-high', icon: 'bg-risk-high/20 text-risk-high', text: 'text-risk-high' },
  STEALTH: { border: 'border-gray-400', icon: 'bg-gray-700 text-gray-300', text: 'text-gray-300' },
};

const ICON: Record<ScanMode, ReactNode> = {
  QUICK: <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon>,
  DEEP: <><circle cx="12" cy="12" r="10"></circle><circle cx="12" cy="12" r="6"></circle><circle cx="12" cy="12" r="2"></circle></>,
  STEALTH: <path d="M2 12h3l3 -9l5 18l3 -9h5"></path>,
};

function Label({ children }: { children: ReactNode }) {
  return <div className="text-[10px] font-mono text-gray-500 mb-2 uppercase tracking-wider">{children}</div>;
}

function PortChips({ ports, protocol }: { ports: readonly Port[]; protocol: 'TCP' | 'UDP' }) {
  return (
    <div className="flex flex-wrap gap-1" data-testid={`ports-${protocol}`}>
      {ports.map(([port, name]) => (
        <span key={port} className="text-[10px] font-mono text-gray-300 bg-space-950/60 border border-space-500/20 rounded px-1.5 py-0.5">
          <span className="text-gray-500">{port}</span> {name}
        </span>
      ))}
    </div>
  );
}

function Bullets({ items }: { items: string[] }) {
  return (
    <ul className="space-y-1.5">
      {items.map(item => (
        <li key={item} className="flex gap-2 text-xs font-mono text-gray-400 leading-relaxed">
          <span className="text-gray-600 shrink-0">›</span><span>{item}</span>
        </li>
      ))}
    </ul>
  );
}

function ModeExplanation({ mode, checkDefaultCreds }: { mode: ScanMode; checkDefaultCreds: boolean }) {
  const detail = MODE_DETAIL[mode];
  const tcp = tcpPorts(mode);
  const udp = udpPorts(mode);
  return (
    <div data-testid="mode-explanation" className="space-y-5">
      <div className="flex items-center justify-between gap-3">
        <h4 className="font-tactical tracking-wider text-white">{detail.title}</h4>
        <span className={`text-[10px] font-mono ${ACCENT[mode].text}`}>
          {udp.length ? `${tcp.length} TCP + ${udp.length} UDP` : `${tcp.length} TCP`}
        </span>
      </div>

      <div>
        <Label>Ports probed</Label>
        <PortChips ports={tcp} protocol="TCP" />
        {udp.length > 0 && (
          <div className="mt-2"><PortChips ports={udp} protocol="UDP" /></div>
        )}
      </div>

      <div>
        <Label>How it runs</Label>
        <Bullets items={detail.how} />
      </div>

      <div>
        <Label>What the hosts see</Label>
        <Bullets items={detail.seen} />
        {mode === 'DEEP' && checkDefaultCreds && (
          <div className="mt-2 text-[11px] font-mono text-amber-400/90 bg-amber-500/5 border border-amber-500/15 rounded px-2 py-1.5 leading-relaxed">
            Credentials are on: {DEFAULT_CRED_PAIRS} factory logins on SSH (22), FTP (21) and HTTP Basic
            auth ({CRED_HTTP_PORTS.join(', ')}), each only after a random login is refused first.
          </div>
        )}
      </div>

      {detail.cautions && (
        <div className="space-y-1.5">
          {detail.cautions.map(c => (
            <div key={c} className="flex items-start gap-1.5 text-[11px] font-mono text-amber-400/80 bg-amber-500/5 border border-amber-500/15 rounded px-2 py-1.5">
              <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
              <span>{c}</span>
            </div>
          ))}
        </div>
      )}

      <div>
        <Label>When to use it</Label>
        <p className="text-xs font-mono text-gray-400 leading-relaxed">{detail.use}</p>
      </div>

      <p className="text-[10px] font-mono text-gray-600 leading-relaxed border-t border-space-500/15 pt-3">
        {DISCOVERY}
      </p>
    </div>
  );
}

export function SweepConfigModal({
  open, targets, targetsError, typedRanges, selected, onToggleTarget, onAddRange, onRemoveRange, onAutoDetect,
  scanMode, onScanMode, checkDefaultCreds, onCheckDefaultCreds, onClose, onStart,
}: {
  open: boolean;
  /** This machine's subnets as the engine listed them; null until it has answered. */
  targets: SweepTarget[] | null;
  targetsError: string | null;
  /** Ranges typed in by hand (and a RE-SCAN's subnet when it is not local). */
  typedRanges: string[];
  /** What the sweep will cover, in list order: the first is swept as primary. */
  selected: string[];
  onToggleTarget: (cidr: string) => void;
  onAddRange: (cidr: string) => void;
  onRemoveRange: (cidr: string) => void;
  onAutoDetect: () => void;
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
            role="dialog"
            aria-label="Sweep configurator"
            className="bg-space-900 border border-neon-500/30 rounded-xl shadow-2xl max-w-4xl w-full max-h-full flex flex-col overflow-hidden"
          >
            <div className="shrink-0 bg-space-950/50 px-6 py-4 border-b border-space-500/20 flex justify-between items-center">
              <div className="flex items-center gap-3">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-neon-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="3"></circle>
                  <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
                </svg>
                <h3 className="text-white font-tactical tracking-wider">SWEEP CONFIGURATOR</h3>
              </div>
              <button onClick={onClose} aria-label="Close" className="text-gray-500 hover:text-white transition-colors">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
              </button>
            </div>

            {/* Two columns from md up, each scrolling on its own; one column below. */}
            <div className="flex-1 min-h-0 overflow-y-auto md:overflow-hidden md:grid md:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
              <div className="p-5 md:overflow-y-auto md:border-r border-space-500/20">
                <div className="mb-4">
                  <Label>Networks to sweep</Label>
                  <SweepTargetPicker
                    targets={targets}
                    targetsError={targetsError}
                    typedRanges={typedRanges}
                    selected={selected}
                    onToggle={onToggleTarget}
                    onAddRange={onAddRange}
                    onRemoveRange={onRemoveRange}
                    onAutoDetect={onAutoDetect}
                  />
                </div>

                <Label>Sweep mode</Label>
                <div className="space-y-2">
                  {MODES.map(mode => {
                    const selected = scanMode === mode;
                    return (
                      <button
                        key={mode}
                        onClick={() => onScanMode(mode)}
                        aria-pressed={selected}
                        className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg border transition-all text-left ${selected ? `bg-space-800 ${ACCENT[mode].border}` : 'bg-space-950/30 border-space-500/20 hover:border-space-500/50 hover:bg-space-800/50'}`}
                      >
                        <div className={`p-2 rounded shrink-0 ${selected ? ACCENT[mode].icon : 'bg-space-800 text-gray-400'}`}>
                          <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">{ICON[mode]}</svg>
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center justify-between gap-2">
                            <div className={`font-tactical tracking-wider ${selected ? 'text-white' : 'text-gray-300'}`}>{MODE_DETAIL[mode].title}</div>
                            <span className="text-[9px] font-mono text-gray-500 bg-space-950/50 px-1.5 py-0.5 rounded shrink-0">{portCount(mode)} PORTS</span>
                          </div>
                          <div className="text-[11px] font-mono text-gray-500 mt-0.5 truncate">{MODE_DETAIL[mode].tagline}</div>
                        </div>
                      </button>
                    );
                  })}
                </div>

                {/* The warning stays beside the box it is about, not only in the
                    explanation: ticking it makes real login attempts. */}
                {scanMode === 'DEEP' && (
                  <label className="mt-3 flex items-start gap-3 p-3 rounded-lg bg-space-950/40 border border-space-500/15 cursor-pointer">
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
                        Tries {DEFAULT_CRED_PAIRS} factory logins (admin/admin, root/root …) on SSH, FTP
                        and HTTP Basic auth. These are real login attempts: they appear in device logs
                        and can trip a lockout policy.
                      </span>
                    </span>
                  </label>
                )}

              </div>

              <div className="p-5 md:overflow-y-auto bg-space-950/20 border-t md:border-t-0 border-space-500/20">
                <ModeExplanation mode={scanMode} checkDefaultCreds={checkDefaultCreds} />
              </div>
            </div>

            <div className="shrink-0 p-4 bg-space-950/80 border-t border-space-500/20 flex items-center justify-end gap-3">
              {/* In the button row, which is always in view, so the left column
                  stays short enough to show the credential box on a small window. */}
              <div className="mr-auto flex items-center gap-2 pl-1">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
                {selected.length === 0 ? (
                  <span className="text-[10px] font-mono text-amber-300/90">Tick at least one network to sweep.</span>
                ) : (
                  <>
                    <span className="text-[10px] font-mono text-gray-500">ESTIMATED TIME {selected.length > 1 ? `(${selected.length} SUBNETS)` : ''}</span>
                    {/* Mono, not the tactical face: Rajdhani draws "~" as a dash. */}
                    <span data-testid="estimated-time" className={`text-[11px] font-mono ${ACCENT[scanMode].text}`}>
                      {estimatedTime(scanMode, selected.length)}
                    </span>
                  </>
                )}
              </div>
              <button
                onClick={onClose}
                className="px-4 py-2 text-xs font-tactical text-gray-400 hover:text-white transition-colors"
              >
                CANCEL
              </button>
              <button
                onClick={onStart}
                disabled={selected.length === 0}
                className="px-6 py-2 bg-neon-600 hover:bg-neon-500 disabled:bg-space-700 disabled:text-gray-500 disabled:cursor-not-allowed text-white text-xs font-tactical tracking-wider rounded transition-colors"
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
