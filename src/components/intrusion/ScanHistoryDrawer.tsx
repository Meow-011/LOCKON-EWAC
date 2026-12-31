/**
 * SCAN HISTORY: every recorded sweep, what each found, and a way to run it again.
 *
 * Always mounted, with the animation inside, so the filter typed into it is
 * still there the next time it is opened, as it always was.
 */
import { useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { ConfirmModal } from '../common/ConfirmModal';
import { useEscapeToClose } from '../common/useEscapeToClose';
import { SweepComparison } from './SweepComparison';
import { getSessionHosts, deleteSession, deleteAllSessions, type ScanSession } from '../../lib/intrusionDB';
import type { ScanMode } from './SweepConfigModal';
import { showDbTime } from '../../lib/time';
import { visibleText } from '../../lib/html';
import { sessionSubnets, sweepEnd } from '../../lib/sweepCompare';

/**
 * How a sweep ended. It read COMPLETE for every sweep with an end time, and a
 * stopped one has that too.
 */
function EndLabel({ session }: { session: ScanSession }) {
  if (!session.completed_at) return null;
  const end = sweepEnd(session);
  const [text, tone, why] = !end
    ? ['ENDED', 'text-gray-500', 'Recorded before v2.1.5, the first version to record that a sweep was stopped, and no saved archive of it tells: it may not have finished.']
    : end.stopped
      ? ['STOPPED', 'text-risk-high', 'Stopped before it finished: the nodes listed are what it had reached.']
      : end.unfinished.length
        ? ['STOPPED', 'text-risk-high', `The sweep of ${end.unfinished.join(', ')} stopped early: the nodes listed there are what it had reached.`]
        : ['COMPLETE', 'text-green-500/70', undefined];
  return <span data-testid="sweep-end" title={why} className={`text-[10px] font-tactical ${tone}`}>{text}</span>;
}

export function ScanHistoryDrawer({ open, sessions, onSessions, onClose, onNewSweep, onRescan }: {
  open: boolean;
  sessions: ScanSession[];
  onSessions: (sessions: ScanSession[]) => void;
  onClose: () => void;
  /** From the empty state: close this and open the sweep configurator. */
  onNewSweep: () => void;
  /** RE-SCAN: close this and open the configurator on that sweep's subnets and mode. */
  onRescan: (subnets: string[], mode: ScanMode) => void;
}) {
  const [historySearch, setHistorySearch] = useState('');
  const [selectedSession, setSelectedSession] = useState<any>(null);
  /** Null while they are read. */
  const [sessionHosts, setSessionHosts] = useState<any[] | null>(null);
  const [hostsError, setHostsError] = useState<string | null>(null);
  const [showPurgeConfirm, setShowPurgeConfirm] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<ScanSession | null>(null);
  /** The session whose hosts are being loaded; see `toggleSession`. */
  const openingSessionRef = useRef<string | null>(null);

  const close = () => { onClose(); setSelectedSession(null); };
  useEscapeToClose(open, close);

  /** Up to two sessions to compare; a third pick replaces the older pick. */
  const [compare, setCompare] = useState<string[]>([]);
  const toggleCompare = (id: string) => setCompare(c =>
    c.includes(id) ? c.filter(x => x !== id) : [...c, id].slice(-2));
  // A deleted session leaves the comparison with it.
  const comparing = compare
    .map(id => sessions.find(s => s.id === id))
    .filter((s): s is ScanSession => !!s);

  const toggleSession = async (session: ScanSession) => {
    if (selectedSession?.id === session.id) {
      setSelectedSession(null);
      return;
    }
    await openSession(session);
  };

  const openSession = async (session: ScanSession) => {
    setSelectedSession(session);
    setSessionHosts(null);
    setHostsError(null);
    openingSessionRef.current = session.id;
    try {
      const hosts = await getSessionHosts(session.id);
      // A slower answer for a session clicked earlier must not land under this
      // one's header.
      if (openingSessionRef.current === session.id) setSessionHosts(hosts);
    } catch (e) {
      console.error(e);
      if (openingSessionRef.current === session.id) setHostsError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <>
    <AnimatePresence>
      {open && (
        <>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={close}
            className="fixed inset-0 z-[100] bg-space-950/60 backdrop-blur-sm"
          />
          <motion.div
            initial={{ x: '-100%' }}
            animate={{ x: 0 }}
            exit={{ x: '-100%' }}
            transition={{ type: 'spring', damping: 25, stiffness: 200 }}
            className="fixed top-0 left-0 bottom-0 w-full max-w-md bg-space-900 border-r border-space-500/30 z-[110] shadow-[20px_0_50px_rgba(0,0,0,0.5)] flex flex-col"
          >
            <div className="p-6 border-b border-space-500/20 bg-space-950/50 flex flex-col gap-4">
              <div className="flex justify-between items-start">
                <div>
                  <div className="text-[10px] font-mono text-neon-500 mb-1">INTELLIGENCE ARCHIVE</div>
                  <h2 className="text-xl font-mono font-bold text-white tracking-wider flex items-center gap-2">
                    SCAN HISTORY
                    {sessions.length > 0 && (
                      <button
                        onClick={() => setShowPurgeConfirm(true)}
                        className="text-[9px] font-tactical px-1.5 py-0.5 rounded border border-risk-critical/30 text-risk-critical hover:bg-risk-critical/10 transition-colors ml-2"
                      >
                        PURGE
                      </button>
                    )}
                  </h2>
                  <p className="text-xs font-tactical text-gray-500 mt-1">{sessions.length} sessions recorded</p>
                </div>
                <button onClick={close} className="p-2 text-gray-500 hover:text-white bg-space-800 border border-space-500/20 hover:border-space-500/50 rounded transition-colors">
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
                </button>
              </div>

              {sessions.length > 0 && (
                <div className="relative">
                  {sessions.length > 1 && compare.length < 2 && (
                    <p className="text-[10px] font-mono text-gray-500 mb-2">
                      {compare.length === 0
                        ? 'COMPARE on two sweeps shows what changed between them.'
                        : 'Pick one more sweep to compare with.'}
                    </p>
                  )}
                  <input
                    type="text"
                    value={historySearch}
                    onChange={(e) => setHistorySearch(e.target.value)}
                    placeholder="Filter by subnet, SSID, or mode..." 
                    className="w-full bg-space-900/50 border border-space-500/20 rounded pl-8 pr-3 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-neon-500/50 placeholder:text-gray-600"
                  />
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-gray-500 absolute left-2.5 top-1/2 -translate-y-1/2" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
                </div>
              )}
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-2 [&::-webkit-scrollbar]:w-1.5 [&::-webkit-scrollbar-track]:bg-transparent [&::-webkit-scrollbar-thumb]:bg-space-600 [&::-webkit-scrollbar-thumb]:rounded-full">
              {comparing.length === 2 && (
                <SweepComparison a={comparing[0]} b={comparing[1]} onClear={() => setCompare([])} />
              )}
              {sessions.length === 0 ? (
                <div className="flex flex-col items-center justify-center h-full text-center p-6 opacity-50 hover:opacity-100 transition-opacity">
                  <img src="/illustrations/cat-archive-empty.svg" alt="Archive Empty" className="w-24 h-24 mb-4 opacity-80" />
                  <div className="text-gray-400 font-mono text-sm mb-2 uppercase tracking-widest">Archive Empty</div>
                  <div className="text-gray-500 font-mono text-[10px] mb-6 max-w-[200px] leading-relaxed">
                    No intrusion data available. Initiate a new network sweep to begin intelligence gathering.
                  </div>
                  <button
                    onClick={onNewSweep}
                    className="px-4 py-2 bg-neon-500/10 text-neon-400 border border-neon-500/30 hover:bg-neon-500/20 rounded text-xs font-tactical tracking-widest transition-colors"
                  >
                    INITIATE SWEEP
                  </button>
                </div>
              ) : sessions
                  .filter(s => `${s.subnet} ${s.subnets ?? ''}`.toLowerCase().includes(historySearch.toLowerCase()) || s.scan_mode.toLowerCase().includes(historySearch.toLowerCase()))
                  .map(session => (
                <div key={session.id} className="flex flex-col gap-1">
                  <div
                    className={`w-full text-left p-4 rounded-lg border transition-all ${session.host_count === 0 ? 'opacity-50 grayscale' : ''} ${selectedSession?.id === session.id
                      ? 'bg-space-800 border-neon-500/50'
                      : 'bg-space-950/30 border-space-500/20 hover:border-space-500/50 hover:bg-space-800/50'
                      }`}
                  >
                    <div className="flex justify-between items-start mb-2 gap-3">
                      <button
                        type="button"
                        onClick={() => toggleSession(session)}
                        aria-expanded={selectedSession?.id === session.id}
                        aria-controls={selectedSession?.id === session.id ? `session-hosts-${session.id}` : undefined}
                        aria-label={`${sessionSubnets(session).map(n => n.cidr + (n.ssid ? ` [${visibleText(n.ssid)}]` : '')).join(', ')}: hosts found by the sweep of ${showDbTime(session.started_at)}`}
                        className="flex-1 text-left pr-2 rounded focus:outline-none focus-visible:ring-1 focus-visible:ring-neon-400"
                      >
                        {/* Every subnet the sweep covered, each with its own SSID. */}
                        {sessionSubnets(session).map(n => (
                          <span key={n.cidr} className="block text-xs font-mono text-neon-400 break-all">
                            {n.cidr}{n.ssid ? ` [${visibleText(n.ssid)}]` : ''}
                          </span>
                        ))}
                      </button>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="text-[10px] font-tactical text-gray-500 px-2 py-0.5 rounded bg-space-800 border border-space-500/20">
                          {session.scan_mode}
                        </span>
                        <button
                          onClick={(e) => { e.stopPropagation(); toggleCompare(session.id); }}
                          aria-pressed={compare.includes(session.id)}
                          aria-label={`Compare session ${session.subnet}`}
                          className={`text-[9px] font-tactical px-1.5 py-0.5 rounded border transition-colors ${compare.includes(session.id)
                            ? 'border-neon-500/60 text-neon-400 bg-neon-500/10'
                            : 'border-space-500/30 text-gray-500 hover:text-gray-300'}`}
                        >
                          COMPARE
                        </button>
                        <button
                          onClick={(e) => {
                            // Asks first. This deleted on one click, and a failure
                            // was an unhandled rejection nobody saw.
                            e.stopPropagation();
                            setConfirmDelete(session);
                          }}
                          className="text-gray-500 hover:text-risk-high transition-colors p-1"
                          title="Delete Session"
                          aria-label={`Delete session ${session.subnet}`}
                        >
                          <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 6h18"></path><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
                        </button>
                      </div>
                    </div>
                    <div className="flex justify-between items-end">
                      <div className="cursor-pointer" onClick={() => toggleSession(session)}>
                        <div className="text-sm font-mono text-white">{session.host_count} nodes</div>
                        <div className="text-[10px] font-mono text-gray-600 mt-1">
                          {/* SQLite's UTC stamp, in local time; `new Date()` read it as local. */}
                          {showDbTime(session.started_at)}
                        </div>
                      </div>
                      <div className="flex flex-col items-end gap-1">
                        <EndLabel session={session} />
                        <button 
                          onClick={(e) => {
                            e.stopPropagation();
                            // All of them: it re-swept the first subnet alone.
                            onRescan(sessionSubnets(session).map(n => n.cidr), session.scan_mode as ScanMode);
                          }}
                          className="text-[9px] font-tactical tracking-wider flex items-center gap-1.5 text-neon-400 border border-neon-500/30 px-2 py-1 rounded hover:bg-neon-500/10 transition-colors mt-1"
                        >
                          <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"></path><path d="M3 3v5h5"></path></svg>
                          RE-SCAN
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* Inline Expanded session detail (Accordion) */}
                  <AnimatePresence>
                    {selectedSession?.id === session.id && (
                      <motion.div
                        id={`session-hosts-${session.id}`}
                        initial={{ height: 0, opacity: 0 }}
                        animate={{ height: 'auto', opacity: 1 }}
                        exit={{ height: 0, opacity: 0 }}
                        className="overflow-hidden"
                      >
                        <div className="mt-1 p-3 rounded bg-space-950/50 border border-space-500/10 border-l-2 border-l-neon-500/50 shadow-inner">
                          <div className="text-[9px] font-mono text-gray-500 mb-2 uppercase tracking-wider flex items-center gap-2">
                            <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>
                            Discovered Nodes
                          </div>
                          <div className="space-y-1.5">
                            {hostsError ? (
                              <div role="alert" className="text-[10px] font-mono text-risk-critical">
                                Could not read this sweep's hosts: {hostsError}
                                <button type="button" onClick={() => openSession(session)} className="ml-2 underline text-neon-400 hover:text-neon-300">TRY AGAIN</button>
                              </div>
                            ) : !sessionHosts ? (
                              <div className="text-[10px] font-mono text-gray-500">Reading the hosts…</div>
                            ) : sessionHosts.length === 0 && (
                              <div className="text-[10px] font-mono text-gray-500">No host was recorded for this sweep.</div>
                            )}
                            {sessionHosts?.map(host => (
                              <div key={host.id} className="p-2 rounded bg-space-900/50 border border-space-500/5">
                                <div className="flex justify-between items-center mb-0.5">
                                  <span className="text-xs font-mono text-white">
                                    {host.ip}
                                    {host.is_self === 1 && (
                                      <span data-testid="history-self" title="The computer that ran this sweep. Not assessed." className="ml-2 text-[8px] font-tactical tracking-wider px-1 py-0.5 rounded bg-amber-500/15 text-amber-400 border border-amber-500/30">THIS MACHINE</span>
                                    )}
                                  </span>
                                  {host.os && <span className="text-[9px] font-tactical text-gray-400">{host.os}</span>}
                                </div>
                                {host.hostname && <div className="text-[10px] font-mono text-gray-500 truncate">{host.hostname}</div>}
                                {host.mac && <div className="text-[9px] font-mono text-gray-600 mt-1">{host.mac.toUpperCase()} — {host.vendor || 'Unknown'}</div>}
                                {host.ports.length > 0 && (
                                  <div className="flex flex-wrap gap-1 mt-1.5">
                                    {host.ports.map((p: any, i: number) => (
                                      <span key={`${p.port}-${i}`} className="text-[9px] font-mono px-1 py-0.5 rounded bg-space-800 border border-space-500/20 text-gray-400">
                                        {p.port} {p.service}
                                      </span>
                                    ))}
                                  </div>
                                )}
                              </div>
                            ))}
                          </div>
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              ))}
            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>

    <ConfirmModal
      isOpen={showPurgeConfirm}
      title="PURGE SCAN HISTORY"
      message="Are you sure you want to delete ALL scan history? This action cannot be undone."
      confirmLabel="PURGE ALL"
      variant="danger"
      onConfirm={async () => {
        await deleteAllSessions();
        onSessions([]);
        setSelectedSession(null);
      }}
      onCancel={() => setShowPurgeConfirm(false)}
    />

    <ConfirmModal
      isOpen={confirmDelete !== null}
      title="DELETE SESSION"
      message={confirmDelete
        ? `Delete the sweep of ${confirmDelete.subnet} (${confirmDelete.host_count} nodes), with its hosts, ports and findings? This cannot be undone.`
        : ''}
      confirmLabel="DELETE"
      variant="danger"
      onConfirm={async () => {
        if (!confirmDelete) return;
        const id = confirmDelete.id;
        await deleteSession(id);
        // Taken off the list here: reading the list again could fail, and the
        // dialog then said a delete that had worked had failed.
        onSessions(sessions.filter(s => s.id !== id));
        if (selectedSession?.id === id) setSelectedSession(null);
      }}
      onCancel={() => setConfirmDelete(null)}
    />
    </>
  );
}
