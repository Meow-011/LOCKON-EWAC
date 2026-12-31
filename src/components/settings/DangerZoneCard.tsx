/** Deleting every collected record, after the footprint is shown and a phrase is typed. */
import { useState } from 'react';
import { motion } from 'framer-motion';
import { useMissionStore } from '../../stores/missionStore';
import { useIntrusionStore } from '../../stores/intrusionStore';
import { useAuditResultsStore } from '../../stores/auditResultsStore';
import { usePassiveSigintStore } from '../../stores/passiveSigintStore';
import { useReportStore, forgetArchiveData } from '../../stores/reportStore';
import { engineIPC } from '../../lib/ipc';
import { getDataFootprint, purgeCollectedData, rewritePending, type PurgeResult } from '../../lib/database';
import { errText } from './format';
import { withFullStop } from '../../lib/sentence';
import { workAtRisk } from '../../lib/workGuard';
import { BACKUP_FILES } from '../../lib/databaseBackup';
import { clearWebCache, WEB_CACHE_FOLDER } from '../../lib/webCache';

/** Typed verbatim before collected data is deleted. */
const PURGE_PHRASE = 'PURGE';

export function DangerZoneCard() {
  const [purgeStage, setPurgeStage] = useState<'IDLE' | 'REVIEW' | 'RUNNING' | 'DONE'>('IDLE');
  const [footprint, setFootprint] = useState<PurgeResult[] | null>(null);
  const [purgeConfirmText, setPurgeConfirmText] = useState('');
  const [purgeResult, setPurgeResult] = useState<PurgeResult[] | null>(null);
  const [purgeError, setPurgeError] = useState<string | null>(null);
  /** The file rewrite an earlier delete or purge asked for has not been done yet. */
  const [rewriteWaiting, setRewriteWaiting] = useState(false);
  /** The map tile cache: null untried, '' emptied, otherwise why it was not. */
  const [cacheError, setCacheError] = useState<string | null>(null);
  /*
    Not while anything is collecting. A purge mid-survey deleted the mission
    the engine was still recording into: the store dropped it, every later
    sighting was skipped, and the top bar offered START SCAN over a running
    engine. Subscribed here so the button follows the work as it starts and ends.
  */
  useMissionStore(s => s.activeMission);
  useIntrusionStore(s => s.isActive);
  usePassiveSigintStore(s => s.isActive);
  const busy = workAtRisk();
  const busyText = busy.length
    ? `Stop or end the ${busy.join(' and ')} first: a purge would delete what it is recording.`
    : null;

  const openPurgeReview = async () => {
    setPurgeError(null);
    setPurgeResult(null);
    setCacheError(null);
    setPurgeConfirmText('');
    setFootprint(null);
    setRewriteWaiting(false);
    setPurgeStage('REVIEW');
    try {
      setFootprint(await getDataFootprint());
      setRewriteWaiting(await rewritePending());
    } catch (err) {
      setPurgeError(`Could not read the current data footprint: ${errText(err)}`);
    }
  };

  const cancelPurge = () => {
    setPurgeStage('IDLE');
    setFootprint(null);
    setPurgeConfirmText('');
    setPurgeError(null);
  };

  const executePurge = async () => {
    if (purgeConfirmText.trim().toUpperCase() !== PURGE_PHRASE) return;
    if (workAtRisk().length > 0) return;
    setPurgeStage('RUNNING');
    setPurgeError(null);
    try {
      const deleted = await purgeCollectedData();
      setPurgeResult(deleted);
      // The engine keeps its own in-memory dicts; clearing the tables alone
      // would leave the live view populated from RAM.
      try {
        await engineIPC.send('purge_data');
      } catch (err) {
        setPurgeError(`Database rows were deleted, but the engine's in-memory state was not cleared (${errText(err)}). Restart the engine to be sure.`);
      }
      /*
        Every in-memory copy of what was just deleted, not only the survey.

        The archive list is read from SQLite once at start-up, so after a purge
        the Reports page went on listing every archive and would export a PDF of
        data the operator had just deleted. The LAN audit and its inspection
        results live in sessionStorage and outlived the purge the same way.
      */
      useMissionStore.getState().reset();
      useIntrusionStore.getState().reset();
      useAuditResultsStore.getState().clear();
      usePassiveSigintStore.getState().reset();
      useReportStore.setState({ reports: [], loadError: null });
      forgetArchiveData();
      /*
        And their copies in sessionStorage. A reset rewrites the stored state
        rather than removing it, and the LAN audit's reset kept the SSID, so
        the name of the audited network outlived the purge in the browser's
        storage. Preferences (adapter, map style, vehicle) are not collected
        data and are left alone.
      */
      useIntrusionStore.persist.clearStorage();
      useAuditResultsStore.persist.clearStorage();
      /*
        And the map tiles WebView2 cached, which show the streets around every
        area viewed online: the survey sites, with the database gone. Only the
        HTTP cache; the settings in local storage stay. A failure does not undo
        the rest, and the result says where the cache is.
      */
      try {
        await clearWebCache();
        setCacheError('');
      } catch (err) {
        setCacheError(errText(err));
      }
      setPurgeStage('DONE');
    } catch (err) {
      setPurgeError(`Purge failed: ${withFullStop(errText(err))} Nothing is guaranteed to have been deleted — re-check the footprint.`);
      setPurgeStage('REVIEW');
    } finally {
      setPurgeConfirmText('');
    }
  };

  const footprintTotal = footprint?.reduce((sum, r) => sum + r.rowsAffected, 0) ?? 0;
  /*
    Rows, and the file rewrite apart from them.

    `purgeCollectedData` reports the VACUUM as one more entry, with -1 when it
    did not complete. Summed with the rest it took one off the deleted count,
    and filtered out with the zeros it was never shown: a purge whose rows were
    still readable in the file said only "PURGE COMPLETE".
  */
  const deletedRows = purgeResult?.filter(r => r.rowsAffected > 0) ?? [];
  const purgedTotal = deletedRows.reduce((sum, r) => sum + r.rowsAffected, 0);
  const rewriteFailures = purgeResult?.filter(r => r.rowsAffected < 0) ?? [];
  const rewriteNotes = purgeResult?.filter(r => r.table.startsWith('VACUUM') && r.rowsAffected === 0) ?? [];
  const rewriteFailed = rewriteFailures.length > 0;

  return (
    <>
      {/* Danger Zone */}
      <div className="glass-card p-6 border border-risk-critical/30 bg-risk-critical/5">
        <h3 className="text-xs font-semibold text-risk-critical text-tactical tracking-wider mb-2 uppercase flex items-center gap-2">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-risk-critical" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" /><line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" /></svg>
            Danger Zone
          </h3>
        <p className="text-xs text-gray-400 font-mono mb-4">Destructive actions cannot be reversed. Proceed with extreme caution.</p>

        <div className="p-4 bg-space-950/50 rounded border border-risk-critical/20">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-sm font-medium text-white">Purge Collected Data</div>
              <div className="text-[10px] text-gray-500 font-mono mt-0.5">
                Deletes every row of collected intelligence from the local database, clears the engine's in-memory state,
                and empties the cache of map tiles fetched for the areas viewed.
              </div>
            </div>

            {purgeStage === 'IDLE' && (
              <button
                onClick={openPurgeReview}
                disabled={busy.length > 0}
                title={busyText ?? undefined}
                className="px-4 py-2 rounded text-xs font-tactical uppercase transition-all bg-space-800 border border-risk-critical/30 text-risk-critical hover:bg-risk-critical/20 disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:bg-space-800"
              >
                REVIEW & PURGE
              </button>
            )}
          </div>

          {busyText && purgeStage !== 'DONE' && (
            <div data-testid="purge-busy" className="mt-3 text-[11px] font-mono text-risk-high">{busyText}</div>
          )}

          {/* What is NOT purgeable — stated up front, not discovered afterwards */}
          <div className="mt-4 flex items-start gap-2 rounded border border-space-500/20 bg-space-900/60 p-3">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 mt-0.5 shrink-0 text-neon-500/70" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></svg>
            <p className="text-[10px] text-gray-400 font-mono leading-relaxed">
              <span className="text-gray-200 font-tactical tracking-wider mr-1">KEPT ON PURPOSE:</span>
              engagement records left by v1 (its scope, targets and audit log) are never touched by this button. v2 no longer
              writes them, but they may be the only record of what past work was authorized to do, and they hold no secrets.
            </p>
          </div>

          {/* Step 1 — real footprint */}
          {(purgeStage === 'REVIEW' || purgeStage === 'RUNNING') && (
            <motion.div initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} className="mt-4 rounded border border-risk-critical/40 bg-space-900/80 p-4">
              <div className="text-[10px] font-tactical tracking-widest text-risk-critical mb-3">STEP 1 — WHAT WILL BE DELETED</div>

              {!footprint ? (
                <div className="text-[11px] font-mono text-gray-500">Counting rows...</div>
              ) : footprintTotal === 0 ? (
                <div className="text-[11px] font-mono text-gray-400">
                  All purgeable tables are already empty. There is nothing to delete.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-[10px] font-mono">
                    <thead>
                      <tr className="text-gray-500 border-b border-space-500/20">
                        <th className="text-left py-1.5 pr-3">TABLE</th>
                        <th className="text-right py-1.5">ROWS</th>
                      </tr>
                    </thead>
                    <tbody>
                      {footprint.filter(r => r.rowsAffected > 0).map(r => (
                        <tr key={r.table} className="border-b border-space-500/10">
                          <td className="py-1.5 pr-3 text-gray-300">{r.table}</td>
                          <td className="py-1.5 text-right text-risk-critical font-bold">{r.rowsAffected.toLocaleString()}</td>
                        </tr>
                      ))}
                      <tr>
                        <td className="py-2 pr-3 text-gray-200 font-tactical tracking-wider">TOTAL</td>
                        <td className="py-2 text-right text-white font-bold">{footprintTotal.toLocaleString()}</td>
                      </tr>
                    </tbody>
                  </table>
                  <div className="text-[10px] font-mono text-gray-600 mt-1">
                    {footprint.filter(r => r.rowsAffected === 0).length} further purgeable table(s) are already empty.
                  </div>
                </div>
              )}

              {rewriteWaiting && (
                <div data-testid="rewrite-waiting" className="mt-3 text-[11px] font-mono text-risk-high">
                  Rows deleted earlier can still be read from ewac.db with a hex viewer: the rewrite of the file that
                  overwrites them has not finished. The app does it the next time it opens, and tries again at each start
                  until it succeeds.
                </div>
              )}

              {/* Step 2 — explicit confirmation */}
              <div className="mt-4 pt-4 border-t border-space-500/20">
                <div className="text-[10px] font-tactical tracking-widest text-risk-critical mb-2">STEP 2 — CONFIRM</div>
                <p className="text-[11px] font-mono text-gray-300 mb-2">
                  Type <span className="text-risk-critical font-bold">{PURGE_PHRASE}</span> to delete the {footprintTotal.toLocaleString()} row(s) above. This cannot be undone.
                  {' '}Copies of the database in your Downloads folder ({BACKUP_FILES}) are not deleted by this: delete those yourself.
                </p>
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={purgeConfirmText}
                    onChange={(e) => setPurgeConfirmText(e.target.value)}
                    placeholder={PURGE_PHRASE}
                    disabled={purgeStage === 'RUNNING'}
                    className={`flex-1 bg-space-900 border text-white rounded px-3 py-2 text-xs font-mono placeholder-gray-600 focus:outline-none ${purgeConfirmText.trim().toUpperCase() === PURGE_PHRASE ? 'border-risk-critical' : 'border-space-500/30'}`}
                  />
                  <button
                    onClick={executePurge}
                    disabled={purgeStage === 'RUNNING' || purgeConfirmText.trim().toUpperCase() !== PURGE_PHRASE || footprintTotal === 0 || busy.length > 0}
                    className={`px-4 py-2 rounded text-xs font-tactical uppercase tracking-widest transition-all ${purgeStage === 'RUNNING'
                      ? 'bg-space-800 border border-space-500/30 text-gray-400 cursor-wait'
                      : purgeConfirmText.trim().toUpperCase() === PURGE_PHRASE && footprintTotal > 0 && busy.length === 0
                        ? 'bg-risk-critical text-white'
                        : 'bg-space-800 border border-space-500/20 text-gray-600 cursor-not-allowed'}`}
                  >
                    {purgeStage === 'RUNNING' ? 'PURGING...' : 'EXECUTE PURGE'}
                  </button>
                  <button
                    onClick={cancelPurge}
                    disabled={purgeStage === 'RUNNING'}
                    className="px-4 py-2 rounded text-xs font-tactical uppercase tracking-widest text-gray-400 border border-space-500/30 hover:bg-space-800 hover:text-white transition-colors disabled:opacity-40"
                  >
                    CANCEL
                  </button>
                </div>
              </div>
            </motion.div>
          )}

          {/* Step 3 — what was actually removed */}
          {purgeStage === 'DONE' && purgeResult && (
            <motion.div initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} className={`mt-4 rounded border p-4 ${rewriteFailed ? 'border-risk-critical/50 bg-risk-critical/5' : 'border-signal-strong/40 bg-signal-strong/5'}`}>
              <div className="flex items-center justify-between mb-3">
                <div className={`text-[10px] font-tactical tracking-widest ${rewriteFailed ? 'text-risk-critical' : 'text-signal-strong'}`}>
                  {rewriteFailed ? 'PURGE INCOMPLETE' : 'PURGE COMPLETE'} — {purgedTotal.toLocaleString()} ROW(S) DELETED
                </div>
                <button onClick={cancelPurge} className="text-[9px] font-tactical text-gray-500 hover:text-gray-300">CLOSE</button>
              </div>
              {purgedTotal === 0 ? (
                <div className="text-[11px] font-mono text-gray-400">The database reported no rows removed. Nothing was there to delete.</div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {deletedRows.map(r => (
                    <span key={r.table} className="px-2 py-1 rounded border border-space-500/20 bg-space-900 text-[10px] font-mono text-gray-300">
                      {r.table} <strong className="text-signal-strong">−{r.rowsAffected.toLocaleString()}</strong>
                    </span>
                  ))}
                </div>
              )}
              {rewriteFailed ? (
                <div className="mt-3 rounded border border-risk-critical/50 bg-risk-critical/10 p-3 text-[11px] font-mono text-risk-critical space-y-1">
                  {rewriteFailures.map(r => <div key={r.table}>{r.table}</div>)}
                  <div className="text-gray-300">
                    The rows are gone from every table, but the file was not fully rewritten, so they can still be read from
                    ewac.db with a hex viewer. Close the app and open it again: it finishes the rewrite as it opens, and tries
                    again at each start until it succeeds. REVIEW &amp; PURGE says so while the rewrite is still waiting.
                  </div>
                </div>
              ) : rewriteNotes.map(r => (
                <div key={r.table} className="text-[10px] font-mono text-gray-500 mt-3">{r.table}</div>
              ))}
              {cacheError === '' ? (
                <div data-testid="purge-cache" className="text-[10px] font-mono text-gray-500 mt-3">
                  The map tile cache was emptied: it held the streets of every area viewed online. Settings are kept.
                </div>
              ) : cacheError !== null && (
                <div data-testid="purge-cache" className="mt-3 rounded border border-risk-high/50 bg-risk-high/10 p-3 text-[11px] font-mono text-risk-high">
                  The map tile cache could not be emptied ({cacheError}). It holds the streets of every area viewed online, in{' '}
                  <span className="break-all">{WEB_CACHE_FOLDER}</span>: close the app and delete that folder yourself.
                </div>
              )}
              <div className="text-[10px] font-mono text-gray-500 mt-3">
                Counts are what the database reported deleting, not an assumption. The engine's in-memory state and the live mission
                view were reset as well. Copies of the database in your Downloads folder ({BACKUP_FILES}) were not
                deleted: delete those yourself before passing this machine on.
              </div>
            </motion.div>
          )}

          {purgeError && (
            <div className="mt-4 rounded border border-risk-critical/50 bg-risk-critical/10 p-3 text-[11px] font-mono text-risk-critical">{purgeError}</div>
          )}
        </div>
      </div>
    </>
  );
}
