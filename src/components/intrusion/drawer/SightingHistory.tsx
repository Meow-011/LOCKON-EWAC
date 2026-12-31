/**
 * Every time this MAC has been recorded, and the addresses it has held.
 *
 * The query behind this existed but nothing ever called it, so "have we seen
 * this device before?" — the first question about an unexpected host — was
 * unanswerable.
 */
import { useEffect, useState } from 'react';
import { getDeviceHistory, getDeviceAddressChanges, type DeviceHistoryEntry } from '../../../lib/intrusionDB';
import { showDbTime } from '../../../lib/time';

export function SightingHistory({ mac }: { mac: string }) {
  const [deviceHistory, setDeviceHistory] = useState<DeviceHistoryEntry[]>([]);
  const [addressChanges, setAddressChanges] = useState<{ ip: string; first: string; last: string; sightings: number }[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  /** Why the history could not be read: "first time recorded" would then be a guess. */
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setHistoryLoading(true);
    setError(null);
    Promise.all([getDeviceHistory(mac), getDeviceAddressChanges(mac)])
      .then(([history, changes]) => {
        if (cancelled) return;
        setDeviceHistory(history);
        setAddressChanges(changes);
      })
      .catch(err => {
        if (cancelled) return;
        console.error('[DB] device history error:', err);
        setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => { if (!cancelled) setHistoryLoading(false); });
    // Guards against a stale response landing after the operator picked another host.
    return () => { cancelled = true; };
  }, [mac, attempt]);

  return (
    <div>
      <h3 className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider flex items-center justify-between">
        <span>Sighting History</span>
        {!error && (
          <span className="text-gray-600 border border-gray-600/30 px-1.5 py-0.5 rounded text-[8px]">
            {deviceHistory.length} RECORD{deviceHistory.length === 1 ? '' : 'S'}
          </span>
        )}
      </h3>
      {historyLoading ? (
        <div className="text-xs font-mono text-gray-600">Loading history…</div>
      ) : error ? (
        <div role="alert" className="text-xs font-mono text-risk-critical">
          Could not read the sighting history: {error}
          <button type="button" onClick={() => setAttempt(n => n + 1)} className="ml-2 underline text-neon-400 hover:text-neon-300">TRY AGAIN</button>
        </div>
      ) : deviceHistory.length === 0 ? (
        <div className="text-xs font-mono text-gray-600">
          First time this MAC has been recorded. Nothing to compare against yet.
        </div>
      ) : (
        <div className="space-y-2">
          {addressChanges.length > 1 && (
            <div className="text-[10px] font-tactical text-risk-high bg-risk-high/10 border border-risk-high/30 rounded px-2 py-1.5">
              This MAC has held {addressChanges.length} different IP addresses
              ({addressChanges.map(a => a.ip).join(', ')}) — the device is roaming or
              being re-addressed.
            </div>
          )}
          <div className="max-h-40 overflow-y-auto space-y-1">
            {deviceHistory.slice(0, 20).map((h, i) => (
              <div key={`${h.session_id}-${i}`} className="flex items-center justify-between text-[10px] font-mono bg-space-900 border border-space-500/20 rounded px-2 py-1">
                <span className="text-gray-300">{h.ip}</span>
                <span className="text-gray-600 truncate max-w-[120px]">{h.subnet || '—'}</span>
                {/* SQLite's UTC stamp, shown in local time; `new Date()` read it as local. */}
                <span className="text-gray-500">{showDbTime(h.discovered_at)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
