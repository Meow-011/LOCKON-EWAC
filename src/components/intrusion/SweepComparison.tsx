/**
 * Two recorded sweeps side by side: what appeared, what went, which ports
 * opened and closed. Older on the left of the arrow whichever was picked first.
 *
 * SCAN HISTORY could open one sweep at a time. Re-testing a network after a fix
 * meant reading two host lists by eye.
 */
import { useEffect, useState } from 'react';
import { getSessionHosts, type ScanSession } from '../../lib/intrusionDB';
import { compareSweeps, type SweepDiff } from '../../lib/sweepCompare';
import { parseDbTime, showDbTime } from '../../lib/time';

function List({ title, tone, items }: { title: string; tone: string; items: string[] }) {
  if (items.length === 0) return null;
  return (
    <div>
      <div className={`text-[9px] font-tactical tracking-wider mb-1 ${tone}`}>{title} ({items.length})</div>
      <div className="flex flex-wrap gap-1">
        {items.map(t => (
          <span key={t} className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-space-800 border border-space-500/30 text-gray-300">{t}</span>
        ))}
      </div>
    </div>
  );
}

export function SweepComparison({ a, b, onClear }: { a: ScanSession; b: ScanSession; onClear: () => void }) {
  const t = (s: ScanSession) => parseDbTime(s.started_at)?.getTime() ?? 0;
  const [before, after] = t(a) <= t(b) ? [a, b] : [b, a];
  const [diff, setDiff] = useState<SweepDiff | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setDiff(null);
    setError(null);
    Promise.all([getSessionHosts(before.id), getSessionHosts(after.id)])
      .then(([h0, h1]) => {
        if (!live) return;
        setDiff(compareSweeps({ ...before, hosts: h0 }, { ...after, hosts: h1 }));
      })
      .catch(e => { if (live) setError(e instanceof Error ? e.message : String(e)); });
    return () => { live = false; };
  }, [before.id, after.id]);

  const none = diff && !diff.added.length && !diff.gone.length && !diff.unseen.length && !diff.opened.length && !diff.closed.length;
  return (
    <div data-testid="sweep-comparison" className="p-3 rounded-lg border border-neon-500/40 bg-space-950/60 space-y-2">
      <div className="flex items-start justify-between gap-2">
        <div className="text-[10px] font-mono text-gray-400 leading-relaxed">
          <span className="text-[9px] font-tactical text-neon-400 tracking-wider mr-1">COMPARING</span>
          {showDbTime(before.started_at)} ({before.scan_mode}) → {showDbTime(after.started_at)} ({after.scan_mode})
        </div>
        <button onClick={onClear} className="text-[9px] font-tactical text-gray-500 hover:text-white shrink-0">CLEAR</button>
      </div>
      {error && <div className="text-[10px] font-mono text-risk-critical">Could not read the sweeps: {error}</div>}
      {!diff && !error && <div className="text-[10px] font-mono text-gray-500">Reading both sweeps…</div>}
      {diff && (
        <>
          {diff.caveats.map(c => (
            <div key={c} className="text-[10px] font-mono text-risk-high leading-relaxed">{c}</div>
          ))}
          {none && <div className="text-[10px] font-mono text-gray-400">No host or port differs between these two sweeps.</div>}
          {/* A sweep of more than one subnet is compared subnet by subnet. */}
          {diff.subnets && diff.subnets.length > 1 && (
            <div data-testid="compare-subnets" className="text-[10px] font-mono text-gray-400 space-y-0.5">
              {diff.subnets.map(n => (
                <div key={n.cidr}>
                  <span className="text-neon-400">{n.cidr}</span>
                  {': '}
                  {n.added + n.gone + n.unseen + n.opened + n.closed === 0
                    ? 'no change'
                    : [n.added && `${n.added} new`, n.gone && `${n.gone} gone`,
                       n.unseen && `${n.unseen} not seen`,
                       n.opened && `${n.opened} port${n.opened > 1 ? 's' : ''} opened`,
                       n.closed && `${n.closed} port${n.closed > 1 ? 's' : ''} closed`].filter(Boolean).join(', ')}
                </div>
              ))}
            </div>
          )}
          <List title="NEW HOSTS" tone="text-neon-400" items={diff.added.map(h => h.ip)} />
          <List title="GONE" tone="text-gray-400" items={diff.gone.map(h => h.ip)} />
          <List title="NOT SEEN, PERHAPS NOT REACHED" tone="text-gray-500" items={diff.unseen.map(h => h.ip)} />
          <List title="PORTS OPENED" tone="text-risk-high" items={diff.opened.map(p => `${p.ip} :${p.port} ${p.service}`)} />
          <List title="PORTS CLOSED" tone="text-green-400" items={diff.closed.map(p => `${p.ip} :${p.port} ${p.service}`)} />
        </>
      )}
    </div>
  );
}
