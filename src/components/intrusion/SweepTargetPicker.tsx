/**
 * Which networks a sweep covers, in the Sweep Configurator: this machine's
 * subnets as the engine listed them, each with its adapter, and ranges typed in
 * by hand. See `sweepTargets.ts` for what is ticked to begin with and why.
 */
import { useState, type ReactNode } from 'react';

import type { SharedRangeAdapter, SweepTarget } from '../../types/engine';
import { readTypedRange } from './sweepTargets';

function Row({ cidr, checked, onToggle, children, onRemove }: {
  cidr: string;
  checked: boolean;
  onToggle: () => void;
  children?: ReactNode;
  onRemove?: () => void;
}) {
  return (
    <div className={`flex items-start gap-2.5 px-2.5 py-2 rounded border ${checked ? 'bg-space-800/70 border-neon-500/40' : 'bg-space-950/30 border-space-500/15'}`}>
      <input
        type="checkbox"
        checked={checked}
        onChange={onToggle}
        aria-label={`Sweep ${cidr}`}
        className="mt-0.5 accent-neon-500 cursor-pointer"
      />
      <div className="flex-1 min-w-0">
        <div className="font-mono text-xs text-white">{cidr}</div>
        {children}
      </div>
      {onRemove && (
        <button
          type="button"
          onClick={onRemove}
          aria-label={`Remove ${cidr}`}
          className="shrink-0 w-5 h-5 rounded text-gray-500 hover:text-white hover:bg-space-700 flex items-center justify-center"
        >
          <svg width="10" height="10" viewBox="0 0 12 12" stroke="currentColor" strokeWidth="1.6"><path d="M2 2l8 8M10 2l-8 8" /></svg>
        </button>
      )}
    </div>
  );
}

function Tag({ tone, children }: { tone: 'neon' | 'amber' | 'gray'; children: ReactNode }) {
  const cls = tone === 'neon'
    ? 'text-neon-300 border-neon-500/40'
    : tone === 'amber' ? 'text-amber-300 border-amber-500/40' : 'text-gray-400 border-space-500/40';
  return <span className={`text-[9px] font-mono tracking-wider border rounded px-1 py-px ${cls}`}>{children}</span>;
}

/*
  A second adapter on the same range. It used to vanish from the list. Windows
  sends every probe to the range out of one adapter, so there is one sweep and
  this says which adapter it goes through. When the other adapter is on a
  different network that only shares the range, that network is not swept, and
  disconnecting the adapter the sweep goes through is how to reach it.
*/
function SharedRange({ target, other }: { target: SweepTarget; other: SharedRangeAdapter }) {
  const via = target.adapter ?? target.address;
  const name = `${other.adapter ?? 'Another adapter'} (${other.address}${other.ssid ? `, "${other.ssid}"` : ''})`;
  if (other.other_network) {
    return (
      <div className="text-[10px] font-mono text-amber-300/80 mt-0.5 leading-snug">
        {name} is on a different network that uses the same range. Windows sends this sweep
        through {via} only, so that network is not swept: to audit it, disconnect {via} and sweep again.
      </div>
    );
  }
  return (
    <div className="text-[10px] font-mono text-gray-500 mt-0.5 leading-snug">
      Also reached through {name}. Swept once, through {via}.
    </div>
  );
}

export function SweepTargetPicker({
  targets, targetsError, typedRanges, selected, onToggle, onAddRange, onRemoveRange, onAutoDetect,
}: {
  /** Null until the engine has answered. */
  targets: SweepTarget[] | null;
  targetsError: string | null;
  typedRanges: string[];
  selected: string[];
  onToggle: (cidr: string) => void;
  onAddRange: (cidr: string) => void;
  onRemoveRange: (cidr: string) => void;
  /** Read this machine's networks again and tick the one in use. */
  onAutoDetect: () => void;
}) {
  const reading = targets === null && !targetsError;
  const [draft, setDraft] = useState('');
  const [draftError, setDraftError] = useState<string | null>(null);
  const known = targets ?? [];
  const typed = typedRanges.filter(c => !known.some(t => t.cidr === c));

  const add = () => {
    const read = readTypedRange(draft);
    if ('error' in read) {
      setDraftError(read.error);
      return;
    }
    setDraftError(null);
    setDraft('');
    onAddRange(read.cidr);
  };

  return (
    <div data-testid="sweep-targets" className="space-y-1.5">
      {reading && (
        <div className="text-[11px] font-mono text-gray-500 py-1">Reading this machine's networks…</div>
      )}
      {targetsError && (
        <div className="text-[11px] font-mono text-amber-300/90 py-1">{targetsError} Type a range below to sweep it.</div>
      )}
      {targets !== null && !targetsError && known.length === 0 && (
        <div className="text-[11px] font-mono text-gray-500 py-1">
          No adapter on this machine has an IPv4 address. Type a range below to sweep it.
        </div>
      )}

      {known.map(t => (
        <Row key={t.cidr} cidr={t.cidr} checked={selected.includes(t.cidr)} onToggle={() => onToggle(t.cidr)}>
          <div className="flex flex-wrap items-center gap-1.5 mt-0.5">
            {t.primary && <Tag tone="neon">IN USE</Tag>}
            {t.virtual && <Tag tone="amber">VIRTUAL</Tag>}
            <span className="text-[10px] font-mono text-gray-500 truncate">{t.adapter ?? 'adapter not named'}</span>
          </div>
          {t.virtual && (
            <div className="text-[10px] font-mono text-amber-300/70 mt-0.5 leading-snug">
              This machine's own VM or VPN network, not the one being audited.
            </div>
          )}
          {t.narrowed_from && (
            <div className="text-[10px] font-mono text-gray-500 mt-0.5 leading-snug">
              The adapter is on {t.narrowed_from}; a sweep covers the 1,024 addresses around this machine.
            </div>
          )}
          {(t.also_on ?? []).map(o => (
            <SharedRange key={o.address} target={t} other={o} />
          ))}
        </Row>
      ))}

      {typed.map(cidr => (
        <Row key={cidr} cidr={cidr} checked={selected.includes(cidr)} onToggle={() => onToggle(cidr)} onRemove={() => onRemoveRange(cidr)}>
          <div className="flex items-center gap-1.5 mt-0.5">
            <Tag tone="gray">TYPED</Tag>
            <span className="text-[10px] font-mono text-gray-500">every address probed directly when it is not on this machine's segment</span>
          </div>
        </Row>
      ))}

      <form
        className="flex gap-1.5 pt-1"
        onSubmit={e => { e.preventDefault(); add(); }}
      >
        <input
          type="text"
          value={draft}
          onChange={e => { setDraft(e.target.value); setDraftError(null); }}
          placeholder="Add a range, e.g. 10.20.30.0/24"
          aria-label="Add a range to sweep"
          className="flex-1 min-w-0 bg-space-950/60 border border-space-500/30 rounded px-2 py-1 text-xs font-mono text-white placeholder:text-gray-600 focus:outline-none focus:border-neon-500/60"
        />
        <button
          type="submit"
          className="shrink-0 px-2.5 py-1 text-[10px] font-tactical tracking-wider text-gray-300 border border-space-500/40 rounded hover:text-white hover:border-neon-500/50"
        >
          ADD
        </button>
        <button
          type="button"
          onClick={onAutoDetect}
          disabled={reading}
          title="Read this machine's networks again and tick the one in use"
          className="shrink-0 px-2.5 py-1 text-[10px] font-tactical tracking-wider text-neon-300 border border-neon-500/40 rounded hover:text-white hover:border-neon-500/70 disabled:opacity-40 disabled:cursor-not-allowed"
        >
          AUTO DETECT
        </button>
      </form>
      {draftError && <div role="alert" className="text-[10px] font-mono text-amber-300">{draftError}</div>}
    </div>
  );
}
