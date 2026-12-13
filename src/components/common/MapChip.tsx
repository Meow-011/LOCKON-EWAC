/**
 * A status chip in a survey map's top-left column: a dot, a word or two, and the
 * full text one click away.
 *
 * Two notes on the maps were full-width panels -- the live map's route advice,
 * a sentence across the top of the map for as long as the vehicle was parked,
 * and the report map's POSITIONS note, a yellow block over the north-west of the
 * survey. Both said something worth saying once and then sat on the data. As
 * chips they keep their colour and their count on the map, so a glance or a
 * screenshot still carries the warning, and the sentence is in the tooltip and
 * behind the chip.
 *
 * Not hover-only: the chip is a button, it toggles on click and on Enter or
 * Space like any button, and it says whether it is open with `aria-expanded`.
 */
import { useId, useState, type ReactNode } from 'react';

/** The chip's colour, by how much it asks of the reader. */
export type ChipTone = 'warn' | 'muted';

const TONES: Record<ChipTone, { dot: string; label: string; border: string }> = {
  warn: { dot: 'bg-signal-fair', label: 'text-signal-fair', border: 'border-signal-fair/50' },
  muted: { dot: 'bg-gray-500', label: 'text-gray-300', border: 'border-space-500/40' },
};

export function MapChip({ testId, label, summary, tone, title, after, children, defaultOpen = false }: {
  testId: string;
  /** The chip's word: STATIONARY, POSITIONS. */
  label: string;
  /** The counts after it, already joined; omitted when empty. */
  summary?: string | null;
  tone: ChipTone;
  /** The whole statement, for the tooltip. */
  title: string;
  /** Controls that stay beside the chip, open or not. */
  after?: ReactNode;
  /** The text the chip opens onto. */
  children: ReactNode;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const bodyId = useId();
  const t = TONES[tone];
  return (
    <div data-testid={testId} className={`self-start max-w-full rounded border ${t.border} bg-space-950/85 backdrop-blur-sm pointer-events-auto`}>
      <div className="flex items-center gap-2 pr-1">
        <button
          type="button"
          onClick={() => setOpen(o => !o)}
          aria-expanded={open}
          aria-controls={bodyId}
          title={title}
          className="min-w-0 flex items-center gap-1.5 px-2 py-1 text-left"
        >
          <span aria-hidden="true" className={`shrink-0 w-1.5 h-1.5 rounded-full ${t.dot}`} />
          <span className={`shrink-0 text-[10px] font-tactical tracking-widest ${t.label}`}>{label}</span>
          {summary && <span className="min-w-0 truncate text-[10px] font-mono text-gray-300">{summary}</span>}
          <svg aria-hidden="true" viewBox="0 0 24 24" className={`shrink-0 w-2.5 h-2.5 text-gray-500 transition-transform ${open ? 'rotate-180' : ''}`} fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round">
            <path d="m6 9 6 6 6-6" />
          </svg>
        </button>
        {after}
      </div>
      {open && (
        <div id={bodyId} data-testid={`${testId}-body`} className="max-w-[420px] px-2.5 pb-2 pt-1.5 border-t border-space-500/30 text-[10px] font-mono leading-snug text-gray-300 space-y-1">
          {children}
        </div>
      )}
    </div>
  );
}
