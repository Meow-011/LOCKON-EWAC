/**
 * UNCERTAINTY RING: ON HOVER | ALL | OFF, on both survey maps.
 *
 * The report's map had this control and the live map drew every ring all the
 * time, so a parked survey of forty-six access points was forty-six dashed
 * circles over the street the operator was trying to read, and a line along the
 * bottom counting the ones it had left out. One control now, one set of
 * meanings, defaulting to the ring of the access point under the cursor or in
 * focus.
 *
 * Kept in each map's own state, for the session of that view: a way of reading
 * the map, not a preference, so it is not saved and has no Settings entry.
 *
 * `caveat` is what the overlay is not showing, and is printed here, small, only
 * in ALL -- the one mode in which a count of missing rings is the useful
 * sentence. In HOVER the access point in question says it for itself, in the
 * focus chip and the popup.
 */

export type RingMode = 'HOVER' | 'ALL' | 'OFF';

/**
 * Which rings a map draws: none, all of them, or one access point's.
 *
 * Focus wins over ALL and HOVER, as it did on both maps before: a focused access
 * point is the one being read. OFF wins over focus, because it is the operator's
 * own choice and the radius is in the popup either way. `{ bssid: null }` is
 * HOVER with nothing under the cursor, which draws nothing.
 */
export type RingsDrawn = 'none' | 'all' | { bssid: string | null };

export function ringsDrawn(mode: RingMode, focused: string | null, hovered: string | null): RingsDrawn {
  if (mode === 'OFF') return 'none';
  if (focused) return { bssid: focused };
  if (mode === 'ALL') return 'all';
  return { bssid: hovered };
}

const MODES: { mode: RingMode; label: string; title: string }[] = [
  { mode: 'HOVER', label: 'ON HOVER', title: 'Draw the radius only for the access point under the cursor or in focus' },
  { mode: 'ALL', label: 'ALL', title: 'Draw every radius at once: unreadable where access points are dense' },
  { mode: 'OFF', label: 'OFF', title: 'Hide the rings. The radius is still stated in the popup and the report.' },
];

export function UncertaintyRingControl({ mode, onChange, caveat = null }: {
  mode: RingMode;
  onChange: (mode: RingMode) => void;
  /** What ALL leaves undrawn, or null when it draws everything. */
  caveat?: string | null;
}) {
  return (
    <div data-testid="ring-control" className="flex flex-col items-end gap-1.5 pointer-events-auto">
      <div className="text-[10px] font-tactical text-gray-400 mb-1 mr-1 tracking-widest drop-shadow-md">UNCERTAINTY RING</div>
      <div role="group" aria-label="Uncertainty ring" className="flex bg-space-900/90 backdrop-blur-sm border border-space-500/30 rounded-lg p-1 shadow-lg w-max">
        {MODES.map(m => (
          <button
            key={m.mode}
            type="button"
            data-testid={`ring-mode-${m.mode}`}
            onClick={() => onChange(m.mode)}
            aria-pressed={mode === m.mode}
            title={m.mode === 'ALL' && caveat ? `${m.title}. Not drawn: ${caveat}.` : m.title}
            className={`px-3 py-1.5 text-[10px] font-tactical rounded transition-colors ${mode === m.mode ? 'bg-space-700 text-white shadow-sm' : 'text-gray-400 hover:text-gray-200'}`}
          >
            {m.label}
          </button>
        ))}
      </div>
      {/* Attached to the control that caused it, and only while it applies. */}
      {mode === 'ALL' && caveat && (
        <div data-testid="ring-caveat" className="max-w-[240px] text-right text-[9px] font-mono leading-snug text-gray-500">
          Not drawn: {caveat}
        </div>
      )}
    </div>
  );
}
