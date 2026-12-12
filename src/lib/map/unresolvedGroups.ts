/**
 * Unlocated access points, grouped by the spot they were heard from.
 *
 * A survey taken without moving cannot place anything: every estimate collapses
 * onto the receiver, so N access points become N identical marks. Stacking them
 * is unreadable and still implies N distinct positions; dropping them silently
 * is worse, because an empty map reads as "nothing was there". Grouping says the
 * true thing -- this many radios were heard from here, and none of them could
 * be located.
 *
 * Grouped on a ~30 m grid rather than to a single centroid: an operator who
 * stops twice has two stationary clusters hundreds of metres apart, and one
 * averaged marker would sit between them, where nothing was ever measured.
 *
 * Shared by the live map and the report's map. The report's stacked every one
 * of them on the receiver for as long as the live one had grouped them.
 */
import { coordinatePair } from '../numbers';

export interface UnresolvedGroup {
  lat: number;
  lon: number;
  n: number;
  /** How many of them the rule set flags high risk. */
  risk: number;
  aps: { bssid: string; ssid?: string | null; isHighRisk: boolean }[];
}

const CELL_DEG = 30 / 111320;

export function groupUnresolved(
  aps: Iterable<any>,
  isHighRisk: (ap: any) => boolean,
  keep: (ap: any, highRisk: boolean) => boolean = () => true,
): UnresolvedGroup[] {
  const groups = new Map<string, UnresolvedGroup>();
  for (const ap of aps) {
    if (ap?.location_resolved !== false) continue;
    const pair = coordinatePair(ap.latitude, ap.longitude);
    if (!pair) continue;
    const high = isHighRisk(ap);
    if (!keep(ap, high)) continue;
    const key = `${Math.round(pair.lat / CELL_DEG)}:${Math.round(pair.lon / CELL_DEG)}`;
    const entry = { bssid: ap.bssid, ssid: ap.ssid, isHighRisk: high };
    const g = groups.get(key);
    if (g) {
      g.lat += pair.lat; g.lon += pair.lon; g.n += 1; g.risk += high ? 1 : 0; g.aps.push(entry);
    } else {
      groups.set(key, { lat: pair.lat, lon: pair.lon, n: 1, risk: high ? 1 : 0, aps: [entry] });
    }
  }
  // Sums until here; the marker goes at the mean of where they were heard.
  return [...groups.values()].map(g => ({ ...g, lat: g.lat / g.n, lon: g.lon / g.n }));
}

/**
 * A group marker while one access point is focused: faded like the dots when
 * the focused one is not among its members, outlined in white when it is, and
 * with 'none' exactly as it was drawn. An outline rather than a shadow, which
 * `check:glow` keeps out of the application.
 */
export function groupFocusStyle(el: HTMLElement, state: 'none' | 'member' | 'other', fade: number): void {
  el.style.opacity = state === 'other' ? String(fade) : '';
  el.style.outline = state === 'member' ? '2px solid #f8fafc' : '';
  el.style.outlineOffset = state === 'member' ? '2px' : '';
}

/** Which of those a group is, given its members (upper-cased) and the focus. */
export function groupFocusState(bssids: readonly string[], focus: string | null): 'none' | 'member' | 'other' {
  if (focus === null) return 'none';
  return bssids.includes(focus.toUpperCase()) ? 'member' : 'other';
}

/** The counted, dashed circle both maps draw for a group. */
export function unresolvedGroupElement(g: UnresolvedGroup): HTMLDivElement {
  const el = document.createElement('div');
  el.dataset.testid = 'unresolved-group';
  el.className = 'flex items-center justify-center rounded-full border-2 border-dashed '
    + 'text-[10px] font-tactical pointer-events-auto cursor-help '
    + (g.risk > 0 ? 'border-risk-critical text-risk-critical' : 'border-gray-400 text-gray-300');
  // Sized by count so a dense stop reads as dense, with a ceiling so one busy
  // location cannot swallow the view.
  const size = Math.min(64, 28 + Math.round(Math.sqrt(g.n) * 5));
  el.style.width = `${size}px`;
  el.style.height = `${size}px`;
  el.style.background = 'rgba(2,6,23,0.55)';
  el.textContent = String(g.n);
  el.title =
    `${g.n} access point(s) heard from here, none of them located.\n`
    + `${g.risk} flagged high risk.\n\n`
    + 'The receiver did not move far enough for any estimator to run, so '
    + 'there is no position to draw for them - only the fact that they '
    + 'were audible from this spot. Drive or walk past them to resolve.';
  return el;
}
