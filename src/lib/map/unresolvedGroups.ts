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
import { visibleText } from '../html';
import { isHighRiskSeverity, type ApMark } from '../apMarks';
import { SEVERITY_ORDER, type Severity } from '../riskEngine';
import { isHeardApart, isMovingWithRig } from '../position';
import { spreadOffsets, spreadRadius } from './spread';

export interface UnresolvedGroup {
  lat: number;
  lon: number;
  n: number;
  /** How many of them the rule set flags high risk. */
  risk: number;
  /**
   * How many of them move with the rig or were heard too far apart
   * (`isMovingWithRig` covers both): unplaced for a different reason, which
   * driving past them does not fix, so every count built from these groups
   * states them apart.
   */
  moving: number;
  /**
   * Of those, how many were heard at places too far apart for one fixed
   * transmitter (`isHeardApart`): no position either, said differently.
   */
  apart: number;
  /** The worst severity among them, INFO when none raised a finding: the circle's colour. */
  worst: Severity;
  aps: { bssid: string; ssid?: string | null; isHighRisk: boolean; severity: Severity }[];
}

/*
  A group's colour, by the worst severity among its members.

  Still a dashed circle whatever its members are: it stands for several radios,
  not one, so it takes none of their shapes. Only the colour follows the marks'
  palette, so a group holding a CRITICAL radio reads as urgent as that radio's
  own mark would. Every class written out, for Tailwind's scanner.
*/
export const GROUP_SEVERITY_CLASSES: Record<Severity, string> = {
  CRITICAL: 'border-risk-critical text-risk-critical',
  HIGH: 'border-risk-high text-risk-high',
  MEDIUM: 'border-risk-medium text-risk-medium',
  LOW: 'border-risk-low text-risk-low',
  INFO: 'border-gray-400 text-gray-300',
};

/** One member drawn on its own when the group is spread: filled with its own severity. */
export const SPREAD_DOT_CLASSES: Record<Severity, string> = {
  CRITICAL: 'border-risk-critical bg-risk-critical/40',
  HIGH: 'border-risk-high bg-risk-high/40',
  MEDIUM: 'border-risk-medium bg-risk-medium/40',
  LOW: 'border-risk-low bg-risk-low/40',
  INFO: 'border-gray-300 bg-space-700/80',
};

const CELL_DEG = 30 / 111320;

/**
 * `markOf` is the same mark the plotted access points get (`apMark`), so a
 * group's colour and a dot's cannot disagree about which radios matter.
 */
export function groupUnresolved(
  aps: Iterable<any>,
  markOf: (ap: any) => ApMark,
  keep: (ap: any, highRisk: boolean) => boolean = () => true,
): UnresolvedGroup[] {
  const groups = new Map<string, UnresolvedGroup>();
  for (const ap of aps) {
    if (ap?.location_resolved !== false) continue;
    const pair = coordinatePair(ap.latitude, ap.longitude);
    if (!pair) continue;
    const { severity } = markOf(ap);
    const high = isHighRiskSeverity(severity);
    if (!keep(ap, high)) continue;
    const key = `${Math.round(pair.lat / CELL_DEG)}:${Math.round(pair.lon / CELL_DEG)}`;
    const entry = { bssid: ap.bssid, ssid: ap.ssid, isHighRisk: high, severity };
    const moving = isMovingWithRig(ap) ? 1 : 0;
    const apart = isHeardApart(ap) ? 1 : 0;
    const g = groups.get(key);
    if (g) {
      g.lat += pair.lat; g.lon += pair.lon; g.n += 1; g.risk += high ? 1 : 0; g.moving += moving; g.apart += apart;
      g.aps.push(entry);
      if (SEVERITY_ORDER[severity] > SEVERITY_ORDER[g.worst]) g.worst = severity;
    } else {
      groups.set(key, { lat: pair.lat, lon: pair.lon, n: 1, risk: high ? 1 : 0, moving, apart, worst: severity, aps: [entry] });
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

/**
 * What a group's circle says on hover. A hotspot in the car sits on the
 * receiver like the rest, but "drive past them to resolve" is false for it, so
 * it is counted and explained apart.
 */
export function unresolvedGroupTitle(
  g: Pick<UnresolvedGroup, 'n' | 'risk' | 'worst' | 'moving'> & { apart?: number },
): string {
  const apart = g.apart ?? 0;
  const rig = g.moving - apart;
  const still = g.n - g.moving;
  const counts = g.moving === 0
    ? `${g.n} access point(s) heard from here, none of them located.`
    : `${g.n} access point(s) heard from here, none of them placed: ${still} not located`
      + (rig > 0 ? `, ${rig} moving with the rig` : '')
      + (apart > 0 ? `, ${apart} heard too far apart` : '')
      + '.';
  const parts = [
    still > 0
      ? 'The receiver did not move far enough, or heard them from only two places, '
        + 'for any estimator to run, so there is no position to draw for them - only '
        + 'the fact that they were audible from this spot, or from two places either '
        + 'side of it. Drive or walk past them to resolve.'
      : '',
    rig > 0
      ? 'Moving with the rig: heard strongly from places too far apart for a '
        + 'fixed transmitter, so a hotspot or a device in the vehicle. No route places it.'
      : '',
    apart > 0
      ? 'Heard too far apart: heard from places too far apart for one fixed transmitter '
        + 'at the strengths read there, so the readings fit a radio carried between the places, '
        + 'two radios with one address, or a long-range or elevated access point. Not placed.'
      : '',
  ].filter(Boolean);
  return `${counts}\n`
    + `${g.risk} flagged high risk; worst finding: ${g.worst === 'INFO' ? 'none' : g.worst}.\n\n`
    + parts.join('\n\n');
}

/** The counted, dashed circle both maps draw for a group. */
export function unresolvedGroupElement(g: UnresolvedGroup): HTMLDivElement {
  const el = document.createElement('div');
  el.dataset.testid = 'unresolved-group';
  el.className = 'flex items-center justify-center rounded-full border-2 border-dashed '
    + 'text-[10px] font-tactical pointer-events-auto cursor-help '
    + (GROUP_SEVERITY_CLASSES[g.worst] ?? GROUP_SEVERITY_CLASSES.INFO);
  // Sized by count so a dense stop reads as dense, with a ceiling so one busy
  // location cannot swallow the view.
  const size = Math.min(64, 28 + Math.round(Math.sqrt(g.n) * 5));
  el.style.width = `${size}px`;
  el.style.height = `${size}px`;
  el.style.background = 'rgba(2,6,23,0.55)';
  el.textContent = String(g.n);
  el.title = unresolvedGroupTitle(g);
  return el;
}

/** Circles closer than this on screen are drawn as one: their 28-64 px circles would overlap. */
export const MERGE_PX = 48;

/**
 * Groups that would overlap on screen at the current zoom, drawn as one.
 *
 * The 30 m cells are fixed on the ground, the circles are fixed on the screen:
 * zoomed out, a stop on two sides of a cell edge, or a slow crawl along a road,
 * drew a heap of overlapping counted circles whose numbers could not be read.
 * Merged here by screen distance and recomputed on every zoom, they come apart
 * again as the map is zoomed in, where the cells are far enough apart to read.
 * Largest first, so a busy stop absorbs its stragglers rather than the reverse;
 * the merged one sits at the mean of every member, like a single group.
 */
export function mergeNearbyGroups(
  groups: readonly UnresolvedGroup[],
  toScreen: (g: UnresolvedGroup) => { x: number; y: number },
  px = MERGE_PX,
): UnresolvedGroup[] {
  const order = [...groups].sort((a, b) => b.n - a.n);
  const out: { at: { x: number; y: number }; g: UnresolvedGroup; latSum: number; lonSum: number }[] = [];
  for (const g of order) {
    const at = toScreen(g);
    const near = out.find(o => Math.hypot(o.at.x - at.x, o.at.y - at.y) < px);
    if (!near) {
      out.push({ at, g: { ...g, aps: [...g.aps] }, latSum: g.lat * g.n, lonSum: g.lon * g.n });
      continue;
    }
    const m = near.g;
    m.n += g.n; m.risk += g.risk; m.moving += g.moving; m.apart += g.apart; m.aps.push(...g.aps);
    if (SEVERITY_ORDER[g.worst] > SEVERITY_ORDER[m.worst]) m.worst = g.worst;
    near.latSum += g.lat * g.n; near.lonSum += g.lon * g.n;
  }
  return out.map(o => ({ ...o.g, lat: o.latSum / o.g.n, lon: o.lonSum / o.g.n }));
}

/**
 * One unlocated group, spread out: a dot per access point on rings around the
 * spot it was heard from, each joined to the centre by a thin line.
 *
 * The offsets are pixels (see src/lib/map/spread.ts), so the ring keeps its size
 * at every zoom and cannot be read as positions. The dots are dashed, like the
 * grouped marker, because the position of each is still unknown. Only the dots
 * take the pointer, so the map can still be dragged through the ring.
 *
 * Shared by the live map and the report's map; `onPick` is what a click on a
 * dot does in each. The centre is `[data-part="count"]`, so a replay can
 * recount it without rebuilding the ring.
 *
 * The root sets no `position` of its own. MapLibre places a marker through its
 * class, `.maplibregl-marker { position: absolute; top: 0; left: 0 }`, and a
 * transform. The root used to set `position: relative` inline, which overrides
 * the class, so every ring after the first sat in the page flow below the ones
 * before it. SPREAD drew the groups in a column under the first, a ring's
 * height apart at every zoom: hundreds of kilometres from where they were heard
 * once the map was zoomed out. The children are placed against an inner box
 * instead, which is positioned whatever holds the root.
 */
export function spreadGroupElement(g: UnresolvedGroup, onPick: (bssid: string) => void): HTMLDivElement {
  const offsets = spreadOffsets(g.aps.length);
  const half = Math.ceil(spreadRadius(g.aps.length)) + 10;
  const size = half * 2;

  const root = document.createElement('div');
  root.dataset.testid = 'spread-group';
  root.style.width = `${size}px`;
  root.style.height = `${size}px`;
  root.style.pointerEvents = 'none';

  const box = document.createElement('div');
  box.dataset.part = 'ring';
  box.style.position = 'relative';
  box.style.width = `${size}px`;
  box.style.height = `${size}px`;
  root.appendChild(box);

  const svgNs = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNs, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.style.position = 'absolute';
  svg.style.inset = '0';
  for (const o of offsets) {
    const line = document.createElementNS(svgNs, 'line');
    line.setAttribute('x1', String(half));
    line.setAttribute('y1', String(half));
    line.setAttribute('x2', String(half + o.x));
    line.setAttribute('y2', String(half + o.y));
    line.setAttribute('stroke', 'rgba(148,163,184,0.35)');
    line.setAttribute('stroke-width', '1');
    svg.appendChild(line);
  }
  box.appendChild(svg);

  const centre = document.createElement('div');
  centre.dataset.part = 'count';
  centre.className = 'absolute rounded-full border border-dashed border-gray-400 text-[9px] font-tactical text-gray-300 flex items-center justify-center';
  centre.style.width = '20px';
  centre.style.height = '20px';
  centre.style.left = `${half - 10}px`;
  centre.style.top = `${half - 10}px`;
  centre.style.background = 'rgba(2,6,23,0.75)';
  centre.textContent = String(g.n);
  box.appendChild(centre);

  g.aps.forEach((ap, i) => {
    const o = offsets[i];
    const dot = document.createElement('div');
    dot.dataset.bssid = ap.bssid;
    // Coloured by its own worst finding, like a located mark; still a dashed
    // circle, because its position is still unknown.
    dot.className = 'absolute rounded-full border-2 border-dashed cursor-pointer transition-transform hover:scale-125 '
      + (SPREAD_DOT_CLASSES[ap.severity] ?? SPREAD_DOT_CLASSES.INFO);
    dot.style.width = '14px';
    dot.style.height = '14px';
    dot.style.left = `${half + o.x - 7}px`;
    dot.style.top = `${half + o.y - 7}px`;
    dot.style.pointerEvents = 'auto';
    dot.title = `${visibleText(ap.ssid) || '(hidden network)'}  ${ap.bssid}${ap.severity !== 'INFO' ? `  -  ${ap.severity}` : ''}\n`
      + 'Position not determined: it was heard from this spot, and the ring only '
      + 'arranges it so it can be clicked. Click for details.';
    dot.addEventListener('click', (e) => {
      e.stopPropagation();
      onPick(ap.bssid);
    });
    box.appendChild(dot);
  });
  return root;
}
