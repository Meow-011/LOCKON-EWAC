/**
 * MAP FILTER: which access points each button keeps, and how many.
 *
 * The rule was written out twice in `MapView` (once for the plotted dots and
 * once for the grouped unlocated ones), and the buttons now print a count, which
 * would have been a third copy. A count that disagrees with the marks it sits
 * beside is worse than no count, so all three read this one predicate.
 */
import { isHighRiskAp } from '../apRisk';

export type MapFilter = 'ALL' | 'HIGH_RISK' | 'OPEN' | 'EVIL_TWIN';

interface FilterableAp {
  encryption?: string | null;
  is_evil_twin?: boolean | null;
  simulated?: boolean | null;
  latitude?: number | string | null;
  longitude?: number | string | null;
}

/** Whether `filter` keeps this access point. `isHighRisk` is passed in because
 *  the callers already computed it for the dot's colour. */
export function passesMapFilter(filter: MapFilter, ap: FilterableAp, isHighRisk: boolean): boolean {
  switch (filter) {
    case 'HIGH_RISK': return isHighRisk;
    case 'OPEN': return ap.encryption === 'OPEN';
    case 'EVIL_TWIN': return !!ap.is_evil_twin;
    default: return true;
  }
}

/**
 * How many access points each button would show on the map.
 *
 * Only those with a position: a radio heard before the first GPS fix is in the
 * feed but has no mark, and counting it would promise a dot that never appears.
 */
export function mapFilterCounts(aps: Iterable<FilterableAp>): Record<MapFilter, number> {
  const counts: Record<MapFilter, number> = { ALL: 0, HIGH_RISK: 0, OPEN: 0, EVIL_TWIN: 0 };
  for (const ap of aps) {
    if (ap.latitude == null || ap.longitude == null) continue;
    if (!Number.isFinite(Number(ap.latitude)) || !Number.isFinite(Number(ap.longitude))) continue;
    const isHighRisk = isHighRiskAp(ap, !!ap.simulated);
    for (const f of Object.keys(counts) as MapFilter[]) {
      if (passesMapFilter(f, ap, isHighRisk)) counts[f] += 1;
    }
  }
  return counts;
}
