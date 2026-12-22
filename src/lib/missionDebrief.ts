/**
 * What the end-of-mission panel and the next-steps panel say, worked out here
 * so it can be tested without rendering them.
 */
import { isHeardApart, isMovingWithRig, isUnresolved } from './position';
import { metresBetween } from './localization';
import { drawTrack } from './track';
import type { Report } from '../stores/reportStore';

/**
 * Length of the route as drawn, in metres. `pathCoords` is `[lon, lat]`.
 *
 * Not the report's surveyed distance: that one is read from `gps_logs` and skips
 * the leg across a GPS dropout. This is the line on the map, for a summary.
 */
export function routeLengthM(coords: readonly (readonly [number, number])[]): number {
  let total = 0;
  for (let i = 1; i < coords.length; i++) {
    const [lon1, lat1] = coords[i - 1];
    const [lon2, lat2] = coords[i];
    if (![lon1, lat1, lon2, lat2].every(Number.isFinite)) continue;
    total += metresBetween(lon1, lat1, lon2, lat2);
  }
  return total;
}

export function formatDistance(m: number): string {
  return m < 1000 ? `${Math.round(m)} m` : `${(m / 1000).toFixed(1)} km`;
}

export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  return h > 0
    ? `${h}:${String(m).padStart(2, '0')}:${String(sec).padStart(2, '0')}`
    : `${m}:${String(sec).padStart(2, '0')}`;
}

export interface MissionDebrief {
  name: string;
  durationS: number;
  distanceM: number;
  accessPoints: number;
  highRisk: number;
  /** Access points no estimator could place: the receiver did not move far enough, or heard them from only two places. */
  unresolved: number;
  /**
   * Access points that travelled with the receiver: no position, and none to
   * be had by driving on. Not counted in `unresolved`, whose advice is to.
   * Optional so a debrief built elsewhere without it reads as none.
   */
  moving?: number;
  /**
   * Heard at places too far apart for one fixed transmitter (`isHeardApart`):
   * no position either, for another reason. Not counted in `moving`.
   */
  apart?: number;
  simulated: boolean;
}

export function debriefOf(state: {
  activeMission: { name?: string; is_simulated?: unknown } | null;
  elapsedSeconds: number;
  pathCoords: [number, number][];
  /** Parallel to `pathCoords`; with them, a dropout or a pause is not distance. */
  pathTimes?: (number | null)[];
  pathPauses?: number[];
  accessPoints: Map<string, unknown>;
  highRiskCount: number;
}): MissionDebrief {
  const aps = [...state.accessPoints.values()];
  return {
    name: state.activeMission?.name ?? 'MISSION',
    durationS: state.elapsedSeconds,
    // Not across a dropout or a pause: nobody was seen to travel there (src/lib/track.ts).
    distanceM: drawTrack({
      coords: state.pathCoords,
      times: state.pathTimes && state.pathTimes.length === state.pathCoords.length ? state.pathTimes : null,
      pauses: state.pathPauses,
    }).routeM,
    accessPoints: aps.length,
    highRisk: state.highRiskCount,
    unresolved: aps.filter(ap => isUnresolved(ap) && !isMovingWithRig(ap)).length,
    moving: aps.filter(ap => isMovingWithRig(ap) && !isHeardApart(ap)).length,
    apart: aps.filter(isHeardApart).length,
    simulated: Number(state.activeMission?.is_simulated) === 1,
  };
}

/** How far apart a Wi-Fi survey and a LAN audit can be and still be offered together. */
export const COMBINE_WINDOW_MS = 12 * 60 * 60 * 1000;

const isLan = (r: Report) => r.type === 'INTRUSION';

/**
 * Archives of the other kind saved within `COMBINE_WINDOW_MS` of `saved`,
 * nearest first, at most three: what COMBINE offers to merge it with.
 *
 * Only the other kind, because a Wi-Fi survey and a LAN audit are what an
 * operator would not think of as one report: they are saved from different
 * pages, as different archives, and the merge is in INTEL ARCHIVE under MULTI.
 */
export function combineCandidates(saved: Report, reports: readonly Report[]): Report[] {
  const at = Number(saved.timestamp);
  const gap = (r: Report) => Math.abs(Number(r.timestamp) - at);
  return reports
    .filter(r => r.id !== saved.id && isLan(r) !== isLan(saved))
    .filter(r => Number.isFinite(gap(r)) && gap(r) <= COMBINE_WINDOW_MS)
    .sort((a, b) => gap(a) - gap(b))
    .slice(0, 3);
}
