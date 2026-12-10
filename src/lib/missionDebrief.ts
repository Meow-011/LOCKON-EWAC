/**
 * What the end-of-mission panel and the next-steps panel say, worked out here
 * so it can be tested without rendering them.
 */
import { isUnresolved } from './position';
import type { Report } from '../stores/reportStore';

/** Great-circle distance in metres. */
function haversine(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371000;
  const toRad = (d: number) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2
    + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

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
    total += haversine(lat1, lon1, lat2, lon2);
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
  /** Access points no estimator could place: the receiver did not move far enough. */
  unresolved: number;
  simulated: boolean;
}

export function debriefOf(state: {
  activeMission: { name?: string; is_simulated?: unknown } | null;
  elapsedSeconds: number;
  pathCoords: [number, number][];
  accessPoints: Map<string, unknown>;
  highRiskCount: number;
}): MissionDebrief {
  const aps = [...state.accessPoints.values()];
  return {
    name: state.activeMission?.name ?? 'MISSION',
    durationS: state.elapsedSeconds,
    distanceM: routeLengthM(state.pathCoords),
    accessPoints: aps.length,
    highRisk: state.highRiskCount,
    unresolved: aps.filter(isUnresolved).length,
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
