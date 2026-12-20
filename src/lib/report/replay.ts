/**
 * Replaying a survey's route on the report's map: where the receiver was at a
 * given moment, the route it had driven by then, and which access points it had
 * heard.
 *
 * The times are the mission's own: `gps_logs` for the route and the first
 * `scan_logs` row of each access point for when it was heard. Neither is in the
 * archive, which keeps only the path's coordinates, so an archive whose mission
 * rows are gone (purged, or imported from another machine) has no times. It is
 * then replayed point by point, one point a second at 1x, with every access
 * point shown throughout, and the panel says so: a replay must not suggest an
 * order of discovery it does not have.
 *
 * Positions are the final estimates throughout. What the estimator thought at
 * each moment was not kept.
 */
import { GAP_THRESHOLD_SECONDS } from '../coverageDB';
import { getDb } from '../database';
import { parseDbTime } from '../time';
import { apsOf, localMissionIdOf } from './archive';
import { readMissionTrack, untimedPath, type LonLat, type TimedFix } from './surveyTracks';
import type { Report as IntelReport } from '../../stores/reportStore';

/** How long one point lasts at 1x when the archive has no times. */
export const UNTIMED_STEP_MS = 1000;

export interface Replay {
  fixes: TimedFix[];
  /** False when the times above are invented, one step per point. */
  timed: boolean;
  /** When each access point was first heard; empty when the archive has no times. */
  firstHeard: Map<string, number>;
  /** Access points of the archive, upper-cased BSSIDs. */
  bssids: string[];
  /** Access points with no first-heard time, shown throughout. */
  untimedAps: number;
  start: number;
  end: number;
}

export interface ReplayFrame {
  /** Where the receiver was, or null before the first fix. */
  at: LonLat | null;
  /** Degrees clockwise from north, for the vehicle marker. */
  bearing: number;
  /** The route driven by then, split at GPS dropouts. */
  trail: LonLat[][];
  /** Between two fixes further apart than the dropout threshold. */
  inDropout: boolean;
  /** BSSIDs heard by then; null means all of them (no times). */
  heard: Set<string> | null;
}

/**
 * When each access point of a mission was first heard, from `scan_logs`.
 *
 * Through `idx_scan_mission_time`, which reads the mission in the order it was
 * written; the planner's own choice, `idx_scan_mission_bssid`, fetched each
 * network's rows from all over the table: 1.0-1.3 s against 0.25-0.45 s on a
 * made-up 338,460-reading mission.
 */
export async function readFirstHeard(missionId: string): Promise<Map<string, number>> {
  const db = await getDb();
  const rows = await db.select<{ bssid: string; first: string }[]>(
    `SELECT bssid, MIN(timestamp) AS first FROM scan_logs INDEXED BY idx_scan_mission_time
     WHERE mission_id = $1 GROUP BY bssid`,
    [missionId],
  );
  const out = new Map<string, number>();
  for (const r of rows) {
    const t = parseDbTime(r.first)?.getTime();
    if (t !== undefined && typeof r.bssid === 'string') out.set(r.bssid.toUpperCase(), t);
  }
  return out;
}

/**
 * Everything a replay needs, or null when there is no route to replay.
 *
 * A failed read is treated as no times, not as no replay: the archived path is
 * still a route.
 */
export async function loadReplay(
  report: IntelReport,
  readTrack: (missionId: string) => Promise<TimedFix[]> = readMissionTrack,
  readHeard: (missionId: string) => Promise<Map<string, number>> = readFirstHeard,
): Promise<Replay | null> {
  const bssids = apsOf(report)
    .map((ap: any) => (typeof ap?.bssid === 'string' ? ap.bssid.toUpperCase() : null))
    .filter((b: string | null): b is string => !!b);

  // Never this computer's track for an imported archive; see `localMissionIdOf`.
  const missionId = localMissionIdOf(report);
  let fixes: TimedFix[] = [];
  let firstHeard = new Map<string, number>();
  if (missionId) {
    try { fixes = await readTrack(missionId); } catch { fixes = []; }
    if (fixes.length >= 2) {
      try { firstHeard = await readHeard(missionId); } catch { firstHeard = new Map(); }
    }
  }

  if (fixes.length >= 2) {
    return {
      fixes, timed: true, firstHeard, bssids,
      untimedAps: bssids.filter(b => !firstHeard.has(b)).length,
      start: fixes[0].t, end: fixes[fixes.length - 1].t,
    };
  }

  const path = untimedPath(report.rawData?.pathCoords);
  if (path.length < 2) return null;
  const stepped = path.map(([lon, lat], i) => ({ lon, lat, t: i * UNTIMED_STEP_MS }));
  return {
    fixes: stepped, timed: false, firstHeard: new Map(), bssids,
    untimedAps: bssids.length,
    start: 0, end: stepped[stepped.length - 1].t,
  };
}

/** The last fix at or before `t`, by binary search; -1 before the first. */
function fixIndexAt(fixes: TimedFix[], t: number): number {
  let lo = 0;
  let hi = fixes.length - 1;
  if (t < fixes[0].t) return -1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (fixes[mid].t <= t) lo = mid; else hi = mid - 1;
  }
  return lo;
}

function bearingOf(a: TimedFix, b: TimedFix): number {
  const east = (b.lon - a.lon) * Math.cos((a.lat * Math.PI) / 180);
  const north = b.lat - a.lat;
  if (east === 0 && north === 0) return NaN;
  return ((Math.atan2(east, north) * 180) / Math.PI + 360) % 360;
}

/** The replay at time `t` (milliseconds, on the replay's own clock). */
export function replayFrame(r: Replay, t: number): ReplayFrame {
  const { fixes } = r;
  const i = fixIndexAt(fixes, t);
  const gapMs = GAP_THRESHOLD_SECONDS * 1000;

  let at: LonLat | null = null;
  let inDropout = false;
  let bearing = 0;
  if (i >= 0) {
    const a = fixes[i];
    const b = fixes[i + 1];
    if (!b) {
      at = [a.lon, a.lat];
    } else if (r.timed && b.t - a.t > gapMs) {
      // No line across ground nobody recorded: hold at the last fix.
      at = [a.lon, a.lat];
      inDropout = true;
    } else {
      const f = b.t > a.t ? Math.min(1, Math.max(0, (t - a.t) / (b.t - a.t))) : 0;
      at = [a.lon + (b.lon - a.lon) * f, a.lat + (b.lat - a.lat) * f];
    }
    // The heading of the last leg that moved, so a stop keeps its direction.
    for (let k = Math.min(i + 1, fixes.length - 1); k > 0; k--) {
      const h = bearingOf(fixes[k - 1], fixes[k]);
      if (Number.isFinite(h)) { bearing = h; break; }
    }
  }

  const trail: LonLat[][] = [];
  let seg: LonLat[] = [];
  for (let k = 0; k <= i; k++) {
    if (k > 0 && r.timed && fixes[k].t - fixes[k - 1].t > gapMs) {
      if (seg.length) trail.push(seg);
      seg = [];
    }
    seg.push([fixes[k].lon, fixes[k].lat]);
  }
  if (at && !inDropout && seg.length) seg.push(at);
  if (seg.length) trail.push(seg);

  let heard: Set<string> | null = null;
  if (r.timed) {
    heard = new Set();
    for (const b of r.bssids) {
      const h = r.firstHeard.get(b);
      // An access point with no time of its own is shown throughout, and the
      // panel counts how many that is.
      if (h === undefined || h <= t) heard.add(b);
    }
  }
  return { at, bearing, trail, inDropout, heard };
}

/** `h:mm:ss` or `m:ss`, for the elapsed time. */
export function formatElapsed(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = String(s % 60).padStart(2, '0');
  return h > 0 ? `${h}:${String(m).padStart(2, '0')}:${sec}` : `${m}:${sec}`;
}
