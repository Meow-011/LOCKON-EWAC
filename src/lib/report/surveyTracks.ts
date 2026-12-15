/**
 * The GPS tracks the survey figure draws: one per archive, broken at dropouts.
 *
 * Why this exists.
 *
 * The figure used to be handed `flatMap(r => r.rawData.pathCoords)`, and drew
 * the result as one line. Two archives are two surveys, so the last fix of the
 * first was joined to the first fix of the second: two stationary surveys 3 km
 * apart came out as a 3 km "route", the caption said the track spanned 3000 m,
 * and the explanation that the receiver never moved -- which is the reason most
 * of the positions are mirror-ambiguous -- was dropped. Inside one archive a GPS
 * dropout was drawn as a straight line across ground nobody recorded, while the
 * coverage table on the facing page says in terms that it is not.
 *
 * So each archive is its own track, and a track is split wherever two fixes are
 * further apart in time than the coverage code's dropout threshold. The
 * archive's own `pathCoords` carries no times, so the times come from
 * `gps_logs` for the archive's mission; where those rows are gone (purged, or an
 * imported archive from another machine) the archived path is drawn whole and
 * the caption says a dropout in it cannot be found.
 */
import { GAP_THRESHOLD_SECONDS } from '../coverageDB';
import { getDb } from '../database';
import { coordinatePair } from '../numbers';
import { parseDbTime } from '../time';
import { spikeFlags } from '../track';
import { isWirelessReport, localMissionIdOf } from './archive';
import type { Report as IntelReport } from '../../stores/reportStore';

/** One GPS fix with its time, in milliseconds since the epoch. */
export interface TimedFix {
  lon: number;
  lat: number;
  t: number;
}

/** A [lon, lat] pair, the order GeoJSON and MapLibre use. */
export type LonLat = [number, number];

export interface SurveyTrack {
  /** Which archive this is, for nothing but a reader of the code. */
  archiveId: string;
  /** The track between dropouts. Never joined to another archive's. */
  segments: LonLat[][];
  /**
   * Whether fix times were available. Without them a dropout cannot be found,
   * so an untimed track is one segment and the caption says so.
   */
  timed: boolean;
  /** Dropouts found, and so breaks drawn in the line. */
  gaps: number;
}

/**
 * Split a timed track at every gap longer than the threshold.
 *
 * The same rule `computeAndStoreCoverage` applies when it excludes distance
 * across a dropout: consecutive fixes more than `thresholdS` seconds apart. A
 * pair whose time cannot be read is not a dropout, exactly as there.
 */
export function splitAtGaps(fixes: TimedFix[], thresholdS = GAP_THRESHOLD_SECONDS): { segments: LonLat[][]; gaps: number } {
  /*
    An isolated impossible position (a fix from a buffered backlog after the
    computer slept, 278 km/h out and back) is left out of the figure, as on
    both maps: `spikeFlags` in src/lib/track.ts.
  */
  const spike = spikeFlags({ coords: fixes.map(f => [f.lon, f.lat] as LonLat), times: fixes.map(f => f.t) }, thresholdS);
  fixes = fixes.filter((_, i) => !spike[i]);
  const segments: LonLat[][] = [];
  let current: LonLat[] = [];
  let gaps = 0;
  for (let i = 0; i < fixes.length; i++) {
    const p = fixes[i];
    if (i > 0) {
      const dt = (p.t - fixes[i - 1].t) / 1000;
      if (Number.isFinite(dt) && dt > thresholdS) {
        gaps += 1;
        if (current.length) segments.push(current);
        current = [];
      }
    }
    current.push([p.lon, p.lat]);
  }
  if (current.length) segments.push(current);
  return { segments, gaps };
}

/** An archived `pathCoords` as [lon, lat] pairs, dropping anything that is not a position. */
export function untimedPath(pathCoords: unknown): LonLat[] {
  if (!Array.isArray(pathCoords)) return [];
  const out: LonLat[] = [];
  for (const c of pathCoords as any[]) {
    const [lon, lat] = Array.isArray(c) ? c : [c?.lon ?? c?.lng, c?.lat];
    const pair = coordinatePair(lat, lon);
    if (pair) out.push([pair.lon, pair.lat]);
  }
  return out;
}

/** The timed GPS track for a mission, from `gps_logs`. Empty when the rows are gone. */
export async function readMissionTrack(missionId: string): Promise<TimedFix[]> {
  const db = await getDb();
  const rows = await db.select<{ latitude: number; longitude: number; timestamp: string }[]>(
    `SELECT latitude, longitude, timestamp FROM gps_logs
     WHERE mission_id = $1 AND latitude IS NOT NULL AND longitude IS NOT NULL
     ORDER BY timestamp ASC, id ASC`,
    [missionId],
  );
  const out: TimedFix[] = [];
  for (const r of rows) {
    const pair = coordinatePair(r.latitude, r.longitude);
    const t = parseDbTime(r.timestamp)?.getTime();
    if (pair && t !== undefined) out.push({ lon: pair.lon, lat: pair.lat, t });
  }
  return out;
}

/**
 * One track per wireless archive.
 *
 * `readTrack` is the mission's timed track; a test passes its own. A failed or
 * empty read falls back to the archive's untimed path rather than drawing
 * nothing, because the figure is the only picture of the survey the document
 * has.
 */
export async function surveyTracksFor(
  reports: IntelReport[],
  readTrack: (missionId: string) => Promise<TimedFix[]> = readMissionTrack,
): Promise<SurveyTrack[]> {
  const tracks: SurveyTrack[] = [];
  for (const r of reports) {
    if (!isWirelessReport(r)) continue;
    // An imported archive is drawn from its own path: its mission id names a
    // mission on another computer, not this one's `gps_logs`.
    const missionId = localMissionIdOf(r);
    let timed: TimedFix[] = [];
    if (missionId) {
      try {
        timed = await readTrack(missionId);
      } catch {
        timed = [];
      }
    }
    if (timed.length > 0) {
      const { segments, gaps } = splitAtGaps(timed);
      tracks.push({ archiveId: r.id, segments, timed: true, gaps });
      continue;
    }
    const path = untimedPath(r.rawData?.pathCoords);
    tracks.push({ archiveId: r.id, segments: path.length ? [path] : [], timed: false, gaps: 0 });
  }
  return tracks;
}
