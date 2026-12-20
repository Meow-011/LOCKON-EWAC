/**
 * What the operator can do, now, about the positions the survey is producing.
 *
 * The positions an estimate can support depend on the route: a parked rig gives
 * no baseline at all, and a dead-straight road cannot say which side of it an
 * access point is on. That was known -- the report says so per access point,
 * and Settings assesses the route -- but only after the drive, or on a page
 * nobody has open while driving. By then the street that would have resolved
 * it is behind the car.
 *
 * So the dashboard says it while it can still be acted on: how many positions
 * so far could be on either side of the road, and what the last stretch of
 * route was doing. It reads what the estimator already computed; it measures
 * nothing new.
 */
import { assessGeometry } from './localization';

/** About a minute of fixes: what the operator has just been doing, not the whole drive. */
export const RECENT_PATH_POINTS = 60;

export type RouteState = 'stationary' | 'line' | 'shaped' | 'no-data';

export interface RouteAdvice {
  /** Positioned access points so far. */
  positioned: number;
  /** Of those, how many could equally be on the other side of the route, or have no position yet. */
  ambiguous: number;
  /**
   * Of those, how many move with the rig: a hotspot in the car. Counted apart
   * from `ambiguous` because no route places them, and advice to drive another
   * street would be advice that cannot work.
   */
  moving: number;
  /**
   * Heard at places too far apart for one fixed transmitter: no route places
   * these either, and they are not in the car. Not counted in `moving`.
   */
  apart: number;
  /** What the recent stretch of route was. */
  recent: RouteState;
  /** One line the operator can act on, or null when there is nothing to do. */
  advice: string | null;
}

interface ApPosition {
  latitude?: number | null;
  longitude?: number | null;
  geometry_ambiguous?: number | null;
  location_resolved?: boolean;
  location_moving?: boolean;
  location_apart?: boolean;
}

/**
 * How long without a new route point counts as standing still.
 *
 * The route only grows when the receiver moves past the GPS step floor, so a
 * parked rig adds nothing to it and its last sixty points are still the drive
 * that came before: judged from them alone, a car parked after a drive read as
 * 'line' or 'shaped' and the advice never said it was stationary.
 */
export const STATIONARY_AFTER_MS = 20_000;

export function recentRouteState(pathCoords: [number, number][], idleMs: number | null = null): RouteState {
  if (pathCoords.length > 0 && idleMs !== null && idleMs >= STATIONARY_AFTER_MS) return 'stationary';
  // A stop repeats its position every heartbeat (`notePathHeartbeat`); those
  // repeats are time, not route, and must not push the drive out of the window.
  const steps = pathCoords.filter((c, i) => i === 0 || c[0] !== pathCoords[i - 1][0] || c[1] !== pathCoords[i - 1][1]);
  const recent = steps.slice(-RECENT_PATH_POINTS);
  if (recent.length < 3) return 'no-data';
  const g = assessGeometry(recent.map(([lon, lat]) => ({ lat, lon, rssi: 0 })));
  if (g.insufficientBaseline) return 'stationary';
  if (g.mirrorAmbiguous) return 'line';
  return 'shaped';
}

export function routeAdvice(
  aps: Iterable<ApPosition>,
  pathCoords: [number, number][],
  /** When the route last grew (`missionStore.lastMovedAt`), and the time now. */
  motion: { lastMovedAt?: number | null; now?: number } = {},
): RouteAdvice {
  let positioned = 0;
  let ambiguous = 0;
  let moving = 0;
  let apart = 0;
  for (const ap of aps) {
    if (typeof ap.latitude !== 'number' || typeof ap.longitude !== 'number') continue;
    positioned += 1;
    // `isMovingWithRig` and `isHeardApart`, inline: this module is bundled on
    // its own for its tests.
    if (ap.location_moving === true && ap.location_resolved === false) {
      if (ap.location_apart === true) apart += 1; else moving += 1;
    } else if (ap.geometry_ambiguous === 1 || ap.location_resolved === false) ambiguous += 1;
  }
  const idleMs = typeof motion.lastMovedAt === 'number'
    ? (motion.now ?? Date.now()) - motion.lastMovedAt
    : null;
  const recent = recentRouteState(pathCoords, idleMs);

  let advice: string | null = null;
  if (recent === 'stationary' && positioned > 0) {
    advice = 'Stationary: positions will not improve until the vehicle moves.';
  } else if (ambiguous > 0) {
    advice = recent === 'line'
      ? 'Straight road: a turn or a parallel street resolves which side they are on.'
      : 'A pass along a different street near them resolves which side they are on.';
  }
  return { positioned, ambiguous, moving, apart, recent, advice };
}
