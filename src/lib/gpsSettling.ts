/**
 * Whether the GPS has settled enough for its fixes to be recorded as route.
 *
 * Why this exists.
 *
 * A survey recorded its first fix the moment it arrived. A receiver that has
 * just acquired, or just come back from a dropout, hands over fixes that jump
 * while it converges, and the first of them became the route's S marker -- the
 * start point the report draws and the place the line begins.
 *
 * The rule: a fix is recorded once the last `SETTLE_FIXES` fixes each have
 * HDOP at most `SETTLE_MAX_HDOP` (or none stated, as `gpsStepFloorM` treats it)
 * and each lands within its own step floor of where the two before it said it
 * would be. For a receiver standing still that is "within the floor of each
 * other"; for one already moving it is "moving the way it was moving", so a
 * survey started on the road is not withheld until the vehicle stops.
 *
 * It delays and never decides. After `SETTLE_MAX_WAIT_MS` of fixes the track
 * is recorded whatever they look like -- the step floor already scales with
 * HDOP -- so a survey under a poor sky still has a route.
 *
 * It starts again after a gap of more than `GAP_THRESHOLD_SECONDS` between
 * fixes (a lost receiver, a pause), because what comes back after one is a
 * receiver re-acquiring.
 */
import { GAP_THRESHOLD_SECONDS, JUMP_KMH, legKmh, type TimedPoint } from './track';
import { gpsStepFloorM, M_PER_DEG_LAT, mPerDegLon } from './localization';

/** Fixes in a row that must agree. At 1 Hz, five seconds. */
export const SETTLE_FIXES = 5;
/** The worst HDOP a settling fix may have. */
export const SETTLE_MAX_HDOP = 2.0;
/** The longest the route is withheld, however the fixes look. */
export const SETTLE_MAX_WAIT_MS = 30_000;

export interface SettleFix {
  lon: number;
  lat: number;
  hdop: number | null;
  /** When it arrived, ms since the epoch. */
  t: number;
}

export interface SettleState {
  /** The fixes since the receiver was last unsettled, at most SETTLE_FIXES. */
  window: SettleFix[];
  /** When settling began, ms. */
  since: number | null;
  /** When the last fix arrived, ms. */
  lastAt: number | null;
  settled: boolean;
}

export const unsettled = (): SettleState => ({ window: [], since: null, lastAt: null, settled: false });

const goodHdop = (h: number | null) =>
  h === null || !Number.isFinite(h) || h <= 0 || h <= SETTLE_MAX_HDOP;

/** Where `c` was expected from `a` then `b`, as metres off. */
function residualM(a: SettleFix, b: SettleFix, c: SettleFix): number {
  const dtAB = b.t - a.t;
  const dtBC = c.t - b.t;
  const k = dtAB > 0 && dtBC >= 0 ? dtBC / dtAB : 1;
  const mLon = mPerDegLon(b.lat);
  const px = (b.lon - a.lon) * mLon * k;
  const py = (b.lat - a.lat) * M_PER_DEG_LAT * k;
  const dx = (c.lon - b.lon) * mLon - px;
  const dy = (c.lat - b.lat) * M_PER_DEG_LAT - py;
  return Math.hypot(dx, dy);
}

/** Whether a window of fixes agrees: good HDOP, and each moving the way the last two did. */
export function windowAgrees(window: readonly SettleFix[]): boolean {
  if (window.length < SETTLE_FIXES) return false;
  if (!window.every(f => goodHdop(f.hdop))) return false;
  for (let i = 2; i < window.length; i++) {
    if (residualM(window[i - 2], window[i - 1], window[i]) > gpsStepFloorM(window[i].hdop)) return false;
  }
  return true;
}

/** The state after one more fix. Pure: the caller keeps it. */
export function settleStep(state: SettleState, fix: SettleFix): SettleState {
  const lost = state.lastAt !== null && (fix.t - state.lastAt) / 1000 > GAP_THRESHOLD_SECONDS;
  const base = lost ? unsettled() : state;
  if (base.settled) return { ...base, lastAt: fix.t };
  const window = [...base.window, fix].slice(-SETTLE_FIXES);
  const since = base.since ?? fix.t;
  const settled = windowAgrees(window) || fix.t - since >= SETTLE_MAX_WAIT_MS;
  return { window: settled ? [] : window, since, lastAt: fix.t, settled };
}

/*
  The jump gate: a fix that implies more than JUMP_KMH (src/lib/track.ts) from
  the last fix used, within a gap of it, is not used -- not for the vehicle
  marker, not for the route.

  The engine has the same 200 km/h check, and believes the receiver again after
  twenty refusals in a row; and a fix that arrives after a gap has nothing
  recent to be judged against. Both are how a buffered fix from before a sleep
  became a route point 694 m from the next one, nine seconds apart. Here the
  same rule is applied to what is actually recorded, with the same way out: when
  JUMP_CONFIRM_FIXES refused fixes in a row agree with each other, it is the
  reference that was wrong, and the newest is used. The point already recorded
  stays in the record; the drawn line leaves it out (`spikeFlags`).
*/

/** Refused fixes in a row, agreeing with each other, that are believed. A receiver sends GGA and RMC each second, so about a second and a half. */
export const JUMP_CONFIRM_FIXES = 3;

export interface JumpState {
  /** The last fix used: where the next one is judged from. */
  ref: TimedPoint | null;
  /** Fixes refused since, while they agree with each other. */
  held: TimedPoint[];
}

export const noJump = (): JumpState => ({ ref: null, held: [] });

/** Whether one more fix is used, and the state after it. Pure: the caller keeps it. */
export function jumpStep(state: JumpState, fix: TimedPoint): { state: JumpState; use: boolean; rebased: boolean } {
  const ref = state.ref;
  const recent = ref !== null && ref.t !== null && fix.t !== null
    && (fix.t - ref.t) / 1000 <= GAP_THRESHOLD_SECONDS;
  const k = recent ? legKmh(ref!, fix) : null;
  if (k === null || k <= JUMP_KMH) {
    return { state: { ref: fix, held: [] }, use: true, rebased: false };
  }
  const last = state.held[state.held.length - 1];
  const agrees = last !== undefined && (legKmh(last, fix) ?? Infinity) <= JUMP_KMH;
  const held = agrees ? [...state.held, fix] : [fix];
  if (held.length >= JUMP_CONFIRM_FIXES) {
    return { state: { ref: fix, held: [] }, use: true, rebased: true };
  }
  return { state: { ref, held }, use: false, rebased: false };
}
