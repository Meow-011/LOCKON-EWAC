/**
 * The live route drawn in two parts: a frozen part that is rarely touched and a
 * short tail that follows every fix.
 *
 * Why this exists.
 *
 * Every GPS fix redrew the whole route: `drawTrack` over every point, and the
 * whole GeoJSON to the map, whose worker re-tiles the source on every
 * `setData`. The cost grew with the survey -- 14 ms a fix at four hours, 31 ms
 * at eight -- and v2.0.13 bounded it by drawing less often (a throttle). This
 * bounds it instead by drawing less: the old part of the route goes to its own
 * source, updated once every `TAIL_CHUNK` fixes or so, and only the last few
 * hundred points are drawn again on each fix.
 *
 * The catch is that the drawing is not prefix-stable. Whether a point is an
 * isolated spike depends on up to three points after it, smoothing moves a
 * point by the two either side of it, repeats of one position are drawn once,
 * and a segment's first and last points are never smoothed -- so the drawn
 * route near the end changes as fixes arrive, and the tail cannot simply be
 * appended to a frozen prefix.
 *
 * So the two parts meet only at a *clean cut*: a fix with `SEAM_MARGIN` fixes
 * either side of it that are all valid, all at distinct positions, and (on a
 * timed track) all timed, with no bridge and no impossible leg between any
 * two of them. Around such a fix none of the rules above reaches across: no
 * point there can be a spike, none is merged with a neighbour, and the
 * smoothing of a point reads only the two either side of it (its weight, from
 * the legs to them). A drawing of the
 * fixes from `SEAM_MARGIN` before a cut is then the same, from the cut on, as a
 * drawing of the whole route; and a drawing up to `SEAM_MARGIN` after it is the
 * same up to the cut. Both parts carry the cut's own vertex, so the tail starts
 * exactly where the frozen part ends.
 *
 * A bridge (a dropout or a pause) is never at a cut, by the same rule: it
 * falls wholly on one side, and is drawn with that side.
 *
 * The rules themselves stay in `src/lib/track.ts`; this module only decides
 * where the route may be cut and asks `drawTrack` for each part. The tests
 * (`tests/trackSplit.test.mjs`) hold the joined parts to `drawTrack` over the
 * whole route, exactly, on random routes with gaps, pauses, spikes and stops at
 * and around the cuts.
 */
import {
  bridgeBetween, drawTrack, legKmh, JUMP_KMH,
  type LonLat, type TimedTrack, type TrackBridge,
} from '../track';

/**
 * Fixes that must be clean either side of a cut. Two is what the rules reach
 * today (two smoothing passes read two vertices either side; the tests fail at
 * one); three leaves one to spare.
 */
export const SEAM_MARGIN = 3;

/** Fixes the tail may grow to before its older part is frozen. */
export const TAIL_CHUNK = 500;

/** What a map draws for (part of) a route: the lines and the bridges between them. */
export interface TrackLines {
  segments: LonLat[][];
  bridges: TrackBridge[];
}

export const NO_LINES: TrackLines = Object.freeze({ segments: [], bridges: [] }) as TrackLines;

const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);

const validAt = (track: TimedTrack, i: number): boolean => {
  const c = track.coords[i];
  return Array.isArray(c) && finite(c[0]) && finite(c[1]);
};

const timeAt = (track: TimedTrack, i: number): number | null => {
  const t = track.times?.[i];
  return finite(t) ? t : null;
};

/**
 * Whether the route is drawn as timed: any valid fix with a time. The same
 * question `trackPieces` asks, and the same answer.
 */
export function isTimed(track: TimedTrack, from = 0): boolean {
  if (!track.times) return false;
  for (let i = from; i < track.coords.length; i++) {
    if (validAt(track, i) && timeAt(track, i) !== null) return true;
  }
  return false;
}

/**
 * Whether fix `c` is a clean cut (see the top of this file). `timed` is
 * whether the whole route is drawn as timed.
 */
export function cleanCut(track: TimedTrack, c: number, timed: boolean): boolean {
  const lo = c - SEAM_MARGIN, hi = c + SEAM_MARGIN;
  if (lo < 0 || hi >= track.coords.length) return false;
  const pauses = (track.pauses ?? []).filter(finite);
  for (let i = lo; i <= hi; i++) {
    if (!validAt(track, i)) return false;
    if (timed && timeAt(track, i) === null) return false;
    if (i === lo) continue;
    const a = track.coords[i - 1], b = track.coords[i];
    if (a[0] === b[0] && a[1] === b[1]) return false;
    if (!timed) continue;
    const ta = timeAt(track, i - 1)!, tb = timeAt(track, i)!;
    if (bridgeBetween(ta, tb, pauses)) return false;
    const kmh = legKmh({ lon: a[0], lat: a[1], t: ta }, { lon: b[0], lat: b[1], t: tb });
    if (kmh === null || kmh > JUMP_KMH) return false;
  }
  return true;
}

/**
 * The route drawn from cut `from` to cut `to`, each end's own vertex included;
 * `null` for the route's start or end. Both cuts must be clean
 * (`cleanCut`), and `from` before `to`.
 *
 * Draws only the fixes between them and `SEAM_MARGIN` beyond each, so it costs
 * what that span costs, whatever the route's length.
 */
export function drawBetween(track: TimedTrack, from: number | null, to: number | null): TrackLines {
  const n = track.coords.length;
  const lo = from === null ? 0 : from - SEAM_MARGIN;
  const hi = to === null ? n : to + SEAM_MARGIN + 1;
  const whole = lo === 0 && hi === n;
  const drawn = drawTrack(whole ? track : {
    coords: track.coords.slice(lo, hi),
    times: track.times ? track.times.slice(lo, hi) : track.times,
    pauses: track.pauses,
  });
  const segments = drawn.segments;
  if (from !== null && segments.length) segments[0] = segments[0].slice(SEAM_MARGIN);
  if (to !== null && segments.length) {
    const last = segments[segments.length - 1];
    segments[segments.length - 1] = last.slice(0, last.length - SEAM_MARGIN);
  }
  return { segments, bridges: drawn.bridges };
}

/**
 * Two consecutive parts as one: the first's last line and the second's first
 * line meet at the cut, which both carry, and are joined into one line.
 */
export function joinLines(a: TrackLines, b: TrackLines): TrackLines {
  if (!a.segments.length) return { segments: b.segments.slice(), bridges: a.bridges.concat(b.bridges) };
  if (!b.segments.length) return { segments: a.segments.slice(), bridges: a.bridges.concat(b.bridges) };
  const head = a.segments.slice(0, -1);
  const seam = a.segments[a.segments.length - 1].concat(b.segments[0].slice(1));
  return { segments: head.concat([seam], b.segments.slice(1)), bridges: a.bridges.concat(b.bridges) };
}

/** What one update hands to the map. */
export interface TrackSplitUpdate {
  /** The frozen part, when it changed; absent when the map already has it. */
  frozen?: TrackLines;
  /** The tail, from the cut (or the start) to the latest fix. Always. */
  tail: TrackLines;
  /** Whether this was drawn from scratch rather than extended. */
  rebuilt: boolean;
}

const sameNumbers = (a: readonly number[] | null | undefined, b: readonly number[] | null | undefined) => {
  const x = a ?? [], y = b ?? [];
  if (x.length !== y.length) return false;
  for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return false;
  return true;
};

/**
 * The live route's two parts, kept across fixes.
 *
 * `update` is given the whole route each time. When it extends the route last
 * given (the same fixes, more of them, the same pauses) only the tail is drawn
 * again, and every `chunk` fixes or so the older part of the tail is moved
 * into the frozen part. Anything else -- a reset, a mission or archive loaded,
 * a replay scrubbed back, a pause recorded, times appearing on an untimed
 * route -- is drawn from scratch, as one drawing would have drawn it.
 */
export class TrackSplitter {
  private coords: TimedTrack['coords'] = [];
  private times: TimedTrack['times'] = null;
  private pauses: readonly number[] = [];
  private timed = false;
  /** The cut between the two parts, or null while it is all tail. */
  private cut: number | null = null;
  /** The latest clean cut after `cut` seen so far, and the next fix to judge. */
  private nextCut: number | null = null;
  private judgedTo = 0;
  /** The frozen part, as last handed to the map. */
  frozen: TrackLines = NO_LINES;

  constructor(private readonly chunk = TAIL_CHUNK) {}

  update(track: TimedTrack): TrackSplitUpdate {
    const n = track.coords.length;
    const times = track.times ?? null;
    const pauses = (track.pauses ?? []) as readonly number[];
    const prevN = this.coords.length;
    const extends_ = prevN > 0 && n >= prevN
      && track.coords[prevN - 1] === this.coords[prevN - 1]
      && (this.cut === null || track.coords[this.cut] === this.coords[this.cut])
      && (times === null) === (this.times === null)
      && (times === null || times[prevN - 1] === this.times![prevN - 1])
      && sameNumbers(pauses, this.pauses)
      && (this.timed || !isTimed(track, prevN));
    if (!extends_) return this.rebuild(track);

    this.coords = track.coords;
    this.times = times;
    // Judge each fix once, when the fixes after it it depends on have arrived.
    const lastJudgeable = n - 1 - SEAM_MARGIN;
    for (let c = Math.max(this.judgedTo, (this.cut ?? -1) + 1); c <= lastJudgeable; c++) {
      if (cleanCut(track, c, this.timed)) this.nextCut = c;
    }
    this.judgedTo = Math.max(this.judgedTo, lastJudgeable + 1);

    let frozen: TrackLines | undefined;
    if (this.nextCut !== null && n - 1 - (this.cut ?? 0) > this.chunk) {
      frozen = this.frozen = joinLines(this.frozen, drawBetween(track, this.cut, this.nextCut));
      this.cut = this.nextCut;
      this.nextCut = null;
    }
    return { frozen, tail: drawBetween(track, this.cut, null), rebuilt: false };
  }

  /** Forget the route: the next update draws from scratch. */
  reset(): void {
    this.coords = [];
    this.times = null;
    this.pauses = [];
    this.timed = false;
    this.cut = null;
    this.nextCut = null;
    this.judgedTo = 0;
    this.frozen = NO_LINES;
  }

  private rebuild(track: TimedTrack): TrackSplitUpdate {
    const n = track.coords.length;
    this.coords = track.coords;
    this.times = track.times ?? null;
    this.pauses = (track.pauses ?? []).slice();
    this.timed = isTimed(track);
    this.nextCut = null;
    this.judgedTo = Math.max(0, n - SEAM_MARGIN);
    // The latest clean cut, so the tail starts short.
    this.cut = null;
    for (let c = n - 1 - SEAM_MARGIN; c >= SEAM_MARGIN; c--) {
      if (cleanCut(track, c, this.timed)) { this.cut = c; break; }
    }
    if (this.cut === null) {
      this.frozen = NO_LINES;
      return { frozen: NO_LINES, tail: drawBetween(track, null, null), rebuilt: true };
    }
    this.frozen = drawBetween(track, null, this.cut);
    return { frozen: this.frozen, tail: drawBetween(track, this.cut, null), rebuilt: true };
  }
}
