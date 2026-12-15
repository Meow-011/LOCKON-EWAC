/**
 * Redraw something at most so often, and always end on the latest.
 *
 * Written for the live route. Every GPS fix redrew the whole track -- split,
 * despiked and smoothed (`drawTrack`) and handed to the map as one GeoJSON --
 * which costs in proportion to how long the survey has run: 14 ms a fix at four
 * hours (14,000 points), 31 ms at eight, and 0.6-1.1 MB passed to the map's
 * worker each time. The drawing is not prefix-stable (a point's smoothing and
 * whether it is a spike depend on the points after it), so the tail cannot
 * simply be appended; drawing less often is what keeps it bounded.
 *
 * A request when nothing has been drawn for a while runs at once, so a single
 * fix, a replay or a rebuilt map is drawn straight away. Requests inside the
 * interval are held, and only the latest of them runs when it ends: the last
 * thing drawn is always the latest track, drawn exactly as before.
 *
 * The interval is at least `minMs` and grows with what a draw costs
 * (`costFactor` times the last one), so however long a survey runs, the route
 * takes at most about 1/costFactor of the window's time. At 1 Hz a short survey
 * is drawn on every fix as before; an eight-hour one every second fix or so.
 */
export interface RedrawThrottle {
  /** Run `work` now, or hold it as the latest to run when the interval ends. */
  request(work: () => void): void;
  /** Run `work` now whatever the interval, dropping anything held. */
  now(work: () => void): void;
  /** Drop anything held. */
  cancel(): void;
}

export function redrawThrottle({
  minMs = 1000,
  costFactor = 50,
  clock = () => performance.now(),
  schedule = (fn: () => void, ms: number) => setTimeout(fn, ms) as unknown,
  unschedule = (handle: unknown) => clearTimeout(handle as ReturnType<typeof setTimeout>),
}: {
  minMs?: number;
  costFactor?: number;
  clock?: () => number;
  schedule?: (fn: () => void, ms: number) => unknown;
  unschedule?: (handle: unknown) => void;
} = {}): RedrawThrottle {
  let lastAt = -Infinity;
  let interval = minMs;
  let pending: (() => void) | null = null;
  let timer: unknown = null;

  const run = (work: () => void) => {
    const start = clock();
    lastAt = start;
    work();
    interval = Math.max(minMs, (clock() - start) * costFactor);
  };

  const fire = () => {
    timer = null;
    const work = pending;
    pending = null;
    if (work) run(work);
  };

  const cancel = () => {
    if (timer !== null) unschedule(timer);
    timer = null;
    pending = null;
  };

  return {
    request(work) {
      const wait = lastAt + interval - clock();
      if (wait <= 0 && timer === null) {
        run(work);
        return;
      }
      pending = work;
      if (timer === null) timer = schedule(fire, Math.max(0, wait));
    },
    now(work) {
      cancel();
      run(work);
    },
    cancel,
  };
}
