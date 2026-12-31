/**
 * When a survey's Wi-Fi was not scanning while the rest of it carried on.
 *
 * Coverage calls a stretch unrecorded when it holds neither a GPS fix nor a
 * reading, so an adapter that dropped out for 20 minutes of a 30-minute drive
 * left no trace in it: a fix every second filled the hole, and the report said
 * "Time recorded: all of it" about ground nobody had listened to.
 *
 * Read from the faults and recoveries the app logged (`mission_events`), never
 * from readings being absent: an empty road has none either. Readings are used
 * the other way only, to take time out of an outage. A second adapter can go on
 * hearing networks while the first has a fault, and that time was surveyed.
 */
import { parseDbTime } from './time';

/** The events this reads; `detail` is what the app wrote with one. */
export interface LoggedEvent { at: string; kind: string; detail?: string | null }

/** A stretch in which the Wi-Fi was not scanning and the GPS was recording. */
export interface WifiOutage {
  /** Database stamps (UTC). */
  from: string;
  to: string;
  seconds: number;
  /** Metres of route recorded in it: driven, not surveyed. */
  metres: number;
  /** Why, in the report's words, as far as the logged event says. */
  reason: string;
  /** Whether it was still going on when the mission ended. */
  toEnd: boolean;
}

/** What a coverage row says about the Wi-Fi's own scanning. */
export interface WifiScanning {
  /**
   * Whether every stop in scanning was being logged when the mission was
   * recorded (v2.1.5 on). Without it, no outage listed does not mean none.
   */
  logged: boolean;
  outages: WifiOutage[];
}

/** From a logged fault to what ended it, milliseconds. */
export interface FaultWindow {
  from: number;
  to: number;
  kind: 'SCAN_ERROR' | 'NO_ADAPTER';
  reason: string;
  /** What ended it. A sleep only interrupts it: another window follows. */
  until: 'recovered' | 'stopped' | 'asleep' | 'end';
}

/**
 * How the app writes a radio that stopped scanning (`scan_stalled`) into
 * `mission_events`, and how `reasonOf` knows it again.
 */
export const STALL_DETAIL = 'The Wi-Fi adapter stopped scanning';

/*
  SCAN_ERROR rows from before v2.1.5 that are not faults of the adapter: the
  notice that another adapter was scanning in place of the one in Settings, a
  second START refused, and the message sent with an aborted scan, which has an
  event of its own. The app no longer writes them.
*/
const NOT_A_FAULT = /was not found, so this survey is scanning with|^A scan is already running|^Wi-Fi scan loop stopped/;

/** Whether an event says the Wi-Fi stopped being recorded. */
export function isWifiFault(e: { kind: string; detail?: string | null }): boolean {
  return e.kind === 'NO_ADAPTER' || (e.kind === 'SCAN_ERROR' && !NOT_A_FAULT.test(e.detail ?? ''));
}

function reasonOf(e: { kind: string; detail?: string | null }): string {
  const detail = e.detail ?? '';
  if (e.kind === 'NO_ADAPTER') return 'no Wi-Fi adapter was found';
  if (detail.startsWith(STALL_DETAIL)) return `the${detail.slice(3).replace(/\.\s*$/, '')}`;
  if (/is no longer connected/.test(detail)) return 'the Wi-Fi adapter was disconnected';
  return 'the adapter returned no scan results';
}

/**
 * A fault logged this little before RESUMED belongs to the run it starts: the
 * two are written by different paths, at a second's resolution.
 */
const SAME_START_MS = 2000;

/**
 * Each stretch from a logged fault to its recovery, within the time the survey
 * was running. A PAUSE, or a scan that stopped by itself, ends one: what comes
 * after is a new run, whose own faults are logged again. A sleep suspends it.
 */
export function wifiFaultWindows(events: LoggedEvent[], endMs: number): FaultWindow[] {
  const timed = events
    .map((e, i) => ({ kind: e.kind, detail: e.detail, ms: parseDbTime(e.at)?.getTime() ?? NaN, i }))
    .filter(e => Number.isFinite(e.ms))
    .sort((a, b) => a.ms - b.ms || a.i - b.i);
  const out: FaultWindow[] = [];
  type Open = Pick<FaultWindow, 'from' | 'kind' | 'reason'>;
  let open: Open | null = null;
  /** The fault a stop cut short, and when the survey was started again. */
  let cut: Open | null = null;
  let resumedAt = NaN;
  let stopped = false;
  let asleep = false;
  const close = (to: number, until: FaultWindow['until']) => {
    if (open && !stopped && !asleep && to > open.from) out.push({ ...open, to, until });
  };

  for (const e of timed) {
    if (isWifiFault(e)) {
      cut = null;
      open ??= { from: e.ms, kind: e.kind as FaultWindow['kind'], reason: reasonOf(e) };
    } else if (e.kind === 'SCAN_RECOVERED') {
      close(e.ms, 'recovered');
      /*
        A recovery with no fault since RESUME: the fault from before the pause
        had never ended. Before v2.1.5 a run did not log again a fault the
        last one had logged, and this is all that says so.
      */
      if (!open && cut && !stopped && e.ms > resumedAt) out.push({ ...(cut as Open), from: resumedAt, to: e.ms, until: 'recovered' });
      open = null;
      cut = null;
    } else if (e.kind === 'PAUSED' || e.kind === 'SCAN_ABORTED') {
      close(e.ms, 'stopped');
      if (!stopped) cut = open;
      open = null;
      stopped = true;
      asleep = false;
    } else if (e.kind === 'RESUMED') {
      const current: Open | null = open;
      if (!stopped) {
        close(e.ms, 'stopped');
        cut = current;
        open = null;
      } else if (current) {
        open = e.ms - (current as Open).from <= SAME_START_MS ? { ...(current as Open), from: e.ms } : null;
      }
      stopped = false;
      resumedAt = e.ms;
    } else if (e.kind === 'SUSPENDED') {
      close(e.ms, 'asleep');
      asleep = true;
    } else if (e.kind === 'WOKE') {
      asleep = false;
      if (open) open = { ...(open as Open), from: Math.max((open as Open).from, e.ms) };
    }
  }
  close(endMs, 'end');
  return out;
}

/** A stretch of an outage, milliseconds. */
export interface SilentStretch { from: number; to: number; reason: string; toEnd: boolean }

/**
 * The parts of the fault windows, longer than `thresholdS`, in which nothing
 * was heard and `apart` (the stretches already listed as holding neither a fix
 * nor a reading) says nothing: what no other line of the coverage accounts for.
 * `readings` are the times something was heard, sorted.
 */
export function silentStretches(
  windows: FaultWindow[],
  readings: number[],
  apart: { from: number; to: number }[],
  thresholdS: number,
): SilentStretch[] {
  const longer = (from: number, to: number) => to - from > thresholdS * 1000;
  const out: SilentStretch[] = [];
  for (const w of windows) {
    const heard = readings.filter(t => t > w.from && t < w.to);
    const marks = [w.from, ...heard, w.to];
    for (let i = 1; i < marks.length; i++) {
      if (!longer(marks[i - 1], marks[i])) continue;
      let from = marks[i - 1];
      const end = marks[i];
      const add = (to: number) => {
        if (longer(from, to)) out.push({ from, to, reason: w.reason, toEnd: w.until === 'end' && to === w.to });
      };
      for (const a of apart) {
        if (a.to <= from || a.from >= end) continue;
        add(a.from);
        from = Math.max(from, a.to);
      }
      if (from < end) add(end);
    }
  }
  return out;
}

/**
 * What a frozen coverage row says of the Wi-Fi, or null for a row an earlier
 * version computed, which says nothing of it.
 *
 * Kept as the last entry of `unrecorded_spans`. That column is the JSON list
 * every version writes and every archive carries; the entry has no `from` or
 * `to`, so a version that does not know it leaves it out.
 */
export function wifiScanningOf(unrecordedSpans: string | null | undefined): WifiScanning | null {
  if (!unrecordedSpans) return null;
  let parsed: unknown;
  try { parsed = JSON.parse(unrecordedSpans); } catch { return null; }
  if (!Array.isArray(parsed)) return null;
  const wifi = parsed.find(e => e && typeof e === 'object' && e.wifi && typeof e.wifi === 'object')?.wifi;
  if (!wifi) return null;
  const outages = (Array.isArray(wifi.outages) ? wifi.outages : []).filter((o: any) =>
    o && typeof o.from === 'string' && typeof o.to === 'string' && Number.isFinite(o.seconds) && o.seconds > 0);
  return {
    logged: wifi.logged === true,
    outages: outages.map((o: any): WifiOutage => ({
      from: o.from, to: o.to, seconds: o.seconds,
      metres: Number.isFinite(o.metres) && o.metres > 0 ? o.metres : 0,
      reason: typeof o.reason === 'string' && o.reason ? o.reason : 'the reason was not recorded',
      toEnd: o.toEnd === true,
    })),
  };
}
