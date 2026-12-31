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
 *
 * Some drivers do not say when a scan has finished. With one of those, a radio
 * that stopped without an error and an empty road look alike, and the event
 * says so (`UNSURE_DETAIL`): that time is neither surveyed nor an outage.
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
  /** Not known to be an outage: a working radio on an empty road looks the same. */
  unsure?: boolean;
  /** The clock was set back during it: `seconds` allows for that, the times cannot, and its route is not known. */
  clockBack?: boolean;
}

/** What a coverage row says about the Wi-Fi's own scanning. */
export interface WifiScanning {
  /**
   * Whether every stop in scanning was being logged when the mission was
   * recorded (v2.1.5 on). Without it, no outage listed does not mean none.
   */
  logged: boolean;
  outages: WifiOutage[];
  /** Seconds the computer's clock was set back during the mission, when it was. */
  clockBack?: number;
}

/** From a logged fault to what ended it, milliseconds. */
export interface FaultWindow {
  /** By the clock, as the readings are stamped. */
  from: number;
  to: number;
  /** How long it lasted, a clock set back in between allowed for. */
  lastedMs: number;
  kind: 'SCAN_ERROR' | 'NO_ADAPTER';
  reason: string;
  unsure: boolean;
  /** What ended it. A sleep only interrupts it, and after `changed` it is another kind of fault: another window follows. */
  until: 'recovered' | 'changed' | 'stopped' | 'asleep' | 'end';
  /** The clock was set back in it, by at least this much. */
  clockBackMs: number;
  /** False when by how much is only guessed, from events that run backwards: `lastedMs` is then the least it can be. */
  lengthKnown: boolean;
}

/**
 * How the app writes a radio that stopped scanning (`scan_stalled`) into
 * `mission_events`, and how `reasonOf` knows it again.
 */
export const STALL_DETAIL = 'The Wi-Fi adapter stopped scanning';
/** The same, when the engine cannot tell whether it did. */
export const UNSURE_DETAIL = 'It is not known whether the Wi-Fi adapter was scanning';
/**
 * How the app writes that the computer's clock was set back, and by how much,
 * before the next event. As a SCAN_RECOVERED: `kind` is a closed list
 * (migration 027), and a version that does not know the row reads that one as
 * nothing having happened.
 */
export const CLOCK_DETAIL = "The computer's clock was set back by";

/** Milliseconds, when the event is one of those; otherwise 0. */
export function clockSetBackMs(e: { kind: string; detail?: string | null }): number {
  const m = e.kind === 'SCAN_RECOVERED' && e.detail?.startsWith(CLOCK_DETAIL)
    ? /^ (\d+) s\b/.exec(e.detail.slice(CLOCK_DETAIL.length)) : null;
  return m ? Number(m[1]) * 1000 : 0;
}

const isUnsure = (e: { detail?: string | null }) => !!e.detail?.startsWith(UNSURE_DETAIL);

/*
  SCAN_ERROR rows from before v2.1.5 that are not faults of the adapter: the
  notice that another adapter was scanning in place of the one in Settings, a
  second START refused, and the message sent with an aborted scan, which has an
  event of its own. The app no longer writes them.
*/
const NOT_A_FAULT = /was not found, so this survey is scanning with|^A scan is already running|^Wi-Fi scan loop stopped/;

/** Whether an event says the Wi-Fi stopped being recorded, or may have. */
function isFault(e: { kind: string; detail?: string | null }): boolean {
  return e.kind === 'NO_ADAPTER' || (e.kind === 'SCAN_ERROR' && !NOT_A_FAULT.test(e.detail ?? ''));
}

/** Whether an event says the Wi-Fi stopped being recorded. */
export const isWifiFault = (e: { kind: string; detail?: string | null }): boolean => isFault(e) && !isUnsure(e);

function reasonOf(e: { kind: string; detail?: string | null }): string {
  const detail = e.detail ?? '';
  if (e.kind === 'NO_ADAPTER') return 'no Wi-Fi adapter was found';
  if (isUnsure(e)) return detail.slice(UNSURE_DETAIL.length).replace(/^:\s*|\.\s*$/g, '') || 'nothing was heard';
  if (detail.startsWith(STALL_DETAIL)) return `the${detail.slice(3).replace(/\.\s*$/, '')}`;
  if (/is no longer connected/.test(detail)) return 'the Wi-Fi adapter was disconnected';
  return 'the adapter returned no scan results';
}

/** An event on two clocks: the computer's, and one that never runs back. */
export interface TimedEvent extends LoggedEvent {
  /** The stamp, ms. */
  ms: number;
  /** The same with every setting back so far added, ms: what lengths are measured on. */
  real: number;
  /** How much was added, and how much of that is a guess. */
  back: number;
  guessed: number;
}

/** Stamps are whole seconds, some written by another path: less than this is not a clock set back. */
const CLOCK_SLACK_MS = 2000;

/**
 * The events in the order they were recorded, which is the order they must
 * come in (`mission_events.id`). Sorted by their stamps, a RESUMED written
 * after the clock had been set back came before its PAUSED, and the survey
 * read as paused from there on.
 *
 * The app writes down how far the clock was set back (`clockSetBackMs`). In a
 * mission from before it did, an event stamped before the previous one shows
 * it, and the difference is the least it can have been.
 */
export function eventsInOrder(events: LoggedEvent[]): TimedEvent[] {
  const out: TimedEvent[] = [];
  let back = 0;
  let guessed = 0;
  for (const e of events) {
    const ms = parseDbTime(e.at)?.getTime() ?? NaN;
    if (!Number.isFinite(ms)) continue;
    back += clockSetBackMs(e);
    const before = out[out.length - 1]?.real ?? -Infinity;
    // A sleep is only noticed on waking, and dated from when it began.
    if (before - (ms + back) > CLOCK_SLACK_MS && e.kind !== 'SUSPENDED') {
      const least = before - (ms + back);
      back += least;
      guessed += least;
    }
    out.push({ ...e, ms, real: Math.max(ms + back, before), back, guessed });
  }
  return out;
}

/** The stretches of the clock that may have been gone through twice, ms. */
export function repeatedStretches(events: LoggedEvent[]): { from: number; to: number }[] {
  const timed = eventsInOrder(events);
  return timed.flatMap((e, i) => {
    const by = e.back - (timed[i - 1]?.back ?? 0);
    return by > 0 ? [{ from: (timed[i - 1]?.ms ?? -Infinity) - by, to: e.ms + by }] : [];
  });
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
 * `events` in the order they were recorded (`eventsInOrder`).
 */
export function wifiFaultWindows(events: LoggedEvent[], endMs: number): FaultWindow[] {
  const timed = eventsInOrder(events);
  const out: FaultWindow[] = [];
  type Open = Pick<FaultWindow, 'kind' | 'reason' | 'unsure'> & { since: TimedEvent };
  let open: Open | null = null;
  /** The fault a stop cut short, and when the survey was started again. */
  let cut: Open | null = null;
  let resumed: TimedEvent | null = null;
  let stopped = false;
  let asleep = false;
  const add = ({ since, ...fault }: Open, end: TimedEvent, until: FaultWindow['until']) => {
    const lengthKnown = end.guessed === since.guessed;
    if (end.real <= since.real && lengthKnown) return;
    out.push({
      ...fault, from: since.ms, to: end.ms, until, lengthKnown,
      lastedMs: end.real - since.real, clockBackMs: end.back - since.back,
    });
  };
  const close = (end: TimedEvent, until: FaultWindow['until']) => {
    if (open && !stopped && !asleep) add(open, end, until);
  };

  for (const e of timed) {
    if (clockSetBackMs(e) > 0) continue;
    if (isFault(e)) {
      cut = null;
      const unsure = isUnsure(e);
      const current = open as Open | null;
      if (current && current.unsure !== unsure) {
        close(e, 'changed');
        open = null;
      }
      open ??= { since: e, kind: e.kind as FaultWindow['kind'], reason: reasonOf(e), unsure };
    } else if (e.kind === 'SCAN_RECOVERED') {
      close(e, 'recovered');
      /*
        A recovery with no fault since RESUME: the fault from before the pause
        had never ended. Before v2.1.5 a run did not log again a fault the
        last one had logged, and this is all that says so.
      */
      if (!open && cut && resumed && !stopped) add({ ...(cut as Open), since: resumed }, e, 'recovered');
      open = null;
      cut = null;
    } else if (e.kind === 'PAUSED' || e.kind === 'SCAN_ABORTED') {
      close(e, 'stopped');
      if (!stopped) cut = open;
      open = null;
      stopped = true;
      asleep = false;
    } else if (e.kind === 'RESUMED') {
      const current = open as Open | null;
      if (!stopped) {
        close(e, 'stopped');
        cut = current;
        open = null;
      } else if (current) {
        open = e.real - current.since.real <= SAME_START_MS ? { ...current, since: e } : null;
      }
      stopped = false;
      resumed = e;
    } else if (e.kind === 'SUSPENDED') {
      close(e, 'asleep');
      asleep = true;
    } else if (e.kind === 'WOKE') {
      asleep = false;
      const current = open as Open | null;
      if (current && e.real > current.since.real) open = { ...current, since: e };
    }
  }
  // The mission's end, placed as one more event would be.
  const end = eventsInOrder([...events, { at: new Date(endMs || 0).toISOString(), kind: 'END' }]).pop();
  if (Number.isFinite(endMs) && end) close(end, 'end');
  return out;
}

/** A stretch of an outage, milliseconds. */
export interface SilentStretch {
  from: number; to: number; seconds: number; reason: string; toEnd: boolean; unsure: boolean; clockBack: boolean;
}

/**
 * The parts of the fault windows, longer than `thresholdS`, in which nothing
 * was heard and `apart` (the stretches already listed as holding neither a fix
 * nor a reading) says nothing: what no other line of the coverage accounts for.
 * `readings` are the times something was heard, sorted. A window in which the
 * clock was set back is taken whole: no time in it says which readings are its own.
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
    const said = { reason: w.reason, unsure: w.unsure };
    if (w.clockBackMs > 0) {
      if (longer(0, w.lastedMs)) {
        out.push({ ...said, from: w.from, to: w.to, seconds: w.lastedMs / 1000, toEnd: w.until === 'end', clockBack: true });
      }
      continue;
    }
    const heard = readings.filter(t => t > w.from && t < w.to);
    const marks = [w.from, ...heard, w.to];
    for (let i = 1; i < marks.length; i++) {
      if (!longer(marks[i - 1], marks[i])) continue;
      let from = marks[i - 1];
      const end = marks[i];
      const add = (to: number) => {
        if (longer(from, to)) {
          out.push({ ...said, from, to, seconds: (to - from) / 1000, toEnd: w.until === 'end' && to === w.to, clockBack: false });
        }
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
      ...(o.unsure === true ? { unsure: true } : {}),
      ...(o.clockBack === true ? { clockBack: true } : {}),
    })),
    ...(Number.isFinite(wifi.clockBack) && wifi.clockBack > 0 ? { clockBack: wifi.clockBack } : {}),
  };
}
