/**
 * LOCKON EWAC — Survey coverage
 *
 * The report could say what was found but not where the operator actually went,
 * so "no vulnerable APs on the north side" was indistinguishable from "never
 * drove the north side". That is the first hole a sceptical reader finds.
 *
 * This computes coverage from the GPS track and scan log once, at archive time,
 * and freezes it: the underlying rows can be purged later while the report still
 * has to stand up.
 *
 * What it deliberately reports rather than hides:
 *  - GPS dropouts, as a count and the worst gap. A thin patch of results next to
 *    a 4-minute gap is a coverage limitation, not an absence of networks.
 *  - Fix quality (HDOP, satellites), so a coordinate's precision is auditable.
 *  - Per-band AP counts. Read alongside the adapter capability probe, this is
 *    what lets a reader tell "no 6 GHz networks here" from "this adapter cannot
 *    see 6 GHz".
 *  - Time that recorded nothing, at the start and end of the mission as well as
 *    in the middle, with the reason where one was written down (a pause, a scan
 *    fault, a lost adapter: `mission_events`, migration 024). Gaps used to be
 *    counted only between rows, so a 64-minute drive whose last 36 minutes
 *    recorded nothing was reported as 64 minutes with no gaps.
 *  - Time and route recorded by the GPS while the Wi-Fi was not scanning
 *    (`wifiOutages.ts`, v2.1.5). Driven, not surveyed: it is in neither the
 *    distance nor the area surveyed. Nor is time in which it is not known
 *    whether the Wi-Fi was scanning, which is said apart.
 */
import { getDb } from './database';
import { finiteNumber } from './numbers';
import { parseDbTime, formatLocal, zoneLabel } from './time';
import { bridgeBetween, spikeFlags, GAP_THRESHOLD_SECONDS, JUMP_KMH } from './track';
import {
  clockSetBackMs, eventsInOrder, isWifiFault, repeatedStretches, silentStretches, wifiFaultWindows, wifiScanningOf,
  type LoggedEvent, type WifiOutage, type WifiScanning,
} from './wifiOutages';

/**
 * A stored stamp as milliseconds, NaN when unreadable. All of these are
 * SQLite's zone-less UTC; `new Date()` read them as local, which cancelled out
 * in a difference except across a daylight-saving change.
 */
const dbMs = (stamp: string | null | undefined) => parseDbTime(stamp)?.getTime() ?? NaN;

/**
 * A gap longer than this in the GPS track is treated as a dropout. Defined in
 * `track.ts`, beside the rule both maps break their line by, and re-exported
 * here where it has always been read from.
 */
export { GAP_THRESHOLD_SECONDS };

export interface CoverageRow {
  mission_id: string;
  computed_at: string;
  duration_seconds: number | null;
  /** Route surveyed: neither across a dropout nor, from v2.1.5, during a Wi-Fi outage. */
  distance_metres: number | null;
  point_count: number | null;
  bbox_min_lat: number | null;
  bbox_min_lon: number | null;
  bbox_max_lat: number | null;
  bbox_max_lon: number | null;
  avg_hdop: number | null;
  worst_hdop: number | null;
  avg_satellites: number | null;
  gap_count: number | null;
  max_gap_seconds: number | null;
  gap_threshold_seconds: number;
  aps_2g: number;
  aps_5g: number;
  aps_6g: number;
  aps_unknown_band: number;
  channels_seen: string | null;
  notes: string | null;
  /**
   * Mission time with a fix or a reading no more than `gap_threshold_seconds`
   * away, and the rest. Absent on rows computed before migration 024.
   */
  recorded_seconds?: number | null;
  unrecorded_seconds?: number | null;
  /** JSON `UnrecordedSpan[]`, and from v2.1.5 a last entry `{ wifi: WifiScanning }` (`wifiOf`). */
  unrecorded_spans?: string | null;
}

/** Why a stretch of a mission recorded nothing, as far as the record says. */
export type UnrecordedCause = 'PAUSED' | 'ASLEEP' | 'SCAN_ERROR' | 'NO_ADAPTER' | 'SCAN_ABORTED' | 'UNEXPLAINED';

/** A stretch of a mission with neither a fix nor a reading in it. */
export interface UnrecordedSpan {
  /** Database stamps (UTC), the edges of the stretch. */
  from: string;
  to: string;
  seconds: number;
  /** Where in the mission: before anything was recorded, between records, or after the last. */
  where: 'start' | 'middle' | 'end';
  cause: UnrecordedCause;
  /** When the cause was logged, and whether recording was resumed inside the stretch. */
  causeAt: string | null;
  resumed: boolean;
  /** When recording was resumed (or the computer woke), where it was; absent on rows from before. */
  resumedAt?: string | null;
}

/** The events that explain a stretch with no data, and the ones that end one. */
const STOP_EVENTS: Record<string, UnrecordedCause> = {
  PAUSED: 'PAUSED', SUSPENDED: 'ASLEEP', SCAN_ERROR: 'SCAN_ERROR', NO_ADAPTER: 'NO_ADAPTER', SCAN_ABORTED: 'SCAN_ABORTED',
};
const START_EVENTS = new Set(['RESUMED', 'WOKE', 'SCAN_RECOVERED']);

/**
 * The events that break the route as a bridge however short the stretch
 * (src/lib/track.ts): the operator's PAUSE and RESUME, and the computer going
 * to sleep and waking (migration 027).
 */
export const BRIDGE_EVENTS = ['PAUSED', 'RESUMED', 'SUSPENDED', 'WOKE'] as const;

/**
 * A stretch that recorded nothing at all, neither a fix nor a reading, for at
 * least this long, with no reason logged, is said to look like the computer
 * asleep or the app not running. Surveys from before the app noticed sleep
 * (migration 027) can only show it this way; a scan cycle and the GPS heartbeat
 * between them leave no other ordinary cause of two minutes of total silence.
 */
export const SILENCE_HINT_SECONDS = 120;

/** "45 s", "22 min", "1 h 5 min": how long the computer slept, for a reader. */
export function formatSleep(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} s`;
  const h = Math.floor(s / 3600);
  const m = Math.round((s % 3600) / 60);
  return h > 0 ? `${h} h ${m} min` : `${m} min`;
}

/**
 * "The computer was asleep from 18:51 to 19:14 (22 min); nothing was
 * recorded." Local times, as elsewhere in the report. Milliseconds in.
 */
export function asleepSentence(fromMs: number, toMs: number): string {
  const at = (ms: number) => formatLocal(new Date(ms)).slice(11);
  return `The computer was asleep from ${at(fromMs)} to ${at(toMs)} (${formatSleep((toMs - fromMs) / 1000)}); nothing was recorded.`;
}

/**
 * Each SUSPENDED with the WOKE recorded after it, ms; `to` is NaN when it never
 * woke in the record. Events in the order they were recorded, here and below.
 */
export function sleepsOf(events: LoggedEvent[]): { from: number; to: number }[] {
  const timed = eventsInOrder(events);
  return timed.flatMap((e, i) => (e.kind !== 'SUSPENDED' ? []
    : [{ from: e.ms, to: timed.slice(i).find(w => w.kind === 'WOKE')?.ms ?? NaN }]));
}

/**
 * Each SCAN_ABORTED with the RESUMED recorded after it, ms; `to` is NaN when it
 * was not resumed. `seconds` in between, null when a clock set back hides it.
 */
export function scanStopsOf(events: LoggedEvent[]): { from: number; to: number; seconds: number | null }[] {
  const timed = eventsInOrder(events);
  return timed.flatMap((e, i) => {
    if (e.kind !== 'SCAN_ABORTED') return [];
    const back = timed.slice(i).find(r => r.kind === 'RESUMED');
    return [{ from: e.ms, to: back?.ms ?? NaN, seconds: back && back.guessed === e.guessed ? (back.real - e.real) / 1000 : null }];
  });
}

/** A database stamp from milliseconds, in SQLite's own UTC form. */
const dbStamp = (ms: number) => new Date(ms).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, '');

/**
 * The stretches of `[startMs, endMs]` more than `thresholdS` from any record,
 * the mission's own start and end included, each with the logged reason for it.
 *
 * `records` are the times of every fix and reading, sorted. An event explains a
 * stretch when it was logged inside it or up to `thresholdS` before it began: a
 * pause is pressed, and the scan already in flight still writes its rows. So
 * does a Wi-Fi fault logged earlier and not over when the stretch began, as
 * when the GPS is lost as well partway through an outage. Not one that readings
 * were heard after: `heard` are their times, every record's when not known.
 * `events` in the order they were recorded.
 */
export function unrecordedSpans(
  startMs: number,
  endMs: number,
  records: number[],
  events: LoggedEvent[],
  thresholdS = GAP_THRESHOLD_SECONDS,
  heard: number[] = records,
): UnrecordedSpan[] {
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs < startMs) return [];
  const edges: [number, number, UnrecordedSpan['where']][] = [];
  const inside = records.filter(t => Number.isFinite(t) && t >= startMs && t <= endMs);
  if (inside.length === 0) {
    edges.push([startMs, endMs, 'start']);
  } else {
    edges.push([startMs, inside[0], 'start']);
    for (let i = 1; i < inside.length; i++) edges.push([inside[i - 1], inside[i], 'middle']);
    edges.push([inside[inside.length - 1], endMs, 'end']);
  }
  const timed = events
    .filter(e => (e.kind !== 'SCAN_ERROR' || isWifiFault(e)) && clockSetBackMs(e) === 0)
    .map(e => ({ ...e, ms: dbMs(e.at) }))
    .filter(e => Number.isFinite(e.ms));
  const faults = wifiFaultWindows(events, endMs).filter(w => !w.unsure);
  const out: UnrecordedSpan[] = [];
  for (const [a, b, where] of edges) {
    const seconds = (b - a) / 1000;
    if (!(seconds > thresholdS)) continue;
    const within = (e: { ms: number }) => e.ms >= a - thresholdS * 1000 && e.ms <= b;
    // Sleep first: a scan fault logged as the lid closed is not why nothing was
    // recorded. A sleep is stamped at the engine's last tick, after the last
    // record (a second's slack for rounding) and strictly before the first one
    // on waking, so it explains only the stretch it lies in, never the one
    // that ended just before the lid closed.
    const slept = (e: { ms: number }) => e.ms >= a - 1000 && e.ms < b;
    const stop = timed.find(e => e.kind === 'SUSPENDED' && slept(e))
      ?? timed.find(e => e.kind !== 'SUSPENDED' && STOP_EVENTS[e.kind] && within(e));
    const fault = stop ? undefined : faults.find(w => w.from <= a && w.to > a
      && !heard.some(t => t > w.from + thresholdS * 1000 && t <= a));
    if (fault) {
      const over = fault.until === 'recovered' && fault.to <= b + thresholdS * 1000;
      out.push({
        from: dbStamp(a), to: dbStamp(b), seconds: Math.round(seconds), where,
        cause: fault.kind, causeAt: dbStamp(fault.from),
        resumed: over, resumedAt: over ? dbStamp(fault.to) : null,
      });
      continue;
    }
    const start = stop
      ? timed.slice(timed.indexOf(stop)).find(e => START_EVENTS.has(e.kind) && e.ms <= b + thresholdS * 1000)
      : undefined;
    out.push({
      from: dbStamp(a), to: dbStamp(b), seconds: Math.round(seconds), where,
      cause: stop ? STOP_EVENTS[stop.kind] : 'UNEXPLAINED',
      causeAt: stop ? stop.at : null,
      resumed: !!start,
      resumedAt: start ? start.at : null,
    });
  }
  return out;
}

/**
 * The key in `maintenance_flags` holding when this database was first opened by
 * a version that logs every stop in Wi-Fi scanning (v2.1.5). See `database.ts`.
 */
const WIFI_FAULTS_LOGGED_FROM = 'wifi_faults_logged_from';

/** Whether a mission started at `startMs` was recorded by such a version. */
async function wifiFaultsLogged(startMs: number): Promise<boolean> {
  try {
    const db = await getDb();
    const rows = await db.select<{ value: string }[]>(
      'SELECT value FROM maintenance_flags WHERE key = $1', [WIFI_FAULTS_LOGGED_FROM]);
    const from = dbMs(rows[0]?.value);
    return Number.isFinite(from) && startMs >= from;
  } catch {
    return false;
  }
}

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
 * Compute coverage for a mission and store it.
 *
 * Distance deliberately skips the leg across a dropout: a straight line drawn
 * over a 4-minute GPS outage is not distance that was surveyed, and counting it
 * would overstate coverage in the report. Nor does it count what was driven
 * while the Wi-Fi was not scanning, which is stated beside it.
 */
export async function computeAndStoreCoverage(missionId: string): Promise<CoverageRow | null> {
  const db = await getDb();

  const rows = await db.select<{ latitude: number; longitude: number; timestamp: string; hdop: number | null }[]>(
    `SELECT latitude, longitude, timestamp, hdop FROM gps_logs
     WHERE mission_id = $1 AND latitude IS NOT NULL AND longitude IS NOT NULL
     ORDER BY timestamp ASC, id ASC`,
    [missionId]
  );
  // Read here as well as below: a PAUSE between two fixes is not travel either,
  // however short (the maps draw it as a bridge, src/lib/track.ts), nor is a sleep.
  const events = await db.select<LoggedEvent[]>(
    'SELECT at, kind, detail FROM mission_events WHERE mission_id = $1 ORDER BY id ASC', [missionId]);
  /** How far the clock was set back meanwhile, as written down: the stamps alone make the mission that much shorter. */
  const clockBack = events.reduce((ms, e) => ms + clockSetBackMs(e), 0) / 1000;
  const pauses = events
    .filter(e => (BRIDGE_EVENTS as readonly string[]).includes(e.kind))
    .map(e => dbMs(e.at))
    .filter(Number.isFinite);
  /*
    An isolated impossible position is not ground covered: left out of the
    distance and the area, as both maps leave it out of the line
    (`spikeFlags`). The row stays, and is counted among the fixes recorded.
  */
  const spike = spikeFlags({
    coords: rows.map(r => [r.longitude, r.latitude] as [number, number]),
    times: rows.map(r => dbMs(r.timestamp)),
    pauses,
  });
  const track = rows.filter((_, i) => !spike[i]);
  const spikes = rows.length - track.length;

  // Duration from the mission record, falling back to the track's own span.
  const mission = await db.select<{ start_time: string; end_time: string | null; end_reason: string | null; is_simulated: number | null }[]>(
    `SELECT start_time, end_time, end_reason, is_simulated FROM missions WHERE id = $1`, [missionId]);
  let duration: number | null = null;
  let startMs = NaN, endMs = NaN;
  if (mission.length) {
    startMs = dbMs(mission[0].start_time);
    endMs = mission[0].end_time
      ? dbMs(mission[0].end_time)
      : (rows.length ? dbMs(rows[rows.length - 1].timestamp) : NaN);
    const lasted = Math.round((endMs - startMs) / 1000 + clockBack);
    if (Number.isFinite(lasted) && lasted >= 0) duration = lasted;
  }

  /*
    Recorded and unrecorded time: every fix and every reading, against the
    mission's whole span, with the reason for each stretch that has neither
    where one was logged (`mission_events`). Then the stretches the GPS did
    record while a logged fault kept the Wi-Fi from scanning.
  */
  let spans: UnrecordedSpan[] = [];
  let unrecorded: number | null = null;
  let recorded: number | null = null;
  let wifi: WifiScanning | null = null;
  let silent: ReturnType<typeof silentStretches> = [];
  /** Faults whose length the record does not hold: the clock was set back before they were over. */
  let unmeasured: ReturnType<typeof wifiFaultWindows> = [];
  if (duration !== null) {
    // Each second once from `scan_logs`: every network heard in one scan shares
    // its time, and a repeated time adds nothing to a gap. A 338,460-reading
    // mission sent 338,460 rows here, and has 19,758 distinct times.
    const times = await db.select<{ t: string; heard: number }[]>(
      `SELECT timestamp AS t, 0 AS heard FROM gps_logs WHERE mission_id = $1
       UNION ALL
       SELECT DISTINCT timestamp AS t, 1 AS heard FROM scan_logs WHERE mission_id = $1`,
      [missionId]
    );
    const timed = times
      .map(r => ({ ms: dbMs(r.t), heard: Number(r.heard) === 1 }))
      .filter(r => Number.isFinite(r.ms))
      .sort((a, b) => a.ms - b.ms);
    const heard = timed.filter(r => r.heard).map(r => r.ms);
    spans = unrecordedSpans(startMs, endMs, timed.map(r => r.ms), events, GAP_THRESHOLD_SECONDS, heard);
    unrecorded = spans.reduce((sum, sp) => sum + sp.seconds, 0);
    recorded = Math.max(0, duration - unrecorded);

    /*
      Where the clock was gone through twice, a reading's time does not say
      which time round it was heard, so it takes nothing out of an outage. Nor
      does the mission's end lie after everything in it.
    */
    const repeated = repeatedStretches(events);
    const windows = wifiFaultWindows(events, endMs).map(w => (repeated.length > 0 ? w
      : { ...w, from: Math.max(w.from, startMs), to: Math.min(w.to, endMs) }));
    silent = silentStretches(windows,
      heard.filter(t => !repeated.some(r => t >= r.from && t <= r.to)),
      spans.map(sp => ({ from: dbMs(sp.from), to: dbMs(sp.to) })), GAP_THRESHOLD_SECONDS);
    unmeasured = windows.filter(w => !w.lengthKnown);
    wifi = {
      // The simulator has no adapter to lose.
      logged: Number(mission[0].is_simulated) === 1 || await wifiFaultsLogged(startMs),
      outages: silent.map(s => ({
        from: dbStamp(s.from), to: dbStamp(s.to), seconds: Math.round(s.seconds),
        metres: 0, reason: s.reason, toEnd: s.toEnd,
        ...(s.unsure ? { unsure: true } : {}), ...(s.clockBack ? { clockBack: true } : {}),
      })),
      ...(clockBack > 0 ? { clockBack } : {}),
    };
  }
  /** Which outage a moment lies in, or -1. */
  const outageAt = (ms: number) => silent.findIndex(s =>
    !s.clockBack && ms > s.from && (ms < s.to || (s.toEnd && ms === s.to)));

  let distance = 0;
  /** Metres of route recorded on a fix with HDOP over 2, and on any stated HDOP. */
  let poorFixM = 0;
  let hdopKnownM = 0;
  let gapCount = 0;
  let maxGap = 0;
  let minLat: number | null = null, maxLat: number | null = null;
  let minLon: number | null = null, maxLon: number | null = null;

  for (let i = 0; i < track.length; i++) {
    const p = track[i];
    // "An absence of findings inside the area is a result": not where nobody listened.
    if (outageAt(dbMs(p.timestamp)) < 0) {
      minLat = minLat === null ? p.latitude : Math.min(minLat, p.latitude);
      maxLat = maxLat === null ? p.latitude : Math.max(maxLat, p.latitude);
      minLon = minLon === null ? p.longitude : Math.min(minLon, p.longitude);
      maxLon = maxLon === null ? p.longitude : Math.max(maxLon, p.longitude);
    }

    if (i === 0) continue;
    const prev = track[i - 1];
    const dt = (dbMs(p.timestamp) - dbMs(prev.timestamp)) / 1000;

    if (Number.isFinite(dt) && dt > GAP_THRESHOLD_SECONDS) {
      gapCount++;
      maxGap = Math.max(maxGap, Math.round(dt));
      continue; // do not count distance across a dropout
    }
    if (bridgeBetween(dbMs(prev.timestamp), dbMs(p.timestamp), pauses) === 'pause') continue;
    const leg = haversine(prev.latitude, prev.longitude, p.latitude, p.longitude);
    // A leg belongs to an outage, or to a stretch not known to be one, when its middle does.
    const outage = outageAt((dbMs(prev.timestamp) + dbMs(p.timestamp)) / 2);
    if (outage >= 0) wifi!.outages[outage].metres += leg;
    else distance += leg;
    // A leg is as good as the fix that ended it.
    if (typeof p.hdop === 'number' && p.hdop > 0) {
      hdopKnownM += leg;
      if (p.hdop > 2) poorFixM += leg;
    }
  }

  for (const o of wifi?.outages ?? []) o.metres = Math.round(o.metres);

  /*
    The ends of the track are gaps too, by the same rule as the middle.

    Only gaps between fixes were counted, so the time from START to the first
    fix and from the last fix to END MISSION could not be seen at all: a drive
    whose fixes stopped 36 minutes before it was ended reported no gaps. A
    stretch before the mission started (a track recorded against a start time
    written later) is not a gap and is skipped.
  */
  if (duration !== null && rows.length > 0) {
    const lead = (dbMs(rows[0].timestamp) - startMs) / 1000;
    const trail = (endMs - dbMs(rows[rows.length - 1].timestamp)) / 1000;
    for (const edge of [lead, trail]) {
      if (Number.isFinite(edge) && edge > GAP_THRESHOLD_SECONDS) {
        gapCount++;
        maxGap = Math.max(maxGap, Math.round(edge));
      }
    }
  }

  // Fix quality, now that scan_logs actually stores it.
  //
  // INDEXED BY, here and for the channels below: a whole mission is read in the
  // order it was written through `idx_scan_mission_time`. Left to itself the
  // planner took `idx_scan_mission_bssid` and visited the table one network at
  // a time: 0.8-1.4 s for this on a made-up 338,460-reading mission, 0.1-0.2 s
  // this way.
  const quality = await db.select<{ avg_hdop: number | null; worst_hdop: number | null; avg_sats: number | null }[]>(
    `SELECT AVG(hdop) as avg_hdop, MAX(hdop) as worst_hdop, AVG(satellites) as avg_sats
     FROM scan_logs INDEXED BY idx_scan_mission_time WHERE mission_id = $1 AND hdop IS NOT NULL`,
    [missionId]
  );

  // Band breakdown over the distinct APs seen on this mission.
  const bands = await db.select<{ band: string | null; n: number }[]>(
    `SELECT a.band as band, COUNT(DISTINCT a.bssid) as n
     FROM access_points a
     JOIN (SELECT DISTINCT bssid FROM scan_logs WHERE mission_id = $1) m ON a.bssid = m.bssid
     GROUP BY a.band`,
    [missionId]
  );
  const bandCount = (name: string) => bands.find(b => (b.band || '') === name)?.n ?? 0;
  /*
    Everything that is not one of the three named bands, including NULL.

    This was `bands.filter(b => !b.band)`, which counted only NULL. The four
    stored counters are printed together as a breakdown of the access points
    seen, so a band string outside the vocabulary — one stored by an older
    build, or by an enrichment path that reported "5 GHz" rather than "5G" —
    appeared in none of them, and the four numbers quietly failed to add up to
    the access-point count beside them. Derived by subtraction so they always
    reconcile, whatever ends up in the column.
  */
  const totalAps = bands.reduce((a, b) => a + b.n, 0);
  const unknownBand = totalAps - bandCount('2.4G') - bandCount('5G') - bandCount('6G');

  const channels = await db.select<{ channel: number }[]>(
    `SELECT DISTINCT channel FROM scan_logs INDEXED BY idx_scan_mission_time
     WHERE mission_id = $1 AND channel IS NOT NULL ORDER BY channel`,
    [missionId]
  );

  const notes: string[] = [];
  if (rows.length === 0) notes.push('No GPS track was recorded for this mission; spatial coverage cannot be established.');
  /*
    Each time the computer slept, in so many words (migration 027). The stretch
    is also listed below as unrecorded, with this as its reason.
  */
  for (const s of sleepsOf(events)) {
    notes.push(Number.isFinite(s.to)
      ? asleepSentence(s.from, s.to)
      : `The computer went to sleep at ${formatLocal(new Date(s.from)).slice(11)} and the record does not say when it woke; nothing was recorded meanwhile.`);
  }
  /*
    Each time the scan stopped by itself: the engine died, or its loop did. The
    survey resumes within seconds of an engine restart (v2.1.5), which is less
    than the shortest stretch listed as unrecorded, so it is said here.
  */
  for (const s of scanStopsOf(events)) {
    const at = (ms: number) => formatLocal(new Date(ms)).slice(11);
    notes.push(Number.isFinite(s.to)
      ? `The scan stopped by itself at ${at(s.from)} and was resumed at ${at(s.to)} (${s.seconds === null
        ? 'the clock was set back meanwhile, so how long that was is not known' : formatSleep(s.seconds)}); nothing was recorded in between.`
      : `The scan stopped by itself at ${at(s.from)} and was not resumed; nothing was recorded after that.`);
  }
  if (clockBack > 0) {
    notes.push(`The computer's clock was set back during this mission, by ${formatSleep(clockBack)} in all. The mission's length and the Wi-Fi outages' allow for it. Times from before and after it overlap, so the route and distance near it are approximate, and a stretch that recorded nothing then may not be listed.`);
  }
  for (const w of unmeasured) {
    notes.push(`From ${formatLocal(new Date(w.from)).slice(11)} ${w.unsure
      ? 'it is not known whether the Wi-Fi was scanning' : `the Wi-Fi was not scanning (${w.reason})`}, and the computer's clock was set back before that was over, so how long it lasted is not known. What was passed then may not have been surveyed.`);
  }
  if (spikes > 0) {
    notes.push(`${spikes} isolated GPS position(s) implying over ${JUMP_KMH} km/h out and back were left out of the distance and the drawn route; the recorded rows are kept.`);
  }
  if (gapCount > 0) notes.push(`${gapCount} gap(s) over ${GAP_THRESHOLD_SECONDS}s in the GPS track, counting the time before the first fix and after the last; the longest was ${maxGap}s. Distance across gaps is excluded.`);
  if (duration && unrecorded) {
    notes.push(`${formatSpan(unrecorded)} of the ${formatSpan(duration)} mission (${Math.round((100 * unrecorded) / duration)}%) recorded neither a fix nor a reading.`);
  }
  if (!quality[0]?.avg_hdop) notes.push('No HDOP was recorded, so positional precision cannot be stated.');
  /*
    How much of the route itself was drawn on a poor fix (migration 026: the
    route's own rows carry HDOP now). Said only when some of it was, and only
    of the stretch whose HDOP is known.
  */
  if (poorFixM > 0 && hdopKnownM > 0) {
    notes.push(`${Math.round((100 * poorFixM) / hdopKnownM)}% of the route (${Math.round(poorFixM)} m of ${Math.round(hdopKnownM)} m with a stated HDOP) was recorded on a fix with HDOP over 2, where a position can be off by 10 m or more.`);
  }
  if (mission[0]?.end_reason === 'INTERRUPTED') {
    notes.push('This mission was never ended with END MISSION (the app was closed or restarted mid-survey). Its end, and so its duration, is taken from the last recorded observation.');
  }

  await db.execute(
    `INSERT INTO mission_coverage (
       mission_id, computed_at, duration_seconds, distance_metres, point_count,
       bbox_min_lat, bbox_min_lon, bbox_max_lat, bbox_max_lon,
       avg_hdop, worst_hdop, avg_satellites,
       gap_count, max_gap_seconds, gap_threshold_seconds,
       aps_2g, aps_5g, aps_6g, aps_unknown_band, channels_seen, notes,
       recorded_seconds, unrecorded_seconds, unrecorded_spans
     ) VALUES ($1,datetime('now'),$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)
     ON CONFLICT(mission_id) DO UPDATE SET
       computed_at = datetime('now'),
       duration_seconds = excluded.duration_seconds,
       distance_metres = excluded.distance_metres,
       point_count = excluded.point_count,
       bbox_min_lat = excluded.bbox_min_lat, bbox_min_lon = excluded.bbox_min_lon,
       bbox_max_lat = excluded.bbox_max_lat, bbox_max_lon = excluded.bbox_max_lon,
       avg_hdop = excluded.avg_hdop, worst_hdop = excluded.worst_hdop,
       avg_satellites = excluded.avg_satellites,
       gap_count = excluded.gap_count, max_gap_seconds = excluded.max_gap_seconds,
       aps_2g = excluded.aps_2g, aps_5g = excluded.aps_5g, aps_6g = excluded.aps_6g,
       aps_unknown_band = excluded.aps_unknown_band,
       channels_seen = excluded.channels_seen, notes = excluded.notes,
       recorded_seconds = excluded.recorded_seconds,
       unrecorded_seconds = excluded.unrecorded_seconds,
       unrecorded_spans = excluded.unrecorded_spans`,
    [
      missionId, duration, Math.round(distance), rows.length,
      minLat, minLon, maxLat, maxLon,
      quality[0]?.avg_hdop ?? null, quality[0]?.worst_hdop ?? null, quality[0]?.avg_sats ?? null,
      // `?? null`, not `|| null`: a longest-gap of 0 means the track had no
      // dropouts, which is the good result and the one worth recording. `||`
      // stored it as "not computed", so a clean track and an uncomputed one
      // read identically in the report's coverage table.
      gapCount, maxGap ?? null, GAP_THRESHOLD_SECONDS,
      bandCount('2.4G'), bandCount('5G'), bandCount('6G'), unknownBand,
      JSON.stringify(channels.map(c => c.channel)),
      notes.join(' ') || null,
      recorded, unrecorded, duration === null ? null : JSON.stringify([...spans, { wifi }]),
    ]
  );

  return getCoverage(missionId);
}

export async function getCoverage(missionId: string): Promise<CoverageRow | null> {
  const db = await getDb();
  const rows = await db.select<CoverageRow[]>(
    `SELECT * FROM mission_coverage WHERE mission_id = $1`, [missionId]);
  return rows[0] ?? null;
}

/** "1h 3m", "36m", "45s": a length of time for a reader. */
export function formatSpan(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h > 0 ? `${h}h ${m}m` : `${m}m`;
}

/** The stored spans, or none when the column is absent or unreadable. */
export function spansOf(c: CoverageRow | null): UnrecordedSpan[] {
  if (!c?.unrecorded_spans) return [];
  try {
    const parsed = JSON.parse(c.unrecorded_spans);
    return Array.isArray(parsed) ? parsed.filter(sp => sp && typeof sp.from === 'string' && typeof sp.to === 'string') : [];
  } catch {
    return [];
  }
}

/** What the row says of the Wi-Fi's own scanning; null for a row from before v2.1.5. */
export function wifiOf(c: CoverageRow | null): WifiScanning | null {
  return wifiScanningOf(c?.unrecorded_spans);
}

/**
 * Time and route recorded while the Wi-Fi was not scanning or, with `unsure`,
 * while it is not known whether it was.
 */
export function outageTotals(c: CoverageRow | null, unsure = false): { seconds: number; metres: number; outages: WifiOutage[] } {
  const outages = (wifiOf(c)?.outages ?? []).filter(o => (o.unsure === true) === unsure);
  return {
    seconds: outages.reduce((n, o) => n + o.seconds, 0),
    metres: outages.reduce((n, o) => n + o.metres, 0),
    outages,
  };
}

/** "13.34 km", "850 m". */
export const formatMetres = (m: number) => (m >= 1000 ? `${(m / 1000).toFixed(2)} km` : `${Math.round(m)} m`);

/** "18:47" in the machine's zone; the full date when the stamp is unreadable is not invented. */
const clock = (stamp: string | null | undefined) => {
  const d = parseDbTime(stamp);
  return d ? formatLocal(d).slice(11) : 'an unrecorded time';
};

/**
 * One unrecorded stretch in words: when, how long, and why as far as the record
 * says. No colon before the times, because the report splits each line into a
 * label and a value at the first colon.
 */
export function describeSpan(sp: UnrecordedSpan): string {
  const from = parseDbTime(sp.from);
  const when = `${clock(sp.from)} to ${clock(sp.to)}${from ? ` ${zoneLabel(from)}` : ''} (${formatSpan(sp.seconds)})`;
  const tail = sp.where === 'end' ? ' and not resumed before the mission ended' : '';
  switch (sp.cause) {
    case 'PAUSED':
      return `${when}, paused by the operator at ${clock(sp.causeAt)}${sp.resumed ? '' : tail}`;
    case 'SCAN_ERROR':
      return `${when}, the adapter returned no scan results from ${clock(sp.causeAt)}${sp.resumed ? '' : tail}`;
    case 'NO_ADAPTER':
      return `${when}, no Wi-Fi adapter was found from ${clock(sp.causeAt)}${sp.resumed ? '' : tail}`;
    case 'SCAN_ABORTED':
      return `${when}, the scan stopped by itself at ${clock(sp.causeAt)}${sp.resumed ? '' : tail}`;
    case 'ASLEEP': {
      const went = parseDbTime(sp.causeAt)?.getTime();
      const came = parseDbTime(sp.resumedAt)?.getTime();
      return went !== undefined && came !== undefined
        ? `${when}, the computer was asleep from ${clock(sp.causeAt)} to ${clock(sp.resumedAt)} (${formatSleep((came - went) / 1000)}); nothing was recorded`
        : `${when}, the computer went to sleep at ${clock(sp.causeAt)}${sp.where === 'end' ? ' and did not wake before the mission ended' : ''}; nothing was recorded`;
    }
    default:
      return sp.where === 'start'
        ? `${when}, between the start of the mission and the first fix or reading; no pause or fault was logged`
        : sp.where === 'end'
          ? `${when}, between the last fix or reading and the end of the mission; no pause or fault was logged`
          /*
            Neither the GPS nor the Wi-Fi recorded anything, for minutes, and
            nothing was logged: what that looks like is the computer asleep or
            the app not running. Said as a likeness, not a finding -- surveys
            from before migration 027 cannot tell, and this is how one of them
            shows a 22-minute lid-closed sleep.
          */
          : sp.seconds >= SILENCE_HINT_SECONDS
            ? `${when}, no pause or fault was logged; neither a fix nor a reading was recorded, as when the computer is asleep or the app is not running`
            : `${when}, no pause or fault was logged`;
  }
}

/** "18:47 to 19:07 UTC+07:00 (20m)": when an outage was. */
export function outageTimes(o: WifiOutage): string {
  const from = parseDbTime(o.from);
  return `${clock(o.from)} to ${clock(o.to)}${from ? ` ${zoneLabel(from)}` : ''} (${formatSpan(o.seconds)})`;
}

/**
 * One Wi-Fi outage in words: when, why, and what was driven in it. No colon
 * before the times, as in `describeSpan`.
 */
export function describeOutage(o: WifiOutage): string {
  return `${outageTimes(o)}, ${o.reason}${o.toEnd ? ', and the mission ended before it was back' : ''}; `
    + (o.clockBack
      ? "the computer's clock was set back during it, so the times do not show how long it was, nor which part of the route it covers; nothing there was surveyed"
      : o.metres > 0
      ? `the ${formatMetres(o.metres)} of route recorded then was driven but not surveyed`
      : 'nothing there was surveyed');
}

/**
 * The time in which it is not known whether the Wi-Fi was scanning, in words,
 * or null without any. One sentence for all of it: with a driver that does not
 * say when a scan is done, every quiet road adds a stretch.
 */
export function describeUnsure(c: CoverageRow | null): string | null {
  const { seconds, metres, outages } = outageTotals(c, true);
  if (outages.length === 0) return null;
  const shown = outages.slice(0, 6).map(outageTimes).join(', ')
    + (outages.length > 6 ? ` and ${outages.length - 6} more` : '');
  return `not known for ${formatSpan(seconds)}, ${shown}: ${[...new Set(outages.map(o => o.reason))].join('; ')}. `
    + 'Either there were no networks in range or the adapter had stopped. '
    + (metres > 0
      ? `The ${formatMetres(metres)} of route recorded then is not counted as surveyed`
      : 'What was passed then is not counted as surveyed');
}

/** The numeric figures `formatCoverage` does arithmetic or `.toFixed` on. */
const COVERAGE_FIGURES = [
  'duration_seconds', 'distance_metres', 'point_count', 'bbox_min_lat', 'bbox_min_lon',
  'bbox_max_lat', 'bbox_max_lon', 'avg_hdop', 'worst_hdop', 'avg_satellites', 'gap_count',
  'max_gap_seconds', 'recorded_seconds', 'unrecorded_seconds',
] as const;

/**
 * Human-readable coverage lines for the report. Honest about what is missing.
 * `simulated`: the simulator has no adapter to stop, whatever version it ran in.
 */
export function formatCoverage(row: CoverageRow | null, sixGhzNote?: string | null, simulated = false): string[] {
  if (!row) return ['No coverage data was recorded for this operation.'];
  /*
    The figures as numbers, whatever the row holds.

    A frozen coverage row travels inside an archive, and an archive imported
    before imports were checked could carry "13.7" or "bad" where a number
    belongs. `.toFixed` on a string threw, and the merged PDF export that
    included it failed. Text that reads as a number is taken as one; anything
    else is treated as not recorded.
  */
  const c: CoverageRow = { ...row };
  for (const key of COVERAGE_FIGURES) {
    if ((row as any)[key] != null) (c as any)[key] = finiteNumber((row as any)[key]);
  }

  const lines: string[] = [];
  const logged = simulated || wifiOf(c)?.logged === true;
  const down = outageTotals(c);
  const unsure = outageTotals(c, true);
  if (c.distance_metres != null) {
    lines.push(`Distance surveyed: ${formatMetres(c.distance_metres)}${down.metres > 0
      ? `; another ${formatMetres(down.metres)} was driven while the Wi-Fi was not scanning` : ''}${unsure.metres > 0
      ? `; another ${formatMetres(unsure.metres)} was driven while it is not known whether the Wi-Fi was scanning` : ''}`);
  }
  if (c.duration_seconds != null) {
    const h = Math.floor(c.duration_seconds / 3600);
    const m = Math.floor((c.duration_seconds % 3600) / 60);
    lines.push(`Duration: ${h > 0 ? `${h}h ` : ''}${m}m`);
  }
  /*
    Recorded against unrecorded, and each stretch that recorded nothing with
    its reason. Rows computed before migration 024 have none of these and print
    as they did.
  */
  if (c.duration_seconds != null && c.recorded_seconds != null && c.unrecorded_seconds != null) {
    const duration = c.duration_seconds;
    const pct = (s: number) => (duration > 0 ? Math.round((100 * s) / duration) : 0);
    const without = `no stretch longer than ${c.gap_threshold_seconds}s without a fix or a reading`;
    if (c.unrecorded_seconds > 0 || down.seconds > 0 || unsure.seconds > 0) {
      lines.push(`Time recorded: ${[
        `${formatSpan(Math.max(0, c.recorded_seconds - down.seconds - unsure.seconds))} of ${formatSpan(duration)}`,
        c.unrecorded_seconds > 0
          ? `${formatSpan(c.unrecorded_seconds)} (${pct(c.unrecorded_seconds)}%) recorded neither a fix nor a reading` : '',
        down.seconds > 0
          ? `${formatSpan(down.seconds)} (${pct(down.seconds)}%) recorded the route only, with the Wi-Fi not scanning` : '',
        unsure.seconds > 0
          ? `${formatSpan(unsure.seconds)} (${pct(unsure.seconds)}%) recorded the route only, and it is not known whether the Wi-Fi was scanning` : '',
      ].filter(Boolean).join('; ')}`);
    } else {
      lines.push(logged && !wifiOf(c)?.clockBack ? `Time recorded: all of it (${without})` : `Time recorded: ${without}`);
    }
    for (const sp of spansOf(c)) lines.push(`Unrecorded stretch: ${describeSpan(sp)}`);
    for (const o of down.outages) lines.push(`Wi-Fi outage: ${describeOutage(o)}`);
    const quiet = describeUnsure(c);
    if (quiet) lines.push(`Wi-Fi scanning: ${quiet}`);
    if (!logged) {
      lines.push(`Wi-Fi scanning: not known throughout. This survey is from before v2.1.5, the first version to log every time the adapter stopped scanning while the GPS carried on, so ground driven that way ${down.outages.length ? 'may be missing above' : 'would count here as surveyed'}`);
    }
  }
  if (c.point_count != null) lines.push(`GPS fixes recorded: ${c.point_count}`);
  if (c.bbox_min_lat != null && c.bbox_max_lat != null) {
    lines.push(`Area surveyed: ${c.bbox_min_lat.toFixed(5)}, ${c.bbox_min_lon?.toFixed(5)} to ${c.bbox_max_lat.toFixed(5)}, ${c.bbox_max_lon?.toFixed(5)}`);
  }
  if (c.avg_hdop != null) {
    lines.push(`Positional quality: average HDOP ${c.avg_hdop.toFixed(2)}${c.worst_hdop != null ? `, worst ${c.worst_hdop.toFixed(2)}` : ''}`);
  } else {
    lines.push('Positional quality: not recorded');
  }
  if (c.avg_satellites != null) lines.push(`Average satellites: ${c.avg_satellites.toFixed(1)}`);

  const counted = c.recorded_seconds != null ? ', counting the time before the first fix and after the last' : '';
  if ((c.gap_count ?? 0) > 0) {
    lines.push(`GPS dropouts: ${c.gap_count} (longest ${c.max_gap_seconds}s${counted}) — areas covered during a dropout are not represented`);
  } else {
    lines.push('GPS dropouts: none');
  }

  lines.push(`Access points by band: ${c.aps_2g} on 2.4 GHz, ${c.aps_5g} on 5 GHz, ${c.aps_6g} on 6 GHz${sixGhzNote ? ` (${sixGhzNote})` : ''}${c.aps_unknown_band ? `, ${c.aps_unknown_band} band unknown` : ''}`);

  try {
    const chans: number[] = JSON.parse(c.channels_seen || '[]');
    if (chans.length) lines.push(`Channels observed: ${chans.join(', ')}`);
  } catch { /* channels_seen malformed — omit rather than guess */ }

  if (c.notes) lines.push(`Coverage notes: ${c.notes}`);
  return lines;
}
