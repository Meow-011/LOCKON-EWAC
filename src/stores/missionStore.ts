/** LOCKON EWAC — Mission & Scan Data State */
import { create } from 'zustand';
import { useEngineStore } from './engineStore';
import type { Mission, AccessPoint, ScanLog } from '../types/models';
import { isHighRiskAp } from '../lib/apRisk';
import { estimateFields } from '../lib/estimateFields';
import { resolveDevices } from '../lib/devices';

/**
 * Location estimation lives in src/lib/localization.ts.
 *
 * It was moved out of this store because it is numerical code that needed
 * testing against known ground truth — and when it was tested, the weighted
 * centroid turned out to be mathematically unable to leave the surveyed road,
 * the trilateration solver was stopping at two thirds of its correction, and
 * part of every trilaterated coordinate was derived from a hash of the BSSID.
 * A state container is the wrong place for that to hide.
 *
 * Re-exported here so existing importers keep working.
 */
export type { Observation, LocationEstimate, LocationMethod } from '../lib/localization';
export {
  estimateLocation,
  estimateBayesian,
  estimateTrilateration,
  estimateTrackPosition,
  estimatePeak,
  assessGeometry,
  mergeObservation,
  selectDiverse,
  radiusToConfidence,
} from '../lib/localization';

import {
  estimateLocation,
  fixHdopOf,
  mergeObservation,
  readingCount,
  HISTORY_CAP,
  type Observation,
  type LocationEstimate,
  type LocationMethod,
} from '../lib/localization';

/**
 * Sightings retained per AP during a live sweep.
 *
 * Raised from 20. The old cap also selected the wrong points — strongest first,
 * which discards the distant weak readings that tell the model how far away the
 * transmitter is. Measured effect at a cap of 20 with that rule: the retained
 * signal range collapsed from 23 dB to 9 dB and the error nearly doubled.
 * selectDiverse now keeps the spread, so a larger cap costs little.
 */
const LIVE_HISTORY_CAP = HISTORY_CAP;

/** How often the expensive estimators may re-run for one AP, in milliseconds. */
const REESTIMATE_INTERVAL_MS = 2000;
/** ...or immediately once this many new sightings have accumulated. */
const REESTIMATE_EVERY_N_OBSERVATIONS = 8;

/**
 * Milliseconds of estimation allowed per second of live scanning.
 *
 * A per-AP time throttle is not enough on its own: the cost scales with how many
 * access points are in range, and a dense city block is exactly where the rig
 * is busiest. Measured at 6 ms per grid search, 200 access points refreshed
 * every 2 s would take half a core continuously, on the same thread that draws
 * the map.
 *
 * A budget bounds the work no matter how many APs are in range. When it runs
 * out, the remaining access points keep the position they already had and get
 * refreshed on a later batch — their true position is not moving.
 */
const ESTIMATE_BUDGET_MS_PER_SECOND = 60;

let budgetWindowStart = 0;
let budgetSpentMs = 0;

function takeEstimateBudget(): boolean {
  const now = Date.now();
  if (now - budgetWindowStart >= 1000) {
    budgetWindowStart = now;
    budgetSpentMs = 0;
  }
  return budgetSpentMs < ESTIMATE_BUDGET_MS_PER_SECOND;
}

function chargeEstimateBudget(ms: number) {
  budgetSpentMs += ms;
}

/**
 * Throttle the costly estimators.
 *
 * The grid search runs a few thousand likelihood evaluations. Re-running it for
 * every access point on every scan batch is what made the dashboard stutter
 * with a busy spectrum; the position barely moves between consecutive sightings
 * anyway. Cheap estimators are never throttled.
 */
function shouldReestimate(
  method: LocationMethod,
  historyLength: number,
  readings: number,
  lastCount: number,
  lastAt: number
): boolean {
  if (method !== 'bayesian_grid' && method !== 'trilateration') return true;
  if (lastAt === 0) return true;                       // never estimated
  if (historyLength <= 6) return true;                 // cheap at this size
  if (!takeEstimateBudget()) return false;             // out of budget this second
  // Readings, not points: a parked receiver adds readings to the cells it sits
  // in without adding points, and its radius depends on how many there are.
  if (readings - lastCount >= REESTIMATE_EVERY_N_OBSERVATIONS) return true;
  return Date.now() - lastAt >= REESTIMATE_INTERVAL_MS;
}

/** Run an estimate and charge what it cost against the budget. */
function runEstimate(history: Observation[], method: LocationMethod): LocationEstimate {
  const started = performance.now();
  const estimate = estimateLocation(history, method);
  chargeEstimateBudget(performance.now() - started);
  return estimate;
}

/**
 * The signal reading on this record, or null when there is not one.
 *
 * This replaces `ap.rssi ?? -100`, which put a fabricated -100 dBm into the
 * sighting history — and the history is exactly what the estimators work from.
 * An access point with no signal reading therefore still produced a coordinate,
 * an error radius and a confidence percentage, all of which the report prints as
 * measured values. A sighting with no signal is not a sighting the localizer can
 * use, so it is not recorded as one.
 */
function readingOf(ap: any): number | null {
  return typeof ap?.rssi === 'number' && Number.isFinite(ap.rssi) ? ap.rssi : null;
}

/** Latest non-empty value wins; otherwise keep what we had. */
function freshest<T>(incoming: T | null | undefined, existing: T | null | undefined): T | null {
  if (incoming === null || incoming === undefined) return existing ?? null;
  if (typeof incoming === 'string' && incoming === '') return existing ?? null;
  return incoming;
}

/** Sticky flag: once true for this AP it stays true, matching the DB's MAX(). */
function sticky(incoming: unknown, existing: unknown): boolean {
  return !!existing || !!incoming;
}

/**
 * Merge one engine-supplied access point record onto the one already in the map.
 *
 * Both callers (`addAccessPoint` and `addAccessPoints`) used to inline this, and
 * both listed only ten fields to re-apply: ssid, vendor, encryption,
 * is_vulnerable, first_seen, last_seen, channel, rssi, latitude, longitude.
 * Everything else on the *incoming* record was dropped, because the spread was
 * `...existing` and nothing re-applied it — including `rogue_verdict`,
 * `rogue_score`, `rogue_indicators`, `is_evil_twin`, `rssi_trend`, `cipher`,
 * `auth_type`, `radio_type`, `connected_stations`, `channel_utilization_pct`,
 * `band` and `frequency`.
 *
 * That interacted badly with how the engine is deliberately built. Rogue scoring
 * runs over the whole session cache rather than the current batch, because "a
 * twin is only visible relative to its peers, so a per-batch view would miss
 * pairs split across scans" (engine/ipc/handler.py). The verdict therefore
 * *upgrades* on a later cycle than first sighting — exactly the update that was
 * being discarded. An AP first seen as CLEAR stayed CLEAR forever.
 *
 * The archive is built from this store, while `wardrivingDB.logAccessPoint`
 * writes the raw engine record to SQLite and keeps the highest-scoring verdict.
 * So the database held the correct verdict and the exported report did not, and
 * the report was the one that was wrong.
 *
 * The rules below deliberately mirror that table's ON CONFLICT clause, so the
 * two can no longer disagree:
 *
 *   - a better-informed rogue verdict wins, decided by score, never by recency
 *     (a later scan that happened to see fewer peers must not erase it);
 *   - `is_evil_twin` and `is_vulnerable` are sticky, like the DB's MAX();
 *   - `simulated` is cleared by a real sighting, like the DB's MIN();
 *   - everything else takes the freshest non-empty value.
 *
 * Position fields are NOT handled here: they are computed from the sighting
 * history by the caller.
 */
/** When a sighting's beacon was received, as an ISO time; now if not stated. */
function heardAtIso(ap: any): string {
  const s = ap?.heard_at;
  return typeof s === 'number' && Number.isFinite(s) && s > 0
    ? new Date(s * 1000).toISOString()
    : new Date().toISOString();
}

/**
 * WPS read from a sighting's beacon elements, or nothing.
 *
 * Only a row the engine marked `wps_measured` carries a WPS observation; then
 * the freshest one wins and `wps_scanned_at` says when it was heard. Any other
 * row leaves whatever was measured before untouched.
 */
export function wpsOfSighting(ap: any, existing?: any): Record<string, unknown> {
  if (ap?.wps_measured !== true) return {};
  return {
    wps_enabled: !!ap.wps_enabled,
    wps_locked: !!ap.wps_locked,
    wps_version: ap.wps_version ?? existing?.wps_version ?? null,
    wps_scanned_at: heardAtIso(ap),
  };
}

function mergeEngineFields(existing: any, ap: any): Record<string, unknown> {
  // A later verdict is only better if the engine had at least as much to go on,
  // which its score is the proxy for. Ties go to the incoming record.
  const existingScore = typeof existing?.rogue_score === 'number' ? existing.rogue_score : -1;
  const incomingScore = typeof ap?.rogue_score === 'number' ? ap.rogue_score : -1;
  const takeIncomingRogue = incomingScore >= existingScore;

  return {
    ssid: ap.ssid || existing.ssid,
    // The octets of a name that is not UTF-8 belong to that name: they move
    // with it, and a renamed network does not keep the old name's.
    ssid_hex: ap.ssid ? ap.ssid_hex : existing.ssid_hex,
    vendor: ap.vendor || existing.vendor,
    encryption: ap.encryption || existing.encryption,
    cipher: freshest(ap.cipher, existing.cipher),
    auth_type: freshest(ap.auth_type, existing.auth_type),
    // The OWE transition pair (rule set 10), as the database keeps it: the
    // freshest pairing, its SSID moving with it.
    owe_transition_bssid: freshest(ap.owe_transition_bssid, existing.owe_transition_bssid),
    owe_transition_ssid: ap.owe_transition_bssid ? ap.owe_transition_ssid : existing.owe_transition_ssid,
    radio_type: freshest(ap.radio_type, existing.radio_type),
    band: freshest(ap.band, existing.band),
    frequency: freshest(ap.frequency, existing.frequency),
    channel: ap.channel ?? existing.channel,
    connected_stations: freshest(ap.connected_stations, existing.connected_stations),
    channel_utilization_pct: freshest(ap.channel_utilization_pct, existing.channel_utilization_pct),
    rssi_trend: freshest(ap.rssi_trend, existing.rssi_trend),
    first_seen: existing.first_seen || ap.first_seen,
    last_seen: ap.last_seen || existing.last_seen,
    rssi: ap.rssi,

    // Sticky: the worst state observed for this AP is the one that belongs in a
    // report, and it is what the database already keeps.
    is_vulnerable: sticky(ap.is_vulnerable, existing.is_vulnerable),
    is_evil_twin: sticky(ap.is_evil_twin, existing.is_evil_twin),

    // The three rogue fields move together or not at all — a verdict without its
    // own score and indicators cannot be explained to a reader.
    rogue_verdict: takeIncomingRogue
      ? freshest(ap.rogue_verdict, existing.rogue_verdict)
      : existing.rogue_verdict,
    rogue_score: Math.max(existingScore, incomingScore) >= 0
      ? Math.max(existingScore, incomingScore)
      : undefined,
    rogue_indicators: takeIncomingRogue
      ? freshest(ap.rogue_indicators, existing.rogue_indicators)
      : existing.rogue_indicators,

    // A real sighting clears a simulated-only record; a simulated one never
    // downgrades an AP that has been seen for real.
    simulated: existing.simulated === false || ap.simulated === false
      ? false
      : sticky(ap.simulated, existing.simulated),

    ...wpsOfSighting(ap, existing),
  };
}

/** Fields the store keeps on each AP for its own bookkeeping, never archived. */
interface LiveFields {
  _peakRssi: number | null;
  _history: Observation[];
  _lastEstimateAt: number;
  _lastEstimateCount: number;
  _estimate: LocationEstimate | null;
}
type LiveAccessPoint = AccessPoint & Partial<LiveFields>;

/**
 * Where a live access point has been heard from, as the estimator sees it: the
 * strongest reading per ~2 m cell, capped. Empty for a record with no history,
 * which is every access point of an archive opened from the database -- those
 * are rebuilt from `scan_logs` and keep only the estimate.
 */
export function observationsOf(ap: AccessPoint | undefined | null): readonly Observation[] {
  return (ap as LiveAccessPoint | undefined)?._history ?? NO_OBSERVATIONS;
}
/** One empty answer, so a caller comparing by identity sees no change. */
const NO_OBSERVATIONS: readonly Observation[] = Object.freeze([]);

/**
 * Merge one engine sighting onto the AP already held for its BSSID.
 *
 * The only copy of this. `addAccessPoint` and `addAccessPoints` each had one,
 * about 150 lines apiece, and they drifted: `location_resolved` was set in one
 * and not the other, and neither set `location_notes`, which the replay did.
 */
function mergeSighting(existing: LiveAccessPoint | undefined, ap: AccessPoint, method: LocationMethod): AccessPoint {
  const reading = readingOf(ap);
  const incomingHasLocation = ap.latitude != null && ap.longitude != null;
  // With the HDOP of the fix that placed it, which sizes the receiver's own
  // error in a parked radius; the replay reads the same from `scan_logs`.
  const sighting: Observation | null = incomingHasLocation && reading !== null
    ? { lat: ap.latitude!, lon: ap.longitude!, rssi: reading, frequency: ap.frequency ?? null, hdop: fixHdopOf(ap as any) }
    : null;

  if (!existing) {
    // First sighting. No reading, no observation: see readingOf.
    return {
      ...ap,
      ...wpsOfSighting(ap),
      _peakRssi: reading,
      _history: sighting ? [sighting] : [],
      _lastEstimateAt: 0,
      _lastEstimateCount: 0,
      _estimate: null,
    } as LiveAccessPoint;
  }

  const existingHasLocation = existing.latitude != null && existing.longitude != null;
  const peakRssi = existing._peakRssi ?? null;
  const lastEstimateAt = existing._lastEstimateAt ?? 0;
  const lastEstimateCount = existing._lastEstimateCount ?? 0;

  // A position needs a signal to be estimated from, so a sighting without a
  // reading is not added to the history at all.
  const history = sighting
    ? mergeObservation(existing._history ?? [], sighting, LIVE_HISTORY_CAP)
    : (existing._history ?? []);

  let newLat = existing.latitude;
  let newLon = existing.longitude;
  let estimate = existing._estimate ?? null;
  let estimatedAt = lastEstimateAt;
  let estimatedCount = lastEstimateCount;
  const newPeak = reading !== null && (peakRssi === null || reading > peakRssi) ? reading : peakRssi;

  if (history.length === 0) {
    // Nothing positioned yet; keep whatever we had.
  } else if (shouldReestimate(method, history.length, readingCount(history), lastEstimateCount, lastEstimateAt)) {
    estimate = runEstimate(history, method);
    estimatedAt = Date.now();
    estimatedCount = readingCount(history);
    newLat = estimate.lat;
    newLon = estimate.lon;
  } else if (estimate) {
    newLat = estimate.lat;
    newLon = estimate.lon;
  } else if (sighting && (!existingHasLocation || peakRssi === null || reading! >= peakRssi)) {
    newLat = sighting.lat;
    newLon = sighting.lon;
  }

  return {
    ...existing,
    ...mergeEngineFields(existing, ap),
    latitude: newLat,
    longitude: newLon,
    ...estimateFields(estimate),
    _estimate: estimate,
    _lastEstimateAt: estimatedAt,
    _lastEstimateCount: estimatedCount,
    _peakRssi: newPeak,
    _history: history,
  } as LiveAccessPoint;
}

/**
 * Bring every access point's position up to date with all its sightings.
 *
 * The live estimate is throttled by a time budget, so when a mission stops the
 * last estimate can be several sightings behind, and with about a thousand
 * access points in range the budget starved the same ones every batch: 229 of
 * 789 were more than ten sightings behind in a simulation. An archive taken from
 * the live store printed those stale positions, and a replay of the same mission
 * printed different ones. Run before archiving; yields as it goes, so a large
 * survey does not freeze the window.
 */
export async function settleEstimates(): Promise<number> {
  const method = useEngineStore.getState().config.locationMethod;
  const updates = new Map<string, AccessPoint>();
  let sinceYield = performance.now();
  for (const ap of useMissionStore.getState().accessPoints.values()) {
    const live = ap as LiveAccessPoint;
    const history = live._history;
    if (!history || history.length === 0) continue;
    const readings = readingCount(history);
    if (live._estimate && live._lastEstimateCount === readings) continue;
    const estimate = estimateLocation(history, method);
    updates.set(ap.bssid, {
      ...ap,
      latitude: estimate.lat,
      longitude: estimate.lon,
      ...estimateFields(estimate),
      _estimate: estimate,
      _lastEstimateAt: Date.now(),
      _lastEstimateCount: readings,
    } as LiveAccessPoint);
    if (performance.now() - sinceYield > 30) {
      await new Promise<void>(resolve => setTimeout(resolve, 0));
      sinceYield = performance.now();
    }
  }
  if (updates.size > 0) {
    useMissionStore.setState((state) => {
      const next = new Map(state.accessPoints);
      // Only records that did not change while this ran: a sighting that landed
      // in between carries its own, newer, history.
      for (const [bssid, updated] of updates) {
        const now = next.get(bssid) as LiveAccessPoint | undefined;
        if (now && now._history === (updated as LiveAccessPoint)._history) next.set(bssid, updated);
      }
      return { accessPoints: next, ...countsOf(next) };
    });
  }
  await settleDevices(method);
  return updates.size;
}

/**
 * Group the networks on screen into devices and place each device once, as a
 * replay does (`getMissionData`), so an archive taken live and one taken from
 * the replay of the same mission agree. See `resolveDevices` in devices.ts.
 *
 * `_estimate` stays each network's own: the next sighting re-estimates from
 * it and clears `location_pooled`, and the next settle pools again from the
 * own estimates rather than from a pooled one.
 */
async function settleDevices(method: LocationMethod): Promise<void> {
  const aps = [...useMissionStore.getState().accessPoints.values()] as LiveAccessPoint[];
  if (aps.length === 0) return;
  const { outcomes } = await resolveDevices(aps.map(ap => ({
    bssid: ap.bssid,
    ssid: ap.ssid,
    history: ap._history ?? [],
    estimate: ap._estimate ?? null,
  })), method);
  useMissionStore.setState((state) => {
    const next = new Map(state.accessPoints);
    for (const ap of aps) {
      const now = next.get(ap.bssid) as LiveAccessPoint | undefined;
      const outcome = outcomes.get(ap.bssid);
      if (!now || !outcome || now._history !== ap._history) continue;
      const estimate = outcome.estimate ?? now._estimate ?? null;
      next.set(ap.bssid, {
        ...now,
        ...outcome.fields,
        ...(estimate ? { latitude: estimate.lat, longitude: estimate.lon, ...estimateFields(estimate) } : {}),
      } as LiveAccessPoint);
    }
    return { accessPoints: next, ...countsOf(next) };
  });
}

/**
 * The dashboard's counters, recomputed from the map so they cannot drift.
 *
 * Each access point's risk verdict is remembered against the record itself.
 * Every scan batch recounted the whole map, and running the full rule set over
 * every access point took 17-28 ms a batch at 10,000 of them, though a batch
 * changes a few dozen. A record is never changed in place -- every sighting,
 * settle and replay puts a new object in the map (`mergeSighting`) -- so a
 * record already judged is judged the same, and only the new and changed ones
 * reach the rule set. The counts are exactly what judging every one gives.
 *
 * `isHigh` is the rule; a test passes its own to count the calls.
 */
export function apCounter(isHigh: (ap: AccessPoint) => boolean = ap => isHighRiskAp(ap, !!(ap as any).simulated)) {
  const verdicts = new WeakMap<AccessPoint, boolean>();
  const highRisk = (ap: AccessPoint) => {
    let v = verdicts.get(ap);
    if (v === undefined) {
      v = isHigh(ap);
      verdicts.set(ap, v);
    }
    return v;
  };
  return (aps: Map<string, AccessPoint>) => countWith(aps, highRisk);
}

const countsOf = apCounter();

function countWith(aps: Map<string, AccessPoint>, highRisk: (ap: AccessPoint) => boolean) {
  let highRiskCount = 0;
  let evilTwinCount = 0;
  /*
    OPEN NETWORKS counts networks, as it says: one open guest SSID broadcast by
    twelve radios is one network to fix, and was twelve. A hidden network has no
    name to group by, so each of those counts on its own.
  */
  const open = new Set<string>();
  for (const ap of aps.values()) {
    if (highRisk(ap)) highRiskCount++;
    if (ap.encryption === 'OPEN') {
      const ssid = typeof ap.ssid === 'string' ? ap.ssid.trim() : '';
      open.add(ssid ? `SSID:${ssid}` : `BSSID:${ap.bssid}`);
    }
    if (ap.is_evil_twin) evilTwinCount++;
  }
  return { totalAPs: aps.size, highRiskCount, openNetworks: open.size, evilTwinCount };
}

/**
 * An AP as it belongs in an archive.
 *
 * `rssi` on a live record is the latest reading, which is what the dashboard
 * should show. A report prints it as "Strongest RSSI", and a replayed mission
 * sets it to the peak of the sightings, so a live archive printed a different
 * number for the same survey. The archive takes the peak.
 *
 * The bookkeeping fields stay behind: up to 60 sightings and an estimate object
 * per AP were stored in every archive's raw_data, which every start of the app
 * loads, and nothing read them back.
 */
export function archivedAccessPoint(ap: AccessPoint): AccessPoint {
  const { _peakRssi, _history, _lastEstimateAt, _lastEstimateCount, _estimate, ...rest } = ap as LiveAccessPoint;
  return typeof _peakRssi === 'number' ? { ...rest, rssi: _peakRssi } : rest;
}

export interface MissionLabel { name: string; startTime: string | null }

export const labelOf = (m: Mission): MissionLabel => ({ name: m.name, startTime: m.start_time ?? null });

interface MissionState {
  activeMission: Mission | null;
  /** Survives stopMission, so an archive taken afterwards can still be tied to
   *  its mission for coverage reporting. */
  lastMissionId: string | null;
  /**
   * Whether the mission `lastMissionId` names was recorded as simulated, or
   * null when that is not known (no mission, or a replay that did not say).
   *
   * The archive used to read the Simulation Override switch instead, so a
   * replayed field survey archived with the switch on was stamped SIMULATED,
   * and a rehearsal archived with it off was not.
   */
  lastMissionSimulated: boolean | null;
  /**
   * The name and start of the mission `lastMissionId` names, so its archive can
   * be called what the top bar called it. Archived as "FIELD SCAN 7:31:03 PM"
   * it could not be matched to WARDESK-2026-12-10 without opening it.
   */
  lastMissionLabel: MissionLabel | null;
  accessPoints: Map<string, AccessPoint>;
  recentLogs: ScanLog[];
  totalAPs: number;
  highRiskCount: number;
  openNetworks: number;
  evilTwinCount: number;
  elapsedSeconds: number;
  pathCoords: [number, number][];
  /**
   * When each point of `pathCoords` was recorded, ms, in a parallel array; null
   * where it is not known (a replayed row whose stamp could not be read). Empty
   * for a path loaded without times, which is then drawn as one line.
   */
  pathTimes: (number | null)[];
  /** When the operator paused or resumed, ms: the route is not joined across one. */
  pathPauses: number[];
  /** A mission is running and the receiver has not settled yet: nothing is recorded. */
  gpsSettling: boolean;
  /** When the route last grew (Date.now()), so a parked rig can be told from a moving one. */
  lastMovedAt: number | null;
  viewingMissionId: string | null;

  // Actions
  startMission: (mission: Mission) => void;
  stopMission: () => void;
  addAccessPoint: (ap: AccessPoint) => void;
  addAccessPoints: (aps: AccessPoint[]) => void;
  addScanLog: (log: ScanLog) => void;
  /** Add the whole seconds that passed (one when not given). */
  incrementElapsed: (seconds?: number) => void;
  /** `at` is when it was recorded, ms; now when not given. */
  appendPathCoord: (coord: [number, number], at?: number) => void;
  /**
   * The receiver is standing still and still answering: the last point again,
   * at `at`, so a stop is not read as a dropout. Not movement: `lastMovedAt`
   * is left alone.
   */
  notePathHeartbeat: (at?: number) => void;
  /** The operator paused or resumed: the next point is not joined to the last. */
  notePathPause: (at?: number) => void;
  setGpsSettling: (settling: boolean) => void;
  loadArchive: (missionId: string, aps: AccessPoint[], path: [number, number][], simulated?: boolean, label?: MissionLabel,
    track?: { times?: (number | null)[]; pauses?: number[] }) => void;
  /** The running mission turned out to be driven by the simulator; see the router. */
  markActiveSimulated: () => void;
  clearArchive: () => void;
  reset: () => void;
}

const MAX_RECENT_LOGS = 50;

const initialState = {
  activeMission: null as Mission | null,
  lastMissionId: null as string | null,
  lastMissionSimulated: null as boolean | null,
  lastMissionLabel: null as MissionLabel | null,
  accessPoints: new Map<string, AccessPoint>(),
  recentLogs: [] as ScanLog[],
  totalAPs: 0,
  highRiskCount: 0,
  openNetworks: 0,
  evilTwinCount: 0,
  elapsedSeconds: 0,
  pathCoords: [] as [number, number][],
  pathTimes: [] as (number | null)[],
  pathPauses: [] as number[],
  gpsSettling: false,
  lastMovedAt: null as number | null,
  viewingMissionId: null as string | null,
};

export const useMissionStore = create<MissionState>((set, get) => ({
  ...initialState,

  startMission: (mission) => set({
    activeMission: mission,
    lastMissionId: mission.id,
    lastMissionSimulated: Number(mission.is_simulated) === 1,
    lastMissionLabel: labelOf(mission),
    accessPoints: new Map(),
    recentLogs: [],
    totalAPs: 0,
    highRiskCount: 0,
    openNetworks: 0,
    evilTwinCount: 0,
    elapsedSeconds: 0,
    pathCoords: [],
    pathTimes: [],
    pathPauses: [],
    // Until the first fixes agree: see src/lib/gpsSettling.ts.
    gpsSettling: true,
    lastMovedAt: null,
    viewingMissionId: null,
  }),

  // The collected APs deliberately survive stopMission so the operator can still
  // archive after ending a run. Keep the id too: survey coverage is keyed on it,
  // and the Archive button only appears once there is no active mission — so
  // reading activeMission at archive time would always have found null.
  stopMission: () => set((state) => ({
    activeMission: null,
    gpsSettling: false,
    lastMissionId: state.activeMission?.id ?? state.lastMissionId,
    lastMissionSimulated: state.activeMission
      ? Number(state.activeMission.is_simulated) === 1
      : state.lastMissionSimulated,
    lastMissionLabel: state.activeMission
      ? labelOf(state.activeMission)
      : state.lastMissionLabel,
  })),

  markActiveSimulated: () => set((state) => state.activeMission
    ? { activeMission: { ...state.activeMission, is_simulated: 1 }, lastMissionSimulated: true }
    : {}),

  // One sighting is a batch of one. This had its own copy of the merge, which
  // fell behind the batch path more than once; see mergeSighting.
  addAccessPoint: (ap) => get().addAccessPoints([ap]),

  addAccessPoints: (aps) => set((state) => {
    // The engine sends `aps_batch` as a list; Python can still send None.
    if (!Array.isArray(aps)) return state;
    const newMap = new Map(state.accessPoints);
    const method = useEngineStore.getState().config.locationMethod;
    for (const ap of aps) {
      if (!ap || !ap.bssid) continue;
      newMap.set(ap.bssid, mergeSighting(newMap.get(ap.bssid), ap, method));
    }
    return { accessPoints: newMap, ...countsOf(newMap) };
  }),

  addScanLog: (log) => set((state) => ({
    recentLogs: [log, ...state.recentLogs].slice(0, MAX_RECENT_LOGS),
  })),

  incrementElapsed: (seconds = 1) => set((state) => ({
    elapsedSeconds: state.elapsedSeconds + (Number.isFinite(seconds) && seconds > 0 ? Math.floor(seconds) : 0),
  })),

  appendPathCoord: (coord, at) => set((state) => {
    const t = typeof at === 'number' && Number.isFinite(at) ? at : Date.now();
    // A path that had no times stays without them rather than half-timed.
    const timed = state.pathTimes.length === state.pathCoords.length;
    return {
      pathCoords: [...state.pathCoords, coord],
      pathTimes: timed ? [...state.pathTimes, t] : state.pathTimes,
      lastMovedAt: Date.now(),
    };
  }),

  /*
    The heartbeat was written to gps_logs only, so the in-memory track went
    silent for as long as the rig stood still: a 45 s red light was a gap of
    over 30 s between two points, drawn as a dashed "no position recorded"
    bridge, left out of the debrief distance, and archived as a GPS dropout the
    PDF (read from gps_logs) did not have. The repeated point adds no distance
    and is drawn once (`smoothSegment`). A track without times has no bridges
    to break, so it is left as it is.
  */
  notePathHeartbeat: (at) => set((state) => {
    const last = state.pathCoords[state.pathCoords.length - 1];
    if (!last || state.pathTimes.length !== state.pathCoords.length) return {};
    const t = typeof at === 'number' && Number.isFinite(at) ? at : Date.now();
    return {
      pathCoords: [...state.pathCoords, [last[0], last[1]]],
      pathTimes: [...state.pathTimes, t],
    };
  }),

  notePathPause: (at) => set((state) => ({
    pathPauses: [...state.pathPauses, typeof at === 'number' && Number.isFinite(at) ? at : Date.now()],
  })),

  setGpsSettling: (gpsSettling) => set({ gpsSettling }),

  loadArchive: (missionId, aps, path, simulated, label, track) => set((state) => {
    /*
      Never over a running mission. A replay replaces everything below,
      `activeMission` included, while the engine keeps scanning into that
      mission: the map and tiles would show the replay, the live sightings would
      land in a store that no longer named their mission, and END MISSION would
      be gone. The drawer does not offer replay then; this is the backstop.
    */
    if (state.activeMission) {
      console.warn(`[missionStore] replay of ${missionId} refused: mission ${state.activeMission.id} is still running`);
      return {};
    }
    const newMap = new Map<string, AccessPoint>();
    for (const ap of aps) {
      newMap.set(ap.bssid, ap);
    }
    const { highRiskCount, openNetworks, evilTwinCount } = countsOf(newMap);

    return {
      activeMission: null,
      viewingMissionId: missionId,
      // The replayed mission is the one an Archive press now refers to. Left
      // pointing at the last *recorded* mission, archiving a replay stored A's
      // access points under B's id with B's coverage frozen in.
      lastMissionId: missionId,
      lastMissionSimulated: simulated ?? null,
      lastMissionLabel: label ?? null,
      accessPoints: newMap,
      totalAPs: newMap.size,
      highRiskCount,
      openNetworks,
      evilTwinCount,
      pathCoords: path,
      // Times only when there is one for every point; otherwise drawn whole.
      pathTimes: track?.times && track.times.length === path.length ? track.times : [],
      pathPauses: track?.pauses ?? [],
      gpsSettling: false,
      lastMovedAt: null,
      elapsedSeconds: 0,
      recentLogs: [],
    };
  }),

  clearArchive: () => set(() => ({
    ...initialState,
    accessPoints: new Map(),
    pathCoords: [],
    pathTimes: [],
    pathPauses: [],
    recentLogs: [],
  })),

  reset: () => set({
    ...initialState,
    accessPoints: new Map(),
    pathCoords: [],
    pathTimes: [],
    pathPauses: [],
    recentLogs: [],
  }),
}));
