/**
 * What is wrong with the running survey's Wi-Fi, as far as the engine has said,
 * written into the mission's record as it starts and ends.
 *
 * Three things stop the Wi-Fi while the survey carries on, and the engine
 * reports each on an event of its own: the adapter returns no results
 * (`scan_error`), there is no adapter (`error`, every five seconds), and the
 * radio has stopped scanning (`scan_stalled`). They overlap: an adapter whose
 * radio is off can then be pulled out. So SCAN_RECOVERED is written when the
 * last one open is over, and not before; the report counts from the first fault
 * to it as not surveyed (`wifiOutages.ts`).
 */
import { useMissionStore } from '../../stores/missionStore';
import { recordMissionEvent, unixToDbTime, type MissionEventKind } from '../wardrivingDB';

export type WifiFault = 'results' | 'adapter' | 'stall';

const open = new Set<WifiFault>();
let missionId: string | null = null;
/** When this run began or its last fault ended, ms: a fault is not dated before it. */
let clearSince = 0;

/** Record a reason the active mission stopped (or started) recording. */
export function noteEvent(kind: MissionEventKind, detail: string | null = null, at: string | null = null) {
  const mission = useMissionStore.getState().activeMission;
  if (!mission) return;
  recordMissionEvent(mission.id, kind, detail, at)
    .catch(err => console.error('[DB] recordMissionEvent error:', err));
}

/** A run began or ended. The engine says again what is still wrong in the next one. */
export function forgetWifiFaults(): void {
  open.clear();
  clearSince = Date.now();
}

function current(): string | null {
  const id = useMissionStore.getState().activeMission?.id ?? null;
  if (id !== missionId) {
    forgetWifiFaults();
    missionId = id;
    const started = Date.parse(useMissionStore.getState().activeMission?.start_time ?? '');
    if (Number.isFinite(started)) clearSince = Math.min(clearSince, started);
  }
  return id;
}

/**
 * A fault the engine reported. Written once however often it is repeated.
 * `lastedS` is how long it had already gone on when the engine was sure of it.
 */
export function wifiFaultStarted(fault: WifiFault, kind: 'SCAN_ERROR' | 'NO_ADAPTER', detail: string, lastedS = 0): void {
  if (!current() || open.has(fault)) return;
  open.add(fault);
  const at = lastedS > 0 ? Math.max(clearSince, Date.now() - lastedS * 1000) : null;
  noteEvent(kind, detail, at === null ? null : unixToDbTime(at / 1000));
}

/** Faults the engine says are over. */
export function wifiFaultOver(faults: WifiFault[], detail: string): void {
  if (!current()) return;
  const had = open.size;
  for (const f of faults) open.delete(f);
  if (had === 0 || open.size > 0) return;
  clearSince = Date.now();
  noteEvent('SCAN_RECOVERED', detail);
}
