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
 *
 * A second adapter that is completing scans meanwhile takes that time out
 * (`wifiCover`): the survey was still listening. And where the engine cannot
 * tell whether the radio is scanning, the fault is written as not known.
 */
import { useMissionStore } from '../../stores/missionStore';
import { recordMissionEvent, unixToDbTime, type MissionEventKind } from '../wardrivingDB';
import { UNSURE_DETAIL } from '../wifiOutages';

export type WifiFault = 'results' | 'adapter' | 'stall';
export type Scanning = 'yes' | 'unsure' | 'no';

/** Times here are `performance.now()`: the computer's clock can be set back mid-survey. */
interface OpenFault { kind: 'SCAN_ERROR' | 'NO_ADAPTER'; detail: string; certain: boolean; since: number }

const open = new Map<WifiFault, OpenFault>();
/** Whether an adapter besides the first is scanning. */
let cover: Scanning = 'no';
/** What the mission's record says now. */
let written: 'ok' | 'unsure' | 'fault' = 'ok';
let missionId: string | null = null;
/** When this run began, its last fault ended or the computer woke: a fault is not dated before it. */
let clearSince = 0;
/** Whether this run has said that it cannot tell if the radio is scanning. */
let saidUnsure = false;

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
  cover = 'no';
  written = 'ok';
  clearSince = performance.now();
  saidUnsure = false;
}

/** True the first time it is asked in a run. */
export function firstUnsureOfRun(): boolean {
  const first = !saidUnsure;
  saidUnsure = true;
  return first;
}

/** The computer woke `agoMs` ago. */
export function wokeSince(agoMs: number): void {
  clearSince = Math.max(clearSince, performance.now() - Math.max(0, agoMs));
}

function current(): string | null {
  const id = useMissionStore.getState().activeMission?.id ?? null;
  if (id !== missionId) {
    forgetWifiFaults();
    missionId = id;
    const started = Date.parse(useMissionStore.getState().activeMission?.start_time ?? '');
    if (Number.isFinite(started)) clearSince = Math.min(clearSince, performance.now() - (Date.now() - started));
  }
  return id;
}

/**
 * Write what has changed, if anything. `since` is when it did. `fault` is one
 * just reported: each is a row of its own, so the record has every reason.
 */
function settle(since: number, over: string, fault?: OpenFault): void {
  const all = [...open.values()];
  const certain = cover === 'no' ? all.find(f => f.certain) : undefined;
  const state = all.length === 0 || cover === 'yes' ? 'ok' : certain ? 'fault' : 'unsure';
  const news = state === 'fault' && fault?.certain;
  if (state === written && !news) return;
  written = state;
  if (state === 'ok') {
    clearSince = performance.now();
    noteEvent('SCAN_RECOVERED', over);
    return;
  }
  const ago = performance.now() - Math.max(clearSince, since);
  const at = ago >= 1000 ? unixToDbTime((Date.now() - ago) / 1000) : null;
  if (state === 'fault') {
    const f = news ? fault! : certain!;
    noteEvent(f.kind, f.detail, at);
  } else {
    // The one that is itself not certain, or a certain one beside an adapter that is not.
    const f = all.find(x => !x.certain);
    noteEvent('SCAN_ERROR', `${UNSURE_DETAIL}: ${f ? f.detail
      : 'the first adapter had stopped, and the other one heard nothing and does not say when a scan has finished'}.`, at);
  }
}

/**
 * A fault the engine reported. Written once however often it is repeated.
 * `lastedS` is how long it had already gone on when the engine was sure of it.
 * With `certain` false, `detail` is why it is not known.
 */
export function wifiFaultStarted(
  fault: WifiFault, kind: 'SCAN_ERROR' | 'NO_ADAPTER', detail: string, lastedS = 0, certain = true,
): void {
  if (!current() || open.get(fault)?.certain === certain) return;
  const since = performance.now() - Math.max(0, lastedS) * 1000;
  const f = { kind, detail, certain, since };
  open.set(fault, f);
  settle(since, '', f);
}

/** Faults the engine says are over. */
export function wifiFaultOver(faults: WifiFault[], detail: string): void {
  if (!current()) return;
  for (const f of faults) open.delete(f);
  settle(performance.now(), detail);
}

/**
 * Whether another adapter is scanning beside the first (`extra_adapter`,
 * `cover`), as of `agoS` seconds ago. True when that leaves nothing scanning.
 */
export function wifiCover(scanning: Scanning, agoS: number): boolean {
  const recording = current() !== null;
  cover = scanning;
  if (!recording) return false;
  const was = written;
  const since = Math.max(performance.now() - Math.max(0, agoS) * 1000, ...[...open.values()].map(f => f.since));
  settle(since, 'Another Wi-Fi adapter is scanning.');
  return written === 'fault' && was === 'ok';
}
