/**
 * Starting, pausing, resuming and ending a survey: the one implementation
 * behind the top bar's buttons and Ctrl+S, and the resume after an engine
 * restart.
 *
 * The buttons and the shortcut each had a copy. RESUME in both showed SCANNING
 * and wrote RESUMED whether or not the engine took the command, so pressed
 * while the engine was offline it recorded a survey that was running nowhere.
 */
import { engineIPC } from './ipc';
import { useEngineStore } from '../stores/engineStore';
import { useMissionStore } from '../stores/missionStore';
import { completeMission, createMission, recordMissionEvent } from './wardrivingDB';
import { formatSleep } from './coverageDB';
import { formatLocalDate } from './time';
import type { Mission } from '../types/models';
import type { EngineRouterHooks } from './engineEvents/context';

type Say = EngineRouterHooks['showToast'];

/**
 * How often a survey is resumed by itself: at most this many times in this
 * long. An engine that keeps dying is left for the operator to look at.
 */
export const AUTO_RESUME_LIMIT = 3;
export const AUTO_RESUME_WINDOW_MS = 10 * 60_000;
/** How long the engine has to say the survey started. A Bluetooth receiver's port takes seconds to open. */
export const AUTO_RESUME_WAIT_MS = 30_000;

type Command = 'start' | 'stop' | 'status';
const COMMANDS = { start: 'start_scan', stop: 'stop_scan', status: 'get_status' } as const;

/** What the running survey was started with: what a restarted engine is given. */
interface StartedWith extends Record<string, unknown> {
  mission_id: string;
  simulate: boolean;
  com_port: string;
  baud_rate: number;
  interface_name: string | null;
  scan_interval: number;
}

/** Set by a start or a resume, cleared by a pause or the mission's end: what the operator last asked for. */
let running: StartedWith | null = null;
/** The survey to resume once the engine is back; `sent` once it has been asked to. */
let pending: { missionId: string; stoppedAt: number; sent: boolean; timer?: ReturnType<typeof setTimeout> } | null = null;
/** When the engine was asked to resume by itself. */
let attempts: number[] = [];
/** Whether the engine now running has said `ready`. */
let engineReady = false;
/**
 * What the engine has been sent and not yet answered, in order. It takes one
 * command at a time, so an answer also accounts for everything sent before it.
 */
let asked: { cmd: Command }[] = [];
/** A start or a resume in flight: a double click is one press. */
let busy = false;

const appToast = (message: string, type: 'error' | 'info') =>
  window.dispatchEvent(new CustomEvent('lockon:toast', { detail: { message, type } }));

const logEvent = (missionId: string, kind: 'PAUSED' | 'RESUMED', detail: string) =>
  recordMissionEvent(missionId, kind, detail)
    .catch(err => console.error('[DB] recordMissionEvent error:', err));

/** Send one of the three commands whose answers can cross. Rejects as `engineIPC.send` does. */
async function ask(cmd: Command, data?: Record<string, unknown>): Promise<void> {
  const mine = { cmd };
  asked.push(mine);
  try {
    await engineIPC.send(COMMANDS[cmd], data);
  } catch (err) {
    asked = asked.filter(a => a !== mine);
    throw err;
  }
  // Taken by a host whose engine has just gone: nothing will come of it.
  if (cmd === 'start' && !engineIPC.connected) throw new Error('the engine stopped');
}

/** The status poll. */
export const askStatus = (): Promise<void> => ask('status');

/**
 * The engine answered a command. Returns the last start or stop sent after it
 * and still to be answered, or null when the answer is the engine's last word.
 * A scan that `aborted` was not asked for, and answers nothing.
 */
export function engineAnswered(cmd: Command | 'aborted'): 'start' | 'stop' | null {
  asked = asked.slice(asked.findIndex(a => a.cmd === cmd) + 1);
  const last = asked.filter(a => a.cmd !== 'status').pop();
  return last ? last.cmd as 'start' | 'stop' : null;
}

function startWith(missionId: string, simulate: boolean): StartedWith {
  const { config } = useEngineStore.getState();
  return {
    mission_id: missionId,
    simulate,
    com_port: config.comPort,
    baud_rate: config.baudRate,
    interface_name: config.interfaceName,
    scan_interval: config.scanInterval,
  };
}

function dropPending() {
  if (pending?.timer) clearTimeout(pending.timer);
  pending = null;
}

/** START SCAN: a new mission, in the mode the override switch says. */
export async function startSurvey(): Promise<void> {
  if (busy) return;
  // Checked before the mission row is written. The send below throws when the
  // engine is down, but `createMission` had already run by then, so every
  // failed start left a mission ACTIVE for ever.
  if (!engineIPC.connected) {
    appToast('Could not start scan: the engine is not connected. Wait for READY; if it stays offline, restart LOCKON EWAC.', 'error');
    return;
  }
  busy = true;
  try {
    const simulate = useEngineStore.getState().config.emulateHardware;
    // The operator's date: in UTC a survey started before 07:00 in Bangkok was
    // named for the day before.
    const name = `WARDESK-${formatLocalDate(new Date())}`;
    const id = await createMission(name, simulate);
    const now = new Date().toISOString();
    const mission: Mission = {
      id, name, status: 'ACTIVE', start_time: now, created_at: now, is_simulated: simulate ? 1 : 0,
    };
    dropPending();
    useMissionStore.getState().startMission(mission);
    const start = startWith(id, simulate);
    await ask('start', start);
    running = start;
    // Not left to the 2 s status poll, or the button showed the wrong label until then.
    useEngineStore.getState().setScanning(true);
  } catch (err) {
    console.error('[Scan] start failed:', err);
    appToast(`Could not start scan: ${err}`, 'error');
  } finally {
    busy = false;
  }
}

/** PAUSE. `via` names the way it was asked for, for the mission's record. */
export function pauseSurvey(via = ''): void {
  running = null;
  dropPending();
  ask('stop').catch(console.error);
  // Not left to the status poll, to avoid jitter.
  useEngineStore.getState().setScanning(false);
  const mission = useMissionStore.getState().activeMission;
  if (!mission) return;
  // Written down, so the report can say this stretch was paused rather than
  // show it as surveyed (migration 024).
  logEvent(mission.id, 'PAUSED', `Paused by the operator${via}.`);
  // And the route is not joined across it (src/lib/track.ts).
  useMissionStore.getState().notePathPause();
}

/**
 * RESUME, in the mode the mission was recorded in; the override switch only
 * decides how a new mission starts. SCANNING and RESUMED follow only once the
 * engine has been given the command.
 */
export async function resumeSurvey(via = ''): Promise<void> {
  const mission = useMissionStore.getState().activeMission;
  // `pending.sent`: the app has just asked for the same thing itself.
  if (!mission || busy || pending?.sent) return;
  if (!engineIPC.connected) {
    appToast(pending
      ? 'The engine is not connected yet. The survey resumes by itself as soon as it is back.'
      : 'Could not resume: the engine is not connected, so the survey stays PAUSED. Wait for READY, then press RESUME; if it stays offline, END MISSION keeps what was recorded, then restart LOCKON EWAC.',
    'error');
    return;
  }
  busy = true;
  try {
    const start = startWith(mission.id, Number(mission.is_simulated) === 1);
    await ask('start', start);
    if (useMissionStore.getState().activeMission?.id !== mission.id) {
      // Ended while the command was on its way.
      ask('stop').catch(console.error);
      return;
    }
    dropPending();
    running = start;
    useEngineStore.getState().setScanning(true);
    logEvent(mission.id, 'RESUMED', `Resumed by the operator${via}.`);
    useMissionStore.getState().notePathPause();
  } catch (err) {
    console.error('[Scan] resume failed:', err);
    appToast(`Could not resume, so the survey stays PAUSED: ${err}`, 'error');
  } finally {
    busy = false;
  }
}

/**
 * END MISSION. The row is written first so the coverage an archive computes
 * straight after has the mission's end. A failed write is logged and the
 * mission still stops, as the button always did: the app closes an unended
 * mission at its next start.
 */
export async function endSurvey(): Promise<void> {
  const { activeMission, stopMission } = useMissionStore.getState();
  // The survey can have resumed by itself while the panel asked.
  if (useEngineStore.getState().scanning || pending?.sent) {
    ask('stop').catch(console.error);
    useEngineStore.getState().setScanning(false);
  }
  running = null;
  dropPending();
  if (activeMission) {
    await completeMission(activeMission.id).catch(err => console.error('[DB] completeMission error:', err));
  }
  stopMission();
}

/** The scan interval was changed in Settings: the survey running, or being resumed, takes it now. */
export function scanIntervalMoved(seconds: number): void {
  if (running) running.scan_interval = seconds;
  if (useEngineStore.getState().scanning || pending?.sent) {
    engineIPC.send('set_scan_interval', { scan_interval: seconds }).catch(console.error);
  }
}

/**
 * The receiver was found on another port: a restarted engine is given that one.
 *
 * This and the interval are all that changes in a running survey. An adapter,
 * a port or a speed chosen in Settings meanwhile is for the next START or
 * RESUME, so a survey resumed by itself keeps the ones it was running with.
 */
export function gpsPortMoved(port: string): void {
  if (running) running.com_port = port;
}

/*
  An engine that dies during a survey is restarted by `ipc.ts` within seconds,
  idle. The survey stayed PAUSED until somebody looked at the screen, and at
  the wheel nobody does.

  The router calls the four below: the engine stopped, it is ready, it says the
  scan has started, it is not coming back.
*/

/**
 * The engine stopped. `cutShort` is whether it was recording the active
 * mission. Says what becomes of the survey, or null when that is nothing new.
 */
export function engineStopped(cutShort: boolean): string | null {
  engineReady = false;
  asked = [];
  const mission = useMissionStore.getState().activeMission;
  // Not from `scanning` alone: a status answered just before a PAUSE took
  // effect can still say it for a moment.
  const wanted = !!mission && running?.mission_id === mission.id;
  if (cutShort && wanted) {
    dropPending();
    pending = { missionId: mission.id, stoppedAt: Date.now(), sent: false };
  } else if (pending) {
    // It died again before it said the survey had started.
    if (pending.timer) clearTimeout(pending.timer);
    pending = { missionId: pending.missionId, stoppedAt: pending.stoppedAt, sent: false };
  } else {
    return cutShort && mission ? 'The survey is PAUSED: press RESUME once the engine is back.' : null;
  }
  const now = Date.now();
  // Either way: the clock can have been set back since.
  attempts = attempts.filter(at => Math.abs(now - at) < AUTO_RESUME_WINDOW_MS);
  if (attempts.length >= AUTO_RESUME_LIMIT) {
    dropPending();
    return `The engine keeps stopping: the survey was resumed ${AUTO_RESUME_LIMIT} times in ten minutes and will not be again. `
      + 'It is PAUSED: press RESUME once the engine is back.';
  }
  return 'The survey resumes by itself once the engine is back.';
}

/** The engine said `ready`. Whichever of this and `reconnected` comes last resumes the survey. */
export function engineIsReady(say: Say): void {
  engineReady = true;
  resumeIfPending(say);
}

/** Resume the survey the engine's end cut short, if there is one and the engine can take it. True when it was asked to. */
export function resumeIfPending(say: Say): boolean {
  if (!pending) return false;
  if (pending.sent) return true;
  if (useMissionStore.getState().activeMission?.id !== pending.missionId || running?.mission_id !== pending.missionId) {
    dropPending();
    return false;
  }
  if (!engineReady || !engineIPC.connected) return false;
  const mine = pending;
  mine.sent = true;
  attempts.push(Date.now());
  const giveUp = (why: string) => {
    if (pending !== mine) return;
    dropPending();
    say(`The survey could not be resumed after the engine restarted (${why}). It is PAUSED: press RESUME.`, 'error', 20000);
  };
  mine.timer = setTimeout(() => {
    // So a start that is only late does not leave the engine scanning a survey shown as PAUSED.
    if (pending === mine) ask('stop').catch(() => {});
    giveUp('the engine did not say it had started');
  }, AUTO_RESUME_WAIT_MS);
  ask('start', { ...running }).catch(err => giveUp(err instanceof Error ? err.message : String(err)));
  return true;
}

/** Whether a survey is waiting for the engine, or for its answer. */
export const resumePending = (): boolean => pending !== null;

/** The engine says a scan started: the resumed survey's, when one was asked for. */
export function scanStarted(missionId: unknown, say: Say): void {
  const stopping = engineAnswered('start') === 'stop';
  if (!pending?.sent || missionId !== pending.missionId) {
    // The operator's own: scanning, whatever was said while it was starting.
    if (!stopping && running && running.mission_id === missionId && !useEngineStore.getState().scanning) {
      useEngineStore.getState().setScanning(true);
    }
    return;
  }
  const { missionId: id, stoppedAt } = pending;
  dropPending();
  if (useMissionStore.getState().activeMission?.id !== id) {
    ask('stop').catch(console.error);
    return;
  }
  useEngineStore.getState().setScanning(true);
  const gap = formatSleep(Math.max(1, (Date.now() - stoppedAt) / 1000));
  logEvent(id, 'RESUMED', 'Resumed by the app after the engine restarted.');
  useMissionStore.getState().notePathPause();
  say(`The engine stopped and was restarted; the survey has resumed by itself. Nothing was recorded for ${gap}.`, 'warning', 15000);
}

/** The engine is not coming back. Says what to do about the open mission, or null without one. */
export function engineLost(): string | null {
  dropPending();
  return useMissionStore.getState().activeMission
    ? 'The survey is PAUSED: END MISSION keeps what was recorded, then restart LOCKON EWAC.'
    : null;
}
