/**
 * Protect work in progress from a reload and from the idle timer.
 *
 * A reload is not a pause. It replaces the engine, which stops the scan, and the
 * next page's database open ends every ACTIVE mission as INTERRUPTED
 * (`closeInterruptedMissions`), so the survey on screen is gone and a new one
 * has to be started. What was recorded stays in MISSION ARCHIVE, but the
 * operator sees an empty map. Three things reload the page: F5 and Ctrl+R,
 * which WebView2 honours in the installed app as in a browser, and in a dev
 * build Vite's client, which reloads by itself when its socket comes back after
 * the laptop slept. The keys are refused outright while something is running;
 * anything else that tries is asked about first, through `beforeunload`.
 *
 * Sleep is the other way a survey loses its middle. While the app is actually
 * collecting, the host holds a power request (src-tauri/src/keep_awake.rs) so
 * the idle timer cannot turn the display off and put a Modern Standby laptop
 * to sleep. Closing the lid still does what the power plan says.
 */
import { invoke } from '@tauri-apps/api/core';
import { useEngineStore } from '../stores/engineStore';
import { useIntrusionStore } from '../stores/intrusionStore';
import { useMissionStore } from '../stores/missionStore';
import { usePassiveSigintStore } from '../stores/passiveSigintStore';

/** What a reload would end, in the words the toast uses. Empty when nothing. */
export function workAtRisk(): string[] {
  const out: string[] = [];
  // The mission, not the scan: a paused survey is still ended by a reload.
  if (useMissionStore.getState().activeMission) out.push('Wi-Fi survey');
  if (useIntrusionStore.getState().isActive) out.push('LAN sweep');
  if (usePassiveSigintStore.getState().isActive) out.push('passive capture');
  return out;
}

/** What is collecting right now, so the computer should stay awake. */
export function collecting(): string[] {
  const out: string[] = [];
  // The scan, not the mission: a paused survey records nothing worth a
  // display kept on.
  if (useMissionStore.getState().activeMission && useEngineStore.getState().scanning) out.push('Wi-Fi survey');
  if (useIntrusionStore.getState().isActive) out.push('LAN sweep');
  if (usePassiveSigintStore.getState().isActive) out.push('passive capture');
  return out;
}

/** F5, Shift/Ctrl+F5, Ctrl+R and Ctrl+Shift+R: every key WebView2 reloads on. */
export function isReloadKey(e: Pick<KeyboardEvent, 'key' | 'ctrlKey' | 'metaKey' | 'altKey'>): boolean {
  if (e.key === 'F5') return true;
  return (e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'r' || e.key === 'R');
}

function joinWork(work: string[]): string {
  if (work.length <= 1) return work[0] ?? '';
  return `${work.slice(0, -1).join(', ')} and ${work[work.length - 1]}`;
}

/** The toast for a refused reload key. */
export function reloadRefusedText(work: string[]): string {
  const verb = work.length === 1 ? 'is' : 'are';
  return `Reload is off while a ${joinWork(work)} ${verb} running: reloading would end it. `
    + 'Stop it first if you need to reload.';
}

/** The reason Windows lists under `powercfg /requests`. */
export function keepAwakeReason(work: string[]): string {
  return `LOCKON EWAC: ${joinWork(work)} running`;
}

/**
 * Install the guards. Returns the function that removes them and lets the
 * computer sleep again.
 */
export function installWorkGuard(): () => void {
  const onKeyDown = (e: KeyboardEvent) => {
    if (!isReloadKey(e)) return;
    const work = workAtRisk();
    if (work.length === 0) return;
    e.preventDefault();
    e.stopPropagation();
    window.dispatchEvent(new CustomEvent('lockon:toast', {
      detail: { message: reloadRefusedText(work), type: 'warning' },
    }));
  };

  // Asks, never acts: nothing is stopped here. (A handler that stopped the
  // engine on `beforeunload` was removed for good reason; see AppShell.)
  const onBeforeUnload = (e: BeforeUnloadEvent) => {
    if (workAtRisk().length === 0) return;
    e.preventDefault();
    // Older engines need returnValue set before they show the prompt.
    e.returnValue = '';
  };

  // Capture phase, so no handler further down can swallow the key first.
  window.addEventListener('keydown', onKeyDown, true);
  window.addEventListener('beforeunload', onBeforeUnload);

  /*
    Unknown until the first sync tells the host, not "off". The host holds the
    request for the life of the process, and a reload (Leave on the prompt, or
    WebView2 recovering a crashed page) does not run the cleanup below: a page
    that started out assuming "off" never released a request its predecessor
    took, and the laptop stayed awake until the app was closed.
  */
  let held: boolean | null = null;
  let reason = '';
  const sync = () => {
    const work = collecting();
    const want = work.length > 0;
    const nextReason = want ? keepAwakeReason(work) : '';
    if (want === held && nextReason === reason) return;
    held = want;
    reason = nextReason;
    invoke('set_keep_awake', { on: want, reason: want ? nextReason : null }).catch(err => {
      // Never a reason to stop a survey: it simply may sleep, as before.
      console.warn('[workGuard] could not change keep-awake:', err);
    });
  };
  const unsubs = [
    useMissionStore.subscribe(sync),
    useEngineStore.subscribe(sync),
    useIntrusionStore.subscribe(sync),
    usePassiveSigintStore.subscribe(sync),
  ];
  sync();

  return () => {
    window.removeEventListener('keydown', onKeyDown, true);
    window.removeEventListener('beforeunload', onBeforeUnload);
    unsubs.forEach(u => u());
    if (held) {
      held = false;
      invoke('set_keep_awake', { on: false, reason: null }).catch(() => {});
    }
  };
}
