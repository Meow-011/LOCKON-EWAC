/**
 * The reload guard and keep-awake (src/lib/workGuard.ts).
 *
 * A reload ends a running survey as INTERRUPTED; found in the field when a
 * laptop lid closed mid-survey and the dev client reloaded the page on wake.
 * These pin what is refused, what is asked, and when the host is told to hold
 * the computer awake. Whether WebView2 itself honours the refused key and the
 * `beforeunload` prompt is a fact about the webview and is checked in the app.
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { invoked, whenInvoke } from './stubs/api-core';
import {
  collecting, installWorkGuard, isReloadKey, keepAwakeReason, reloadRefusedText, workAtRisk,
} from '../../src/lib/workGuard';
import { useMissionStore } from '../../src/stores/missionStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { useIntrusionStore } from '../../src/stores/intrusionStore';
import { usePassiveSigintStore } from '../../src/stores/passiveSigintStore';
import type { Mission } from '../../src/types/models';

const mission: Mission = {
  id: 'm-1', name: 'WARDESK-2026-12-11', status: 'ACTIVE',
  start_time: '2026-12-11 03:21:23', created_at: '2026-12-11 03:21:23', is_simulated: 0,
};

function press(init: KeyboardEventInit): KeyboardEvent {
  const e = new KeyboardEvent('keydown', { ...init, bubbles: true, cancelable: true });
  window.dispatchEvent(e);
  return e;
}

function unload(): Event {
  const e = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(e);
  return e;
}

const awakeCalls = () => invoked.filter(c => c.cmd === 'set_keep_awake').map(c => c.args);

let toasts: { message: string; type: string }[] = [];
const onToast = (e: Event) => toasts.push((e as CustomEvent).detail);
let uninstall: (() => void) | null = null;

beforeEach(() => {
  toasts = [];
  window.addEventListener('lockon:toast', onToast);
  whenInvoke('set_keep_awake', (args) => (args as { on: boolean }).on);
  useMissionStore.setState({ activeMission: null });
  useEngineStore.setState({ scanning: false });
  useIntrusionStore.setState({ isActive: false });
  usePassiveSigintStore.setState({ isActive: false });
});

afterEach(() => {
  uninstall?.();
  uninstall = null;
  window.removeEventListener('lockon:toast', onToast);
});

describe('isReloadKey', () => {
  test('knows every key WebView2 reloads on, and nothing else', () => {
    expect(isReloadKey({ key: 'F5', ctrlKey: false, metaKey: false, altKey: false })).toBe(true);
    expect(isReloadKey({ key: 'F5', ctrlKey: true, metaKey: false, altKey: false })).toBe(true);
    expect(isReloadKey({ key: 'r', ctrlKey: true, metaKey: false, altKey: false })).toBe(true);
    expect(isReloadKey({ key: 'R', ctrlKey: true, metaKey: false, altKey: false })).toBe(true);
    expect(isReloadKey({ key: 'r', ctrlKey: false, metaKey: false, altKey: false })).toBe(false);
    expect(isReloadKey({ key: 'r', ctrlKey: true, metaKey: false, altKey: true })).toBe(false);
    expect(isReloadKey({ key: 's', ctrlKey: true, metaKey: false, altKey: false })).toBe(false);
  });
});

describe('what is at risk and what is collecting', () => {
  test('a paused survey is at risk from a reload but does not keep the computer awake', () => {
    useMissionStore.setState({ activeMission: mission });
    expect(workAtRisk()).toEqual(['Wi-Fi survey']);
    expect(collecting()).toEqual([]);
    useEngineStore.setState({ scanning: true });
    expect(collecting()).toEqual(['Wi-Fi survey']);
  });

  test('names every piece of running work, in one sentence', () => {
    useMissionStore.setState({ activeMission: mission });
    useIntrusionStore.setState({ isActive: true });
    usePassiveSigintStore.setState({ isActive: true });
    const work = workAtRisk();
    expect(work).toEqual(['Wi-Fi survey', 'LAN sweep', 'passive capture']);
    expect(reloadRefusedText(work)).toMatch(/^Reload is off while a Wi-Fi survey, LAN sweep and passive capture are running/);
    expect(reloadRefusedText(['LAN sweep'])).toMatch(/^Reload is off while a LAN sweep is running/);
    expect(keepAwakeReason(['LAN sweep'])).toBe('LOCKON EWAC: LAN sweep running');
  });
});

describe('installWorkGuard', () => {
  test('lets F5 through when nothing is running, and does not ask on unload', () => {
    uninstall = installWorkGuard();
    expect(press({ key: 'F5' }).defaultPrevented).toBe(false);
    expect(unload().defaultPrevented).toBe(false);
    expect(toasts).toEqual([]);
  });

  test('refuses F5 and Ctrl+R during a survey and says why', () => {
    uninstall = installWorkGuard();
    useMissionStore.setState({ activeMission: mission });
    expect(press({ key: 'F5' }).defaultPrevented).toBe(true);
    expect(press({ key: 'r', ctrlKey: true }).defaultPrevented).toBe(true);
    expect(toasts).toHaveLength(2);
    expect(toasts[0]).toEqual({
      message: expect.stringMatching(/Wi-Fi survey is running: reloading would end it/),
      type: 'warning',
    });
    // Other shortcuts are none of its business.
    expect(press({ key: 's', ctrlKey: true }).defaultPrevented).toBe(false);
  });

  test('asks before any other reload while a sweep runs, and stops asking when it ends', () => {
    uninstall = installWorkGuard();
    useIntrusionStore.setState({ isActive: true });
    expect(unload().defaultPrevented).toBe(true);
    useIntrusionStore.setState({ isActive: false });
    expect(unload().defaultPrevented).toBe(false);
  });

  test('holds the computer awake only while collecting, once per change', () => {
    uninstall = installWorkGuard();
    // Told once at install: a page reloaded mid-survey must release what the
    // page before it held, because the host keeps it for the whole process.
    expect(awakeCalls()).toEqual([{ on: false, reason: null }]);
    invoked.length = 0;

    useMissionStore.setState({ activeMission: mission });
    expect(awakeCalls()).toEqual([]);

    useEngineStore.setState({ scanning: true });
    expect(awakeCalls()).toEqual([{ on: true, reason: 'LOCKON EWAC: Wi-Fi survey running' }]);

    // An unrelated store update does not repeat the request.
    useEngineStore.setState({ connected: true });
    expect(awakeCalls()).toHaveLength(1);

    // The reason follows what is running.
    useIntrusionStore.setState({ isActive: true });
    expect(awakeCalls()[1]).toEqual({ on: true, reason: 'LOCKON EWAC: Wi-Fi survey and LAN sweep running' });

    useEngineStore.setState({ scanning: false });
    useIntrusionStore.setState({ isActive: false });
    expect(awakeCalls().at(-1)).toEqual({ on: false, reason: null });
  });

  test('lets the computer sleep again when removed while holding', () => {
    uninstall = installWorkGuard();
    usePassiveSigintStore.setState({ isActive: true });
    expect(awakeCalls().at(-1)).toEqual({ on: true, reason: 'LOCKON EWAC: passive capture running' });
    uninstall();
    uninstall = null;
    expect(awakeCalls().at(-1)).toEqual({ on: false, reason: null });
    // And the keys are no longer guarded.
    expect(press({ key: 'F5' }).defaultPrevented).toBe(false);
  });

  test('a host that refuses the request does not break the guard', async () => {
    whenInvoke('set_keep_awake', () => { throw new Error('PowerCreateRequest failed'); });
    uninstall = installWorkGuard();
    useIntrusionStore.setState({ isActive: true });
    await Promise.resolve();
    expect(press({ key: 'F5' }).defaultPrevented).toBe(true);
  });
});
