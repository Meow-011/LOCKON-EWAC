/**
 * Ctrl+S: start, pause and resume a survey from the keyboard.
 *
 *     npm run test:components
 *
 * Why this exists. Nothing drove the shortcut. Held down, the key repeats some
 * thirty times a second and each repeat was a press, so one long press wrote a
 * PAUSE and a RESUME into the mission's record for every repeat; and with the
 * engine offline it did nothing at all and said nothing. It now calls the top
 * bar's own functions (`src/lib/surveyControl.ts`).
 */
import { beforeEach, afterEach, describe, expect, test, vi } from 'vitest';
import { fireEvent, render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

import { useKeyboardShortcuts } from '../../src/hooks/useKeyboardShortcuts';
import { useEngineStore } from '../../src/stores/engineStore';
import { useMissionStore } from '../../src/stores/missionStore';
import { engineIPC } from '../../src/lib/ipc';
import { resetSqlStub, sqlCalls, whenSql } from './stubs/plugin-sql';

function Host() {
  useKeyboardShortcuts();
  return null;
}

let sent: string[] = [];
let toasts: string[] = [];
const onToast = (e: Event) => toasts.push((e as CustomEvent).detail.message);
const setConnected = (v: boolean) => { (engineIPC as unknown as { _connected: boolean })._connected = v; };
const events = () => sqlCalls.filter(c => /INSERT\s+INTO\s+mission_events/i.test(c.sql)).map(c => c.args![1]);
/** The key as a browser sends it; true when the browser's own Save dialog is left to open. */
const ctrlS = (repeat = false) => fireEvent.keyDown(window, { key: 's', ctrlKey: true, repeat });

beforeEach(() => {
  sent = [];
  toasts = [];
  resetSqlStub();
  for (const match of ['journal_mode', 'SELECT', 'INSERT', 'UPDATE', 'PRAGMA']) whenSql({ match, rows: [] });
  (engineIPC as unknown as { send: unknown }).send = async (cmd: string) => { sent.push(cmd); };
  window.addEventListener('lockon:toast', onToast);
  setConnected(true);
  useEngineStore.setState({ connected: true, scanning: false } as any);
  useMissionStore.setState({ activeMission: { id: 'M1', name: 'M', is_simulated: 0 } } as any);
  render(<MemoryRouter><Host /></MemoryRouter>);
});
afterEach(() => {
  window.removeEventListener('lockon:toast', onToast);
  setConnected(false);
  useMissionStore.setState({ activeMission: null } as any);
  useEngineStore.setState({ scanning: false } as any);
});

describe('Ctrl+S', () => {
  test('held down is one press, and never the browser\'s Save dialog', async () => {
    useEngineStore.setState({ scanning: true } as any);
    ctrlS();
    for (let i = 0; i < 30; i++) expect(ctrlS(true)).toBe(false);
    await vi.waitFor(() => expect(events()).toEqual(['PAUSED']));
    await new Promise(r => setTimeout(r, 20));
    expect(sent).toEqual(['stop_scan']);
    expect(events()).toEqual(['PAUSED']);
    // Pressed again, it resumes.
    ctrlS();
    await vi.waitFor(() => expect(events()).toEqual(['PAUSED', 'RESUMED']));
    expect(sent).toEqual(['stop_scan', 'start_scan']);
  });

  test('with the engine offline it says so instead of doing nothing', () => {
    setConnected(false);
    ctrlS();
    expect(sent).toEqual([]);
    expect(toasts.join(' ')).toMatch(/engine is not connected, so the survey stays PAUSED/);
  });
});
