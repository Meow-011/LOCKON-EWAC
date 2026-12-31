/**
 * Passive LAN discovery: the panel must not say it is recording when nothing is.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * `toggleSigint` sent its start command with `.catch(console.error)`
 * and then ran `setActive(true)` unconditionally. `engineIPC.send` rejects when the
 * sidecar is not attached — `throw new Error('Engine not connected')` when `child` is
 * null, which is the state during the reconnect backoff — so the panel showed ACTIVE,
 * started its mission timer and displayed "Awaiting Broadcast Traffic…" while nothing
 * reached the engine and nothing on the engine side could ever emit `passive_stopped`
 * to undo it. `setErrorMsg(null)` had already cleared the one row that might have said
 * so.
 *
 * This is the first test in the project that renders a component, and it is this one
 * because the fix is a state transition with no database and no map behind it: the whole
 * claim is "ACTIVE only if the engine took the command", which is exactly what a render
 * can check and `tsc` cannot.
 */
import { describe, expect, test, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { PassiveSigintView } from '../../src/components/intrusion/PassiveSigintView';
import { engineIPC } from '../../src/lib/ipc';
import { usePassiveSigintStore } from '../../src/stores/passiveSigintStore';
import { useEngineStore } from '../../src/stores/engineStore';

/** The engine's answer to a `send`, controlled per test. */
function engineAccepts() {
  // The real `send` writes to the sidecar's stdin. Replacing it here keeps the test
  // about the component's state machine rather than about the IPC layer, which
  // `tests/ipc.test.mjs` already covers against a stub child process.
  (engineIPC as unknown as { send: unknown }).send = async () => undefined;
}

function engineRefuses(message = 'Engine not connected') {
  (engineIPC as unknown as { send: unknown }).send = async () => {
    throw new Error(message);
  };
}

const sent: { cmd: string; data?: Record<string, unknown> }[] = [];
function engineRecords() {
  sent.length = 0;
  // The payload is recorded as well as the name, because the test below is named
  // for the interface and asserted only the names — so the defect it exists for,
  // the interface omitted entirely while the header claimed to show it, would
  // have gone straight past it.
  (engineIPC as unknown as { send: unknown }).send = async (cmd: string, data?: Record<string, unknown>) => {
    sent.push({ cmd, data });
  };
}

beforeEach(() => {
  usePassiveSigintStore.getState().reset?.();
  useEngineStore.setState({ config: { ...useEngineStore.getState().config, interfaceName: 'Wi-Fi' } });
});

describe('the SIGINT control', () => {
  test('starts as idle and offers to initiate', () => {
    render(<PassiveSigintView />);
    expect(screen.getByRole('button', { name: /INITIATE SIGINT/i })).toBeTruthy();
  });

  test('goes ACTIVE when the engine accepts the command', async () => {
    engineAccepts();
    render(<PassiveSigintView />);
    await userEvent.click(screen.getByRole('button', { name: /INITIATE SIGINT/i }));
    expect(await screen.findByRole('button', { name: /CEASE MONITORING/i })).toBeTruthy();
  });

  test('stays idle when the engine refuses the command', async () => {
    /*
      The defect. A rejected `send` went to `console.error` and the panel went ACTIVE
      anyway — with a running timer and "Awaiting Broadcast Traffic…" over a capture
      that did not exist, and no engine-side event able to correct it.
    */
    engineRefuses();
    render(<PassiveSigintView />);
    await userEvent.click(screen.getByRole('button', { name: /INITIATE SIGINT/i }));

    expect(screen.getByRole('button', { name: /INITIATE SIGINT/i })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /CEASE MONITORING/i })).toBeNull();
  });

  test('says why it did not start', async () => {
    // Silence here is the worst outcome: the operator believes a capture is running.
    engineRefuses('Engine not connected');
    render(<PassiveSigintView />);
    await userEvent.click(screen.getByRole('button', { name: /INITIATE SIGINT/i }));

    const message = await screen.findByText(/Could not start passive capture/i);
    expect(message.textContent).toMatch(/Nothing is being recorded/i);
  });

  // Item 13 of the review of v2.1.3: a reason with a full stop of its own was given a second.
  test('a reason that ends with a full stop is not given a second', async () => {
    engineRefuses('The engine is not running.');
    render(<PassiveSigintView />);
    await userEvent.click(screen.getByRole('button', { name: /INITIATE SIGINT/i }));

    const message = await screen.findByText(/Could not start passive capture/i);
    expect(message.textContent)
      .toBe('Could not start passive capture: The engine is not running. Nothing is being recorded.');
  });

  test('the start command is sent with the selected interface', async () => {
    engineRecords();
    render(<PassiveSigintView />);
    await userEvent.click(screen.getByRole('button', { name: /INITIATE SIGINT/i }));

    // The defect this guards is the interface being omitted while the header
    // claims to show it, so the payload is what is checked, not only the name.
    const starts = sent.filter(c => c.cmd.startsWith('start_'));
    expect(starts.map(c => c.cmd)).toEqual(['start_passive']);
    for (const call of starts) {
      expect(call.data?.interface).toBe('Wi-Fi');
    }
  });
});
