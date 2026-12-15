/**
 * The busyness of the segment on screen must be the engine's, not the feed's.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * `passive_host` is rate limited per host, so a still list on a chattering link
 * reads like a quiet network. The engine's `passive_summary` says how much it
 * held back, and `get_feed_stats` exists, in its own words, "so a quiet feed is
 * never read as a quiet network". These tests hold that the summary is asked for
 * while capturing and once more before stopping, and that what it says reaches
 * the screen with its meaning attached.
 */
import { describe, expect, test, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { PassiveSigintView } from '../../src/components/intrusion/PassiveSigintView';
import { engineIPC } from '../../src/lib/ipc';
import { registerPassiveEvents } from '../../src/lib/engineEvents/passive';
import { usePassiveSigintStore } from '../../src/stores/passiveSigintStore';
import { useEngineStore } from '../../src/stores/engineStore';

function emit(event: string, data: Record<string, unknown>) {
  const listeners = (engineIPC as unknown as {
    listeners: Map<string, ((m: unknown) => void)[]>;
  }).listeners;
  for (const h of [...(listeners.get(event) ?? [])]) h({ event, data, ts: 'test' });
}

const sent: string[] = [];
function engineRecords() {
  sent.length = 0;
  (engineIPC as unknown as { send: unknown }).send = async (cmd: string) => { sent.push(cmd); };
}

// The summary reaches the store through the app's engine routing, as in the
// app; the view only reads it.
let detachPassive: (() => void) | null = null;

beforeEach(() => {
  usePassiveSigintStore.getState().reset?.();
  useEngineStore.setState({ config: { ...useEngineStore.getState().config, interfaceName: 'Wi-Fi' } });
  engineRecords();
  detachPassive = registerPassiveEvents();
});

afterEach(() => {
  detachPassive?.();
  detachPassive = null;
});

/** Start the capture, which is what begins the polling. */
async function start() {
  await userEvent.click(screen.getByRole('button', { name: /INITIATE SIGINT/i }));
  await screen.findByRole('button', { name: /CEASE MONITORING/i });
}

describe('the authoritative counts are requested at all', () => {
  test('the summary is asked for once the capture is running', async () => {
    render(<PassiveSigintView />);
    await start();
    await waitFor(() => expect(sent).toContain('get_passive_summary'));
  });

  test('nothing is asked for while the panel is idle', async () => {
    // Polling a capture that is not running would be noise, and a reply would
    // correct figures that belong to a previous run.
    render(<PassiveSigintView />);
    await new Promise(r => setTimeout(r, 50));
    expect(sent).not.toContain('get_passive_summary');
  });

  test('it is asked for one last time when the operator stops', async () => {
    // Before the stop, so the final figures left on screen are the engine's.
    render(<PassiveSigintView />);
    await start();
    sent.length = 0;
    await userEvent.click(screen.getByRole('button', { name: /CEASE MONITORING/i }));

    expect(sent.indexOf('get_passive_summary')).toBeGreaterThan(-1);
    expect(sent.indexOf('get_passive_summary')).toBeLessThan(sent.indexOf('stop_passive'));
  });
});

describe('a quiet feed is not reported as a quiet network', () => {
  test('the suppressed count is stated, with what it does and does not mean', async () => {
    render(<PassiveSigintView />);
    await start();
    emit('passive_summary', {
      hosts: [], total: 0,
      feed: { suppressed_repeat_events: 1234, min_interval_seconds: 5 },
    });

    const note = await screen.findByText(/held back by the/i);
    expect(note.textContent).toMatch(/1,234/);
    // Both halves of the claim: the list is complete, the traffic is not.
    expect(note.textContent).toMatch(/already listed here/i);
    expect(note.textContent).toMatch(/heavier than it looks/i);
  });

  test('nothing is claimed when nothing was suppressed', async () => {
    // A banner reading "0 repeat sightings held back" is noise that teaches the
    // operator to skip the line for the run where it says 1,234.
    render(<PassiveSigintView />);
    await start();
    emit('passive_summary', { hosts: [], total: 0, feed: { suppressed_repeat_events: 0, min_interval_seconds: 5 } });

    await waitFor(() => expect(screen.queryByText(/held back by the/i)).toBeNull());
  });

  test('an engine that sends no feed stats produces no claim', async () => {
    // An older sidecar, or one that could not read them. Absent is not zero.
    render(<PassiveSigintView />);
    await start();
    emit('passive_summary', { hosts: [], total: 0 });

    await waitFor(() => expect(screen.queryByText(/held back by the/i)).toBeNull());
  });
});
