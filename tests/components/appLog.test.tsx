/**
 * The page's part of the app's own log (src/lib/appLog.ts).
 *
 * The log must never hold an SSID, BSSID, MAC, IP address, host name,
 * coordinate, passphrase or password. The page sends an error's name and
 * message only, masked before they leave it; the host masks them again by the
 * same rules (src-tauri/src/app_log.rs), and both are tested against one list of
 * cases, tests/app-log-cases.json. These tests hold the page's side: the
 * masking, the cut to 300 characters, the limit of 10 a minute and 100 a load,
 * and the three ways an error reaches it.
 */
import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, test, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { invoked, whenInvoke } from './stubs/api-core';
import { ErrorBoundary } from '../../src/components/common/ErrorBoundary';
import {
  createLimit, describeError, installAppLog, maskMessage, recordPageError, resetAppLogLimit,
  MESSAGE_CHARS, PAGE_PER_LOAD, PAGE_PER_MINUTE,
} from '../../src/lib/appLog';

const { cases } = JSON.parse(readFileSync('tests/app-log-cases.json', 'utf8')) as {
  cases: { why: string; in: string; out: string }[];
};

const sent = () => invoked.filter(c => c.cmd === 'app_log').map(c => c.args);

beforeEach(() => {
  resetAppLogLimit();
  whenInvoke('app_log', () => undefined);
});

describe('what an error message becomes before it leaves the page', () => {
  test('every case in the list the host is tested against', () => {
    expect(cases.length).toBeGreaterThanOrEqual(20);
    for (const c of cases) expect(maskMessage(c.in), c.why).toBe(c.out);
  });

  test('no more than 300 characters, the last of them …', () => {
    const masked = maskMessage(`TypeError ${'word '.repeat(400)}`);
    expect(Array.from(masked)).toHaveLength(MESSAGE_CHARS);
    expect(masked.endsWith('…')).toBe(true);
    // Read to 2,000 characters and back to a space: the address that the cut
    // would leave half of, after a URL that masks to five characters, goes.
    expect(maskMessage(`https://${'x'.repeat(1985)} 192.0.2.17`)).toBe('<url>');
  });

  test('a plain name is kept, anything else is Error, and nothing but the message is read', () => {
    expect(describeError(new TypeError('could not reach 192.0.2.17'))).toEqual({
      name: 'TypeError', message: 'could not reach <ip>',
    });
    const named = new Error('x');
    named.name = 'Port Kestrel Guest';
    expect(describeError(named).name).toBe('Error');
    expect(describeError('lost 00:00:5E:00:53:01')).toEqual({ name: 'Error', message: 'lost <mac>' });
    // A thrown object is not read at all: it can be anything the page held.
    expect(describeError({ ssid: 'Port Kestrel Guest' })).toEqual({ name: 'Error', message: '(not an Error: object)' });
    expect(describeError(undefined)).toEqual({ name: 'Error', message: '(not an Error: undefined)' });
  });
});

describe('how many are sent', () => {
  test('ten a minute, then none until a minute has passed since the first', () => {
    let now = 0;
    const admit = createLimit(PAGE_PER_MINUTE, PAGE_PER_LOAD, () => now);
    for (let n = 0; n < 10; n++) { now = n * 1000; expect(admit()).toBe(true); }
    now = 10_000; expect(admit()).toBe(false);
    now = 59_999; expect(admit()).toBe(false);
    now = 60_000; expect(admit()).toBe(true);
  });

  test('a hundred a page load, however slowly they come', () => {
    let now = 0;
    const admit = createLimit(PAGE_PER_MINUTE, PAGE_PER_LOAD, () => now);
    let admitted = 0;
    for (let n = 0; n < 150; n++) { now = n * 60_000; if (admit()) admitted++; }
    expect(admitted).toBe(100);
  });

  test('the next one sent says how many were not, so the log shows where a loop was cut', () => {
    let now = 0;
    resetAppLogLimit(() => now);
    for (let n = 0; n < 13; n++) recordPageError('error', new Error(`boom ${n}`));
    expect(sent()).toHaveLength(10);
    expect(sent().some(args => 'dropped' in (args as object))).toBe(false);
    now = 60_000;
    recordPageError('error', new Error('a minute later'));
    expect(sent()[10]).toEqual({ kind: 'error', name: 'Error', message: 'a minute later', dropped: 3 });
    // Counted from nothing again once said.
    now = 60_001;
    recordPageError('error', new Error('then'));
    expect(sent()[11]).toEqual({ kind: 'error', name: 'Error', message: 'then' });
  });
});

describe('how an error reaches the log', () => {
  test('an uncaught error and an unhandled rejection are sent, masked, until removed', () => {
    const remove = installAppLog(window);
    try {
      window.dispatchEvent(new ErrorEvent('error', {
        error: new TypeError('could not reach 192.0.2.17'),
        message: 'Uncaught TypeError: could not reach 192.0.2.17',
      }));
      const rejection = Object.assign(new Event('unhandledrejection'), {
        reason: new Error('position 19.8421, -141.2367 refused'),
      });
      window.dispatchEvent(rejection);
      expect(sent()).toEqual([
        { kind: 'error', name: 'TypeError', message: 'could not reach <ip>' },
        { kind: 'rejection', name: 'Error', message: 'position <num>, -<num> refused' },
      ]);
    } finally {
      remove();
    }
    // Vitest reports an error event nothing listens for as uncaught, so the
    // test listens itself while it checks that the log no longer does.
    const absorb = (event: Event) => event.preventDefault();
    window.addEventListener('error', absorb);
    try {
      window.dispatchEvent(new ErrorEvent('error', { error: new Error('after') }));
    } finally {
      window.removeEventListener('error', absorb);
    }
    expect(sent()).toHaveLength(2);
  });

  test("an error boundary sends the error's name and message and nothing of the props", () => {
    function Thrower(props: { ssid: string }): JSX.Element {
      throw new Error(`lost ${props.ssid ? '00:00:5E:00:53:01' : ''} password=hunter2`);
    }
    const quiet = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      render(
        <ErrorBoundary fallback={() => <p>fault drawn</p>}>
          <Thrower ssid="Port Kestrel Guest" />
        </ErrorBoundary>,
      );
    } finally {
      quiet.mockRestore();
    }
    expect(screen.getByText('fault drawn')).toBeTruthy();
    expect(sent()).toEqual([{ kind: 'boundary', name: 'Error', message: 'lost <mac> password=<withheld>' }]);
    expect(JSON.stringify(invoked)).not.toContain('Port Kestrel');
  });

  test('a host that does not answer is let be', async () => {
    whenInvoke('app_log', () => { throw new Error('host gone'); });
    expect(() => recordPageError('error', new Error('boom'))).not.toThrow();
    // The rejection is caught: an unhandled one would fail this file.
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(sent()).toHaveLength(1);
  });
});
