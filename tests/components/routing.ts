/**
 * The engine router's LAN audit handlers, attached for a page test.
 *
 * In the application they are attached once, at start-up, for the life of the
 * app, and they are what records an inspection's result: the LAN AUDIT page
 * only reads it. A page test that emits a result therefore needs them, the same
 * way the application has them, or it would be testing a page that never
 * receives one.
 *
 * Writing the findings to SQLite is outside what a page test scripts, so the
 * `upsertFindings` those handlers start fails against the SQL stub and is
 * logged, exactly as a failed write is in the application.
 */
import { afterEach, beforeEach } from 'vitest';
import { registerIntrusionEvents } from '../../src/lib/engineEvents/intrusion';
import { registerPassiveEvents } from '../../src/lib/engineEvents/passive';
import { routerContext } from '../../src/lib/engineEvents/context';

/** What the router asked to show, per test. */
export const routedToasts: { message: string; type?: string }[] = [];

export function attachLanAuditRouting() {
  let detach: (() => void) | null = null;
  let detachPassive: (() => void) | null = null;
  beforeEach(() => {
    routedToasts.length = 0;
    detach = registerIntrusionEvents(routerContext({
      showToast: (message, type) => { routedToasts.push({ message, type }); },
      setConnError: () => {},
    }));
    // The passive capture's hosts and state, which its view only reads.
    detachPassive = registerPassiveEvents();
  });
  afterEach(() => {
    detach?.(); detach = null;
    detachPassive?.(); detachPassive = null;
  });
}
