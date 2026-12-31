/**
 * SCAN HISTORY: how each sweep ended, what COMPARE says of one that did not
 * finish, a read that fails, and opening a sweep from the keyboard.
 *
 *     npm run test:components
 *
 * Why this exists. `completed_at` is written when a sweep ends however it ends,
 * and it was all the history and COMPARE read: a sweep stopped after 8 hosts was
 * labelled COMPLETE, and the other 32 of the network were listed as GONE with
 * no word that the sweep had never reached them (the review of the v2.1.5
 * candidate). What the row records is held against real SQLite in
 * `tests/database.test.mjs`; here it is what the operator reads.
 */
import { beforeEach, describe, expect, test, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { ScanHistoryDrawer } from '../../src/components/intrusion/ScanHistoryDrawer';
import { SightingHistory } from '../../src/components/intrusion/drawer/SightingHistory';
import { compareSweeps, probedPortsRecord, type SweepEnd } from '../../src/lib/sweepCompare';
import { resetSqlStub, whenSql } from './stubs/plugin-sql';
import { whenInvoke } from './stubs/api-core';

const NET = '192.0.2.0/24';
const OTHER = '198.51.100.0/24';
const FULL: SweepEnd = { stopped: false, finished: [NET], unfinished: [] };
const STOPPED: SweepEnd = { stopped: true, finished: [], unfinished: [NET] };

const ports = (end?: SweepEnd) => JSON.stringify({ ...JSON.parse(probedPortsRecord('QUICK')!), ...(end ? { end } : {}) });
const hosts = (n: number, net = '192.0.2', from = 1) =>
  Array.from({ length: n }, (_, i) => ({ ip: `${net}.${from + i}`, ports: [] }));
const sweep = (found: { ip: string; ports: [] }[], end?: SweepEnd, over = {}) => ({
  subnet: NET, subnets: JSON.stringify([{ cidr: NET, ssid: null }]), scan_mode: 'QUICK',
  probed_ports: ports(end), completed_at: '2026-12-08 10:05:00', hosts: found, ...over,
});

describe('COMPARE with a sweep that did not finish', () => {
  test('32 hosts a stopped sweep never reached are not gone, and it says why', () => {
    const d = compareSweeps(sweep(hosts(40), FULL), sweep(hosts(8), STOPPED));
    expect(d.gone).toEqual([]);
    expect(d.unseen).toHaveLength(32);
    expect(d.caveats).toHaveLength(1);
    expect(d.caveats[0]).toMatch(/^The later sweep was stopped before it finished: .*not as gone/);
  });

  test('a host missing from a subnet the stopped sweep had finished is gone', () => {
    const both = { subnets: JSON.stringify([{ cidr: NET, ssid: null }, { cidr: OTHER, ssid: null }]) };
    const d = compareSweeps(
      sweep([...hosts(3), ...hosts(3, '198.51.100')], FULL, both),
      sweep([...hosts(1), ...hosts(1, '198.51.100')], { stopped: true, finished: [OTHER], unfinished: [NET] }, both));
    expect(d.gone.map(h => h.ip)).toEqual(['198.51.100.2', '198.51.100.3']);
    expect(d.unseen.map(h => h.ip)).toEqual(['192.0.2.2', '192.0.2.3']);
    expect(d.caveats.join(' ')).toContain(`it had finished ${OTHER}`);
    expect(d.subnets).toEqual([
      { cidr: NET, added: 0, gone: 0, unseen: 2, opened: 0, closed: 0 },
      { cidr: OTHER, added: 0, gone: 2, unseen: 0, opened: 0, closed: 0 },
    ]);
  });

  test('a subnet that stopped early in a sweep that ran on is the only one held back', () => {
    const both = { subnets: JSON.stringify([{ cidr: NET, ssid: null }, { cidr: OTHER, ssid: null }]) };
    const d = compareSweeps(
      sweep([...hosts(2), ...hosts(2, '198.51.100')], FULL, both),
      sweep([], { stopped: false, finished: [NET], unfinished: [OTHER] }, both));
    expect(d.gone.map(h => h.ip)).toEqual(['192.0.2.1', '192.0.2.2']);
    expect(d.unseen.map(h => h.ip)).toEqual(['198.51.100.1', '198.51.100.2']);
    expect(d.caveats.join(' ')).toContain(`The later sweep did not finish ${OTHER}`);
  });

  test('against an earlier sweep that was stopped, a new host may only be newly reached', () => {
    const d = compareSweeps(sweep(hosts(8), STOPPED), sweep(hosts(40), FULL));
    expect(d.added).toHaveLength(32);
    expect(d.caveats).toEqual([
      'The earlier sweep was stopped before it finished: a host listed as new may be one it never reached.']);
  });

  test('a sweep with no end recorded at all, cut off by the app closing, calls nothing gone', () => {
    const d = compareSweeps(sweep(hosts(4), FULL), sweep(hosts(1), undefined, { completed_at: null }));
    expect(d.gone).toEqual([]);
    expect(d.unseen).toHaveLength(3);
    expect(d.caveats[0]).toMatch(/^The later sweep did not complete/);
  });

  test('two sweeps that ran to their end say nothing, and a missing host is gone', () => {
    const d = compareSweeps(sweep(hosts(4), FULL), sweep(hosts(3), FULL));
    expect(d.gone.map(h => h.ip)).toEqual(['192.0.2.4']);
    expect(d.unseen).toEqual([]);
    expect(d.caveats).toEqual([]);
  });

  test('an older sweep that does not say how it ended is said to be one, only where it matters', () => {
    const missing = compareSweeps(sweep(hosts(4)), sweep(hosts(3)));
    expect(missing.gone).toHaveLength(1);
    expect(missing.caveats).toHaveLength(1);
    expect(missing.caveats[0]).toMatch(/^The later sweep was recorded before v2\.1\.5.*reads as gone\.$/);
    expect(compareSweeps(sweep(hosts(4)), sweep(hosts(4))).caveats).toEqual([]);
    // Its archive tells.
    const told = compareSweeps(sweep(hosts(4)), sweep(hosts(3), undefined, { archived_end: STOPPED }));
    expect(told.gone).toEqual([]);
    expect(told.unseen).toHaveLength(1);
  });
});

const row = (id: string, over = {}) => ({
  id, subnet: NET, subnets: null, scan_mode: 'QUICK', probed_ports: ports(FULL), host_count: 2,
  started_at: '2026-12-08 10:00:00', completed_at: '2026-12-08 10:05:00', ...over,
});

function drawer(sessions: any[]) {
  const onSessions = vi.fn();
  render(<ScanHistoryDrawer open sessions={sessions} onSessions={onSessions} onClose={() => {}} onNewSweep={() => {}} onRescan={() => {}} />);
  return onSessions;
}

beforeEach(() => {
  resetSqlStub();
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'secure_delete' });
  whenSql({ match: 'maintenance_flags', rows: [] });
  whenSql({ match: 'UPDATE missions' });
});

describe('the history', () => {
  test('labels a stopped sweep STOPPED, a finished one COMPLETE, and an older one neither', () => {
    drawer([
      row('full'),
      row('halt', { probed_ports: ports(STOPPED) }),
      row('part', { probed_ports: ports({ stopped: false, finished: [], unfinished: [OTHER] }) }),
      row('old', { probed_ports: ports() }),
      row('oldhalt', { probed_ports: null, archived_end: STOPPED }),
      row('open', { completed_at: null, probed_ports: ports() }),
    ]);
    const labels = screen.getAllByTestId('sweep-end');
    expect(labels.map(l => l.textContent)).toEqual(['COMPLETE', 'STOPPED', 'STOPPED', 'ENDED', 'STOPPED']);
    expect(labels[3].title).toMatch(/before v2\.1\.5.*may not have finished/);
  });

  test('COMPARE lists what a stopped sweep did not see apart from what is gone', async () => {
    whenSql({ match: 'FROM intrusion_hosts WHERE session_id', rows: args =>
      (args[0] === 'old' ? hosts(3) : hosts(1)).map((h, i) => ({ id: i, ip: h.ip })) });
    whenSql({ match: 'FROM intrusion_ports p', rows: [] });
    drawer([row('new', { probed_ports: ports(STOPPED) }), row('old', { started_at: '2026-12-01 10:00:00' })]);
    for (const b of screen.getAllByRole('button', { name: `Compare session ${NET}` })) await userEvent.click(b);
    const panel = await screen.findByTestId('sweep-comparison');
    expect(await within(panel).findByText('NOT SEEN, PERHAPS NOT REACHED (2)')).toBeTruthy();
    expect(within(panel).queryByText(/^GONE/)).toBeNull();
    expect(panel.textContent).toMatch(/The later sweep was stopped before it finished/);
    expect(panel.textContent).not.toMatch(/No host or port differs/);
  });

  test('a sweep\'s hosts open and close from the keyboard, and the button says which', async () => {
    whenSql({ match: 'FROM intrusion_hosts WHERE session_id', rows: [{ id: 1, ip: '192.0.2.5' }] });
    whenSql({ match: 'FROM intrusion_ports p', rows: [] });
    drawer([row('one', { subnet: `${NET} [KESTREL]` })]);
    const open = screen.getByRole('button', { name: /^192\.0\.2\.0\/24 \[KESTREL\]: hosts found by the sweep of 2026-12-08/ });
    expect(open.getAttribute('aria-expanded')).toBe('false');
    open.focus();
    await userEvent.keyboard('{Enter}');
    expect(await screen.findByText('192.0.2.5')).toBeTruthy();
    expect(open.getAttribute('aria-expanded')).toBe('true');
    expect(document.getElementById(open.getAttribute('aria-controls')!)!.textContent).toContain('192.0.2.5');
    await userEvent.keyboard(' ');
    expect(open.getAttribute('aria-expanded')).toBe('false');
    await waitFor(() => expect(screen.queryByText('192.0.2.5')).toBeNull());
  });

  test('hosts that cannot be read are said to be unread, and can be tried again', async () => {
    let locked = true;
    whenSql({ match: 'FROM intrusion_hosts WHERE session_id', rows: () => {
      if (locked) throw new Error('database is locked');
      return [{ id: 1, ip: '192.0.2.5' }];
    } });
    whenSql({ match: 'FROM intrusion_ports p', rows: [] });
    drawer([row('one')]);
    await userEvent.click(screen.getByText('2 nodes'));
    expect((await screen.findByRole('alert')).textContent).toMatch(/Could not read this sweep's hosts: database is locked/);
    expect(screen.queryByText(/No host was recorded/)).toBeNull();
    locked = false;
    await userEvent.click(screen.getByRole('button', { name: 'TRY AGAIN' }));
    expect(await screen.findByText('192.0.2.5')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  test('a deleted sweep leaves the list without the list being read again', async () => {
    whenInvoke('db_transaction', () => [0, 0, 0, 0, 0, 0, 1]);
    whenSql({ match: 'VACUUM' });
    whenSql({ match: 'wal_checkpoint', rows: [{ busy: 0, log: 0, checkpointed: 0 }] });
    whenSql({ match: 'FROM scan_sessions', throws: 'database is locked' });
    const onSessions = drawer([row('one'), row('two')]);
    await userEvent.click(screen.getAllByRole('button', { name: `Delete session ${NET}` })[0]);
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /^DELETE$/ }));
    await waitFor(() => expect(onSessions).toHaveBeenCalled());
    expect(onSessions.mock.calls[0][0].map((s: any) => s.id)).toEqual(['two']);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });
});

describe('the sighting history', () => {
  test('a read that fails is not "first time recorded"', async () => {
    let locked = true;
    whenSql({ match: 'JOIN scan_sessions s ON h.session_id', rows: () => {
      if (locked) throw new Error('database is locked');
      return [];
    } });
    whenSql({ match: 'GROUP BY h.ip', rows: [] });
    render(<SightingHistory mac="00:00:5E:00:53:01" />);
    expect((await screen.findByRole('alert')).textContent).toMatch(/Could not read the sighting history: database is locked/);
    expect(screen.queryByText(/First time this MAC/)).toBeNull();
    expect(screen.queryByText(/0 RECORDS/)).toBeNull();
    locked = false;
    await userEvent.click(screen.getByRole('button', { name: 'TRY AGAIN' }));
    expect(await screen.findByText(/First time this MAC has been recorded/)).toBeTruthy();
  });
});
