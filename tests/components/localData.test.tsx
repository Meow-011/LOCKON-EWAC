/**
 * The LOCAL DATA card in Settings: what it claims about the offline basemap and
 * the CVE snapshot, and what BACK UP NOW does.
 *
 *     npm run test:components
 *
 * The basemap's header is read through MapLibre's protocol, which jsdom cannot
 * serve, so `basemapCoverage` is replaced with the bounds of a real archive --
 * the one this was written against covers Florence, on a machine whose every
 * survey was in Bangkok, and the card showed it as a green "6 MB".
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, act, within } from '@testing-library/react';

vi.mock('../../src/lib/basemap', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/lib/basemap')>()),
  registerBasemapProtocol: () => ({}),
  basemapCoverage: async () => ({ minZoom: 0, maxZoom: 15, bounds: [11.2215, 43.7452, 11.2886, 43.789] }),
}));

import { SettingsPage } from '../../src/pages/SettingsPage';
import { engineIPC } from '../../src/lib/ipc';
import { useEngineStore } from '../../src/stores/engineStore';
import { resetBackupState } from '../../src/lib/databaseBackup';
import { whenSql, resetSqlStub } from './stubs/plugin-sql';
import { whenInvoke, invoked } from './stubs/api-core';

const INSTALLED = {
  installed: true,
  path: 'C:\\Users\\x\\AppData\\Roaming\\com.lockon.ewac\\basemap.pmtiles',
  size_bytes: 6_600_000,
};

function script(centres: { id: string; name: string; lat: number; lon: number }[]) {
  // First match wins, so the survey query is scripted before the catch-all.
  whenSql({ match: 'gps_logs', rows: centres });
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'SELECT', rows: [] });
  whenSql({ match: 'UPDATE', rows: [] });
  whenSql({ match: 'INSERT', rows: [] });
  whenSql({ match: 'DELETE', rows: [] });
  whenSql({ match: 'PRAGMA', rows: [] });
  whenInvoke('basemap_status', () => INSTALLED);
  whenInvoke('open_basemap_folder', () => null);
}

/** The DataRow whose name cell reads `name`. */
async function row(name: RegExp) {
  const label = await screen.findByText(name);
  return label.parentElement as HTMLElement;
}

const BKK = { id: 'm1', name: 'BKK', lat: 13.75, lon: 100.5 };
const DUOMO = { id: 'm2', name: 'FLR', lat: 43.773, lon: 11.256 };

beforeEach(() => {
  resetSqlStub();
  (engineIPC as unknown as { send: unknown }).send = async () => undefined;
  useEngineStore.setState({ cveInfo: null, connected: true } as any);
});

describe('the offline basemap row', () => {
  test('an archive of another city is OUT OF AREA, not a green file size', async () => {
    script([BKK, BKK]);
    render(<SettingsPage />);
    const r = await row(/^Offline basemap$/i);
    const badge = await within(r).findByText('OUT OF AREA');
    expect(badge.className).toMatch(/risk-high/);
    expect(within(r).getByText(/None of your last 2 surveys lies inside this archive/)).toBeTruthy();
    // The size is still there, as a fact rather than a state.
    expect(within(r).queryByTestId('data-row-badge')!.textContent).not.toMatch(/MB/);
    expect(r.textContent).toMatch(/6 MB · z0–z15/);
  });

  test('an archive holding some of the surveys says how many', async () => {
    script([BKK, DUOMO]);
    render(<SettingsPage />);
    const r = await row(/^Offline basemap$/i);
    expect(await within(r).findByText('PARTIAL')).toBeTruthy();
    expect(within(r).getByText(/covers 1 of your last 2 surveys/)).toBeTruthy();
  });

  test('with no survey on record a readable archive is READY and claims nothing more', async () => {
    script([]);
    render(<SettingsPage />);
    const r = await row(/^Offline basemap$/i);
    expect(await within(r).findByText('READY')).toBeTruthy();
    expect(within(r).queryByText(/surveys/)).toBeNull();
  });

  test('OPEN FOLDER asks the host, and sends it nothing to open', async () => {
    script([]);
    render(<SettingsPage />);
    const button = await screen.findByTestId('basemap-open-folder');
    await act(async () => { fireEvent.click(button); });
    const calls = invoked.filter(c => c.cmd === 'open_basemap_folder');
    expect(calls).toHaveLength(1);
    expect(calls[0].args ?? {}).toEqual({});
  });

  test('the notes sit under the facts column, not under the badge', async () => {
    script([BKK]);
    render(<SettingsPage />);
    const r = await row(/^Offline basemap$/i);
    expect(within(r).getByTestId('data-row-notes').className).toMatch(/\bcol-start-3\b/);
  });
});

describe('the CVE row', () => {
  test('a count reads as a count, a date reads the same everywhere', async () => {
    script([]);
    useEngineStore.setState({
      cveInfo: {
        origin: 'snapshot+seed', source: 'NVD', generated_at: '2026-11-29T08:00:00+00:00',
        age_days: 3, stale: false, entry_count: 40631, product_count: 21,
        coverage_note: 'Limited to the 21 products this scanner fingerprints.',
      },
    } as any);
    render(<SettingsPage />);
    const r = await row(/^CVE intelligence$/i);
    expect(r.textContent).toMatch(/40,631 CVEs across 21 products/);
    expect(r.textContent).toMatch(/generated 29 Nov 2026/);
    expect(r.textContent).not.toMatch(/11\/29\/2026/);
  });
});

describe('the database backup row', () => {
  const SAVED = {
    path: 'C:\\Users\\x\\Downloads\\LOCKON-EWAC-backup-2026-12-18-143005.db',
    size_bytes: 13_107_200,
  };

  // The last result is kept for the session, outside the card; each test starts with none.
  beforeEach(() => { resetBackupState(); });

  const calls = (cmd: string) => invoked.filter(c => c.cmd === cmd);

  test('BACK UP NOW asks the host, sends no path, and shows where the copy went', async () => {
    script([]);
    whenInvoke('backup_database', () => SAVED);
    whenInvoke('show_backup_in_folder', () => null);
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    expect(within(r).queryByTestId('backup-show-in-folder')).toBeNull();

    await act(async () => { fireEvent.click(within(r).getByTestId('backup-now')); });
    expect(calls('backup_database')).toHaveLength(1);
    expect(calls('backup_database')[0].args ?? {}).toEqual({});
    expect((await within(r).findByText('SAVED')).className).toMatch(/signal-strong/);
    expect(r.textContent).toMatch(/12\.5 MB · LOCKON-EWAC-backup-2026-12-18-143005\.db/);
    expect(within(r).getByTitle(SAVED.path).textContent).toContain(SAVED.path);

    // The host remembers the file; the page does not name it.
    await act(async () => { fireEvent.click(within(r).getByTestId('backup-show-in-folder')); });
    expect(calls('show_backup_in_folder')).toHaveLength(1);
    expect(calls('show_backup_in_folder')[0].args ?? {}).toEqual({});
  });

  test('while it runs the button is disabled and says so, and a second press starts nothing', async () => {
    script([]);
    let finish: (b: typeof SAVED) => void = () => {};
    whenInvoke('backup_database', () => new Promise(resolve => { finish = resolve; }));
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    const button = within(r).getByTestId('backup-now') as HTMLButtonElement;
    expect(button.textContent).toMatch(/^Back up now$/i);

    await act(async () => { fireEvent.click(button); });
    expect(button.disabled).toBe(true);
    expect(button.textContent).toBe('Backing up…');
    await act(async () => { fireEvent.click(button); });
    expect(calls('backup_database')).toHaveLength(1);

    await act(async () => { finish(SAVED); });
    expect(button.disabled).toBe(false);
    expect(button.textContent).toMatch(/^Back up now$/i);
    expect(within(r).getByText('SAVED')).toBeTruthy();
  });

  test('a failure is shown in plain words, with no folder to show', async () => {
    script([]);
    // The host rejects with a sentence, as a Tauri command's Err does.
    whenInvoke('backup_database', () => {
      throw 'There is not enough free space in C:\\Users\\x\\Downloads for the backup.';
    });
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);

    await act(async () => { fireEvent.click(within(r).getByTestId('backup-now')); });
    expect(await within(r).findByText('There is not enough free space in C:\\Users\\x\\Downloads for the backup.'))
      .toBeTruthy();
    expect(within(r).getByText('FAILED').className).toMatch(/risk-critical/);
    expect(within(r).queryByTestId('backup-show-in-folder')).toBeNull();
    expect((within(r).getByTestId('backup-now') as HTMLButtonElement).disabled).toBe(false);
  });
});
