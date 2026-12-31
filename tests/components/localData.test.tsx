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

  // Item 13 of the review of v2.1.3: a reason with a full stop of its own was given a second.
  test('a check or OPEN FOLDER that fails ends the reason with one full stop', async () => {
    script([]);
    // basemap.rs's words when the app's data folder cannot be found: no full stop.
    whenInvoke('basemap_status', () => { throw 'the application data directory could not be resolved: unknown path'; });
    // explorer.rs's words where Explorer cannot be used: one full stop.
    whenInvoke('open_basemap_folder', () => { throw 'Opening the folder is only supported on Windows.'; });
    render(<SettingsPage />);
    const r = await row(/^Offline basemap$/i);
    expect(await within(r).findByText(
      'The offline basemap could not be checked — the application data directory could not be resolved: unknown path.',
    )).toBeTruthy();
    await act(async () => { fireEvent.click(within(r).getByTestId('basemap-open-folder')); });
    expect(await within(r).findByText('The folder could not be opened: Opening the folder is only supported on Windows.'))
      .toBeTruthy();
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

  const DOWNLOADED = {
    origin: 'snapshot+seed', source: 'NVD', generated_at: '2026-12-12T08:00:00+00:00',
    age_days: 10, stale: false, entry_count: 34770, product_count: 21,
    coverage_note: 'Limited to the 21 products this scanner fingerprints.',
  };

  /*
    After an upgrade, data an earlier version downloaded matches each range only
    in the version line it starts in. The row said so in grey, under a green
    "10 DAYS OLD", so nothing on the screen looked wrong while findings were missing.
  */
  test('data that does not compare ranges is UPDATE NEEDED, amber, and says what it misses', async () => {
    script([]);
    useEngineStore.setState({ cveInfo: { ...DOWNLOADED, compares_ranges: false } } as any);
    render(<SettingsPage />);
    const r = await row(/^CVE intelligence$/i);
    const badge = within(r).getByTestId('data-row-badge');
    expect(badge.textContent).toBe('UPDATE NEEDED');
    expect(badge.className).toMatch(/risk-high/);
    const callout = within(r).getByText(/downloaded by an earlier version/);
    expect(callout.className).toMatch(/risk-high/);
    expect(callout.textContent).toMatch(/matches each CVE range only in the version line the range starts in/);
    expect(callout.textContent).toMatch(/regreSSHion \(CVE-2024-6387\) is not raised for OpenSSH 8\.7 to 9\.7p1/);
    expect(callout.textContent).toMatch(/Press Update now once, with a connection/);
    // The age is still on the row, as a fact.
    expect(r.textContent).toMatch(/generated 12 Dec 2026/);
  });

  test('data that compares ranges, and the seed, keep the badge and tone they had', async () => {
    script([]);
    useEngineStore.setState({ cveInfo: { ...DOWNLOADED, compares_ranges: true } } as any);
    const { unmount } = render(<SettingsPage />);
    let r = await row(/^CVE intelligence$/i);
    expect(within(r).getByTestId('data-row-badge').textContent).toBe('10 DAYS OLD');
    expect(within(r).getByTestId('data-row-badge').className).toMatch(/signal-strong/);
    expect(within(r).queryByText(/downloaded by an earlier version/)).toBeNull();
    unmount();

    // The seed has no downloaded ranges: its age is the warning, as before.
    useEngineStore.setState({ cveInfo: {
      ...DOWNLOADED, origin: 'builtin', generated_at: '2023-12-31T00:00:00+00:00', age_days: 1087,
      stale: true, compares_ranges: null,
    } } as any);
    render(<SettingsPage />);
    r = await row(/^CVE intelligence$/i);
    expect(within(r).getByTestId('data-row-badge').textContent).toBe('1087 DAYS OLD');
    expect(within(r).getByTestId('data-row-badge').className).toMatch(/risk-high/);
    expect(within(r).getByText(/This data is older than 30 days/)).toBeTruthy();
    expect(within(r).queryByText(/downloaded by an earlier version/)).toBeNull();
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

  // Item 13 of the review of v2.1.3: a reason with a full stop of its own was given a second.
  test("SHOW IN FOLDER that fails ends the host's reason with one full stop", async () => {
    script([]);
    whenInvoke('backup_database', () => SAVED);
    // explorer.rs's words where Explorer cannot be used.
    whenInvoke('show_backup_in_folder', () => { throw 'Opening the folder is only supported on Windows.'; });
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    await act(async () => { fireEvent.click(within(r).getByTestId('backup-now')); });
    const show = await within(r).findByTestId('backup-show-in-folder');
    await act(async () => { fireEvent.click(show); });
    expect(await within(r).findByText('The folder could not be opened: Opening the folder is only supported on Windows.'))
      .toBeTruthy();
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

  test('the copy made before an update is named, and SHOW IN FOLDER finds it', async () => {
    const BEFORE = 'C:\\Users\\x\\Downloads\\LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18.db';
    script([]);
    whenInvoke('automatic_backup', () => ({ status: 'saved', path: BEFORE, size_bytes: 13_107_200 }));
    whenInvoke('show_backup_in_folder', () => null);
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    const note = await within(r).findByTitle(BEFORE);
    expect(note.textContent).toBe(`Before this version updated the database, it saved a copy as ${BEFORE}`);
    // Nothing pressed this session: the badge is still BACK UP NOW's alone.
    expect(within(r).queryByTestId('data-row-badge')).toBeNull();

    await act(async () => { fireEvent.click(within(r).getByTestId('backup-show-in-folder')); });
    expect(calls('show_backup_in_folder')).toHaveLength(1);
    expect(calls('show_backup_in_folder')[0].args ?? {}).toEqual({});
    expect(calls('automatic_backup')[0].args ?? {}).toEqual({});
  });

  test('a copy that could not be made before an update says why, and offers no folder', async () => {
    script([]);
    whenInvoke('automatic_backup', () => ({
      status: 'failed', error: 'Your Downloads folder could not be found.', first: null,
    }));
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    const callout = await within(r).findByText(/without a copy first/);
    expect(callout.textContent).toBe(
      'This version updated the database without a copy first: Your Downloads folder could not be found.');
    expect(within(r).queryByTestId('backup-show-in-folder')).toBeNull();
  });

  /*
    A start after a migration failed copies a database the update may already
    have partly changed. The row called that copy the one from before the
    update; an earlier one is. It said this version had saved that one, and
    after a version that fixes a failed update, the version before it had.
  */
  const FIRST = 'C:\\Users\\x\\Downloads\\LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18.db';
  const LATER = 'C:\\Users\\x\\Downloads\\LOCKON-EWAC-backup-2026-12-18-143105-before-v2.0.18.db';
  const FIXED = 'C:\\Users\\x\\Downloads\\LOCKON-EWAC-backup-2026-12-19-090005-before-v2.0.19.db';

  const namesTheCopyFromBefore = async (path: string) => {
    script([]);
    whenInvoke('automatic_backup', () => ({
      status: 'saved', path, size_bytes: 13_107_200, first: FIRST, note: null,
    }));
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    const note = await within(r).findByTitle(path);
    expect(note.textContent).toBe(
      `Before this update changed the database, a copy was saved as ${FIRST}. Another was saved at this start, `
      + `which may already hold some of this update's changes, as ${path}`);
    expect(note.textContent).not.toMatch(/this version/);
  };

  test('at a later start, the copy from before the update is named, and this start\'s is said to be newer', async () => {
    await namesTheCopyFromBefore(LATER);
  });

  test('at the start of a version that fixes a failed update, the copy an earlier version made is named', async () => {
    await namesTheCopyFromBefore(FIXED);
  });

  test('at a later start a copy that could not be made still names the one from before the update', async () => {
    script([]);
    whenInvoke('automatic_backup', () => ({
      status: 'failed', error: 'There is not enough free space in C:\\Users\\x\\Downloads for the backup.', first: FIRST,
    }));
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    const callout = await within(r).findByText(/No copy was made at this start/);
    expect(callout.textContent).toBe(
      'No copy was made at this start: There is not enough free space in C:\\Users\\x\\Downloads for the backup. '
      + `The copy from before this update is ${FIRST}.`);
    expect(r.textContent).not.toMatch(/without a copy first/);
  });

  /*
    Another program held the finished copy past the rename's wait. It was
    deleted; now it is kept under its `.partial` name, and the host says so.
  */
  const KEPT_NOTE = 'Another program kept the copy open, so it could not be given its name: (os error 32). '
    + 'The copy is complete and was kept as C:\\Users\\x\\Downloads\\LOCKON-EWAC-backup-2026-12-18-143005.db.partial: '
    + 'remove .partial from the end of its name to use it.';

  test('a BACK UP NOW copy kept under its .partial name is SAVED, with the host\'s note', async () => {
    script([]);
    const partial = `${SAVED.path}.partial`;
    whenInvoke('backup_database', () => ({ path: partial, size_bytes: SAVED.size_bytes, note: KEPT_NOTE }));
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    await act(async () => { fireEvent.click(within(r).getByTestId('backup-now')); });
    expect(await within(r).findByText('SAVED')).toBeTruthy();
    expect(within(r).getByTitle(partial).textContent).toBe(`Saved as ${partial}`);
    expect(within(r).getByText(KEPT_NOTE).closest('div')!.className).toMatch(/risk-high/);
    expect(within(r).getByTestId('backup-show-in-folder')).toBeTruthy();
  });

  test('a copy before an update kept under its .partial name is named, with the host\'s note', async () => {
    script([]);
    const partial = `${FIRST}.partial`;
    whenInvoke('automatic_backup', () => ({
      status: 'saved', path: partial, size_bytes: 13_107_200, first: null, note: KEPT_NOTE,
    }));
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    expect((await within(r).findByTitle(partial)).textContent)
      .toBe(`Before this version updated the database, it saved a copy as ${partial}`);
    expect(within(r).getByText(KEPT_NOTE)).toBeTruthy();
  });

  test('without a note nothing is said about a name', async () => {
    script([]);
    whenInvoke('backup_database', () => SAVED);
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    await act(async () => { fireEvent.click(within(r).getByTestId('backup-now')); });
    expect(await within(r).findByText('SAVED')).toBeTruthy();
    expect(r.textContent).not.toMatch(/kept as|could not be given its name/);
  });

  /*
    The copies outlive PURGE and an uninstall answered Yes, and the row said
    only that the uninstaller does not delete Downloads. The restore steps were
    "see docs/TROUBLESHOOTING.md", a file an installed copy does not have.
  */
  test('says what PURGE and the uninstaller leave, and how to restore, on the card itself', async () => {
    script([]);
    render(<SettingsPage />);
    const r = await row(/^Database backup$/i);
    const text = r.textContent ?? '';
    expect(text).toMatch(
      /the first and the newest made by each of the last three versions are kept, with up to two more of each that hold work those do not; after an update fails, so is the copy from before it, with a few made since\./);
    // And what a copy cut short leaves, up to the database's size, which was named nowhere.
    expect(text).toMatch(
      /Neither PURGE nor the uninstaller deletes these copies \(LOCKON-EWAC-backup-\*\.db in Downloads\), or what a copy cut short leaves there \(LOCKON-EWAC-backup-\*\.db\.partial and \.partial-journal\): delete them yourself/);
    expect(text).toMatch(/move ewac\.db, ewac\.db-wal and ewac\.db-shm out of %APPDATA%\\com\.lockon\.ewac/);
    expect(text).toMatch(/copy the backup into that folder and rename it ewac\.db; start LOCKON EWAC/);
    expect(text).not.toMatch(/docs\//);
  });
});
