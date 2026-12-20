/**
 * The warning the window opens with when no copy of the database could be made
 * before an update (src/components/layout/BackupWarning.tsx, in AppShell).
 *
 *     npm run test:components
 *
 * The host makes that copy before any window exists, and when it fails the
 * update goes ahead. The reason was shown in Settings → Local Data only, to
 * whoever opened it before the app closed; the next start has nothing to copy
 * and reports nothing. So a Downloads folder on a share that was offline, or a
 * full disk, left the operator believing a copy existed.
 *
 * Rendered in the real AppShell, beside the real toast: the engine's own
 * warnings at start replace the toast within seconds, and this must outlast
 * them. Only the engine connection is stubbed; a browser has no sidecar.
 */
import { beforeEach, describe, expect, test } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';

import { AppShell } from '../../src/components/layout/AppShell';
import { engineIPC } from '../../src/lib/ipc';
import { resetBackupState } from '../../src/lib/databaseBackup';
import { whenSql } from './stubs/plugin-sql';
import { whenInvoke, invoked } from './stubs/api-core';

const FIRST = 'C:\\Users\\x\\Downloads\\LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18.db';

function mount() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Routes>
        <Route element={<AppShell />}>
          <Route path="/" element={<div>page</div>} />
        </Route>
      </Routes>
    </MemoryRouter>,
  );
}

/** Let the host's answer arrive and render. */
async function settle() {
  await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)); });
}

beforeEach(() => {
  resetBackupState();
  (engineIPC as unknown as { connectWithRetry: unknown }).connectWithRetry = async () => undefined;
  whenSql({ match: 'SELECT', rows: [] });
  whenInvoke('get_system_vitals', () => null);
});

describe('a copy before an update that could not be made', () => {
  test('is a warning when the window opens, outlasts the toast, and stays put away once dismissed', async () => {
    whenInvoke('automatic_backup', () => ({
      status: 'failed', error: 'Your Downloads folder could not be found.', first: null,
    }));
    const { unmount } = mount();
    const warning = await screen.findByTestId('backup-warning');
    expect(warning.getAttribute('role')).toBe('alert');
    expect(warning.textContent).toContain(
      'This version updated the database without a copy first: Your Downloads folder could not be found. '
      + 'To make one now, press BACK UP NOW in Settings → Local Data.');
    expect(warning.className).toMatch(/risk-high/);
    expect(invoked.filter(c => c.cmd === 'automatic_backup')[0].args ?? {}).toEqual({});

    // The engine's warning at start, through the app's toast: both are on screen.
    await act(async () => {
      window.dispatchEvent(new CustomEvent('lockon:toast', {
        detail: { message: '2 capture feature(s) unavailable on this hardware', type: 'warning' },
      }));
    });
    expect(screen.getByText('2 capture feature(s) unavailable on this hardware')).toBeTruthy();
    expect(screen.getByTestId('backup-warning')).toBe(warning);

    await act(async () => { fireEvent.click(screen.getByTestId('backup-warning-dismiss')); });
    expect(screen.queryByTestId('backup-warning')).toBeNull();
    expect(screen.getByText('2 capture feature(s) unavailable on this hardware')).toBeTruthy();

    // Once per window: the shell mounted again does not bring it back.
    unmount();
    mount();
    await settle();
    expect(screen.queryByTestId('backup-warning')).toBeNull();
  });

  test('at a later start, names the copy from before the update', async () => {
    whenInvoke('automatic_backup', () => ({
      status: 'failed',
      error: 'There is not enough free space in C:\\Users\\x\\Downloads for the backup.',
      first: FIRST,
    }));
    mount();
    const warning = await screen.findByTestId('backup-warning');
    expect(warning.textContent).toContain(
      'No copy of the database was made at this start: There is not enough free space in '
      + `C:\\Users\\x\\Downloads for the backup. The copy from before this update is ${FIRST}.`);
  });
});

describe('nothing to warn about', () => {
  /** The window opens, asks the host, and shows no warning. */
  async function opensQuietly(answer: () => unknown) {
    whenInvoke('automatic_backup', answer);
    mount();
    await settle();
    expect(invoked.some(c => c.cmd === 'automatic_backup')).toBe(true);
    expect(screen.queryByTestId('backup-warning')).toBeNull();
    expect(screen.getByText('page')).toBeTruthy();
  }

  test('a copy was saved', async () => {
    await opensQuietly(() => ({ status: 'saved', path: FIRST, size_bytes: 13_107_200, first: null, note: null }));
  });

  test('no copy was needed', async () => {
    await opensQuietly(() => ({ status: 'not_needed' }));
  });

  test('the host could not be asked, which claims nothing either way', async () => {
    await opensQuietly(() => { throw new Error('no host'); });
  });
});
