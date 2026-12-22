/**
 * BACK UP NOW, in Settings → Local Data: a copy of ewac.db in Downloads.
 *
 * The host does the work (src-tauri/src/backup.rs). It picks the folder and the
 * file name, writes the copy with VACUUM INTO, and never overwrites a file. The
 * page sends no path, so script in it cannot choose where a copy of the
 * database goes. SHOW IN FOLDER sends none either: the host remembers which
 * file it wrote.
 *
 * The last result is kept here for this session only, so the row still shows
 * it after leaving Settings and coming back. Nothing is persisted.
 *
 * The host also makes a copy by itself, before an update's migrations change
 * the database. The page only reads what happened (`automaticBackup`), and
 * warns when the window opens if no copy could be made (`automaticBackupWarning`).
 */
import { invoke } from '@tauri-apps/api/core';

/**
 * Every copy's name in Downloads, BACK UP NOW's and the automatic ones alike
 * (`PREFIX` in backup.rs). Neither PURGE nor the uninstaller deletes them, and
 * both say so with this.
 */
export const BACKUP_FILES = 'LOCKON-EWAC-backup-*.db';

/** What the host wrote. */
export interface DatabaseBackup {
  path: string;
  size_bytes: number;
  /**
   * Set when the copy is complete but another program kept it from its name,
   * so `path` still ends in `.partial`: why, and what to do.
   */
  note?: string | null;
}

/**
 * What the host did before this version's migrations ran (`BeforeUpdate` in
 * backup.rs). `first` is the copy from before the update this start continues,
 * when this start's is not it: after a migration failed, a later start, by this
 * version or one that fixes it, copies a database the update may already have
 * partly changed, so `first` is an earlier copy, under whatever name it now has.
 */
export type AutomaticBackup =
  | { status: 'not_needed' }
  | { status: 'saved'; path: string; size_bytes: number; first?: string | null; note?: string | null }
  | { status: 'failed'; error: string; first?: string | null };

let automatic: Promise<AutomaticBackup | null> | null = null;

/**
 * The copy the host made before this version's migrations, or why there is
 * none. Asked once a session: it is settled before the page loads. null when
 * the host could not be asked, which claims nothing either way.
 */
export function automaticBackup(): Promise<AutomaticBackup | null> {
  automatic ??= (async () => {
    try {
      return await invoke<AutomaticBackup>('automatic_backup');
    } catch {
      return null;
    }
  })();
  return automatic;
}

/**
 * What the window opens with when the copy before this update could not be
 * made, or null.
 *
 * Settings → Local Data said so, but only to someone who opened it, and only
 * until the app closed: the host keeps the outcome in memory, and the next start
 * has nothing to copy, so it reports nothing.
 */
export function automaticBackupWarning(a: AutomaticBackup | null): string | null {
  if (a?.status !== 'failed') return null;
  const why = a.first
    ? `No copy of the database was made at this start: ${a.error} The copy from before this update is ${a.first}.`
    : `This version updated the database without a copy first: ${a.error}`;
  return `${why} To make one now, press BACK UP NOW in Settings → Local Data.`;
}

const WARNING_DISMISSED = 'lockon.backupWarningDismissed';

/** Whether the warning was put away in this window. A reload does not bring it back. */
export function backupWarningDismissed(): boolean {
  try {
    return sessionStorage.getItem(WARNING_DISMISSED) === '1';
  } catch {
    return false;
  }
}

export function dismissBackupWarning(): void {
  try {
    sessionStorage.setItem(WARNING_DISMISSED, '1');
  } catch {
    // Without storage it is put away until the page reloads.
  }
}

export type BackupState =
  | { status: 'idle' }
  | { status: 'running' }
  | { status: 'saved'; backup: DatabaseBackup }
  | { status: 'failed'; error: unknown };

const IDLE: BackupState = { status: 'idle' };
let state: BackupState = IDLE;
const listeners = new Set<() => void>();

function publish(next: BackupState) {
  state = next;
  for (const listener of listeners) listener();
}

/** The current state, for `useSyncExternalStore`. */
export function backupState(): BackupState {
  return state;
}

export function subscribeBackup(listener: () => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/** Write a backup now. A press while one is running does nothing. */
export async function backUpDatabase(): Promise<void> {
  if (state.status === 'running') return;
  publish({ status: 'running' });
  try {
    publish({ status: 'saved', backup: await invoke<DatabaseBackup>('backup_database') });
  } catch (error) {
    publish({ status: 'failed', error });
  }
}

/** Open Downloads with the last backup selected. */
export async function showBackupInFolder(): Promise<void> {
  await invoke('show_backup_in_folder');
}

/** Forget this session's results. For tests. */
export function resetBackupState() {
  automatic = null;
  try {
    sessionStorage.removeItem(WARNING_DISMISSED);
  } catch {
    // Nothing stored.
  }
  publish(IDLE);
}
