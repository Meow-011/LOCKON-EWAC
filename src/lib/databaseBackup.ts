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
 * the database. The page only reads what happened (`automaticBackup`).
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
}

/** What the host did before this version's migrations ran (`BeforeUpdate` in backup.rs). */
export type AutomaticBackup =
  | { status: 'not_needed' }
  | { status: 'saved'; path: string; size_bytes: number }
  | { status: 'failed'; error: string };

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
  publish(IDLE);
}
