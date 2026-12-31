/** LOCKON EWAC — Database Operations Wrapper */
import Database from '@tauri-apps/plugin-sql';
import { invoke } from '@tauri-apps/api/core';
import { DB_NAME } from './constants';
import { useMissionStore } from '../stores/missionStore';
import { useIntrusionStore } from '../stores/intrusionStore';
import { usePassiveSigintStore } from '../stores/passiveSigintStore';

/*
  The open is shared as a promise, not as the handle.

  The handle used to be stored as soon as `Database.load` resolved, before the
  WAL switch, the post-migration VACUUM and `closeInterruptedMissions` had run.
  A second caller in that window got the handle straight away: it could create
  a new ACTIVE mission that the close then ended as INTERRUPTED, or query while
  the VACUUM held the file. Callers that arrived before `load` resolved each
  loaded the database again. Every caller now waits for the one open to finish.
*/
let dbPromise: Promise<Database> | null = null;

export function getDb(): Promise<Database> {
  if (!dbPromise) {
    dbPromise = openDb().catch(err => {
      // A failed open is retried by the next caller, not cached for ever.
      dbPromise = null;
      throw err;
    });
  }
  return dbPromise;
}

async function openDb(): Promise<Database> {
  // `get`, not `load`: the host preloads ewac.db, and the page holds no
  // `sql:allow-load`, so it cannot open any other file (src-tauri/src/sql_guard.rs).
  const db = Database.get(DB_NAME);

  /*
    Turn on WAL, from here rather than from a migration.

    Migration 001 contains `PRAGMA journal_mode = WAL` and it has never done
    anything. sqlx applies every migration inside a transaction, and SQLite
    silently refuses a journal-mode change while a write transaction is open —
    it returns the current mode and changes nothing. Verified by applying all
    migrations to a fresh database exactly as sqlx does: `journal_mode` comes
    out as `delete`. sqlx also does not set it on connect, so nothing else
    recovered it.

    Two things followed. Readers and writers blocked each other, so a `select`
    for the map or the archive while a scan was inserting hit SQLITE_BUSY and
    surfaced as "database is locked" or a stalled UI. And with a rollback
    journal `synchronous` stays FULL, making every one of the app's many
    single-row inserts its own fsync'd transaction — the hot paths here are
    un-batched loops, one row per sighting and one per open port.

    Unlike `secure_delete`, this works from a single connection: WAL is
    recorded in the database file header, so setting it once is permanent and
    applies to every connection in the pool from then on. That difference is
    the whole reason this one can be fixed here and that one could not.
  */
  try {
    const rows = await db.select<{ journal_mode: string }[]>('PRAGMA journal_mode = WAL');
    const mode = rows?.[0]?.journal_mode?.toLowerCase();
    if (mode && mode !== 'wal') {
      // A network share or a read-only file cannot hold a WAL. Worth knowing
      // about rather than silently running slowly.
      console.warn(`[DB] WAL could not be enabled; journal_mode is '${mode}'. `
        + 'Expect "database is locked" under concurrent access.');
    }
  } catch (err) {
    console.warn('[DB] could not set journal_mode=WAL:', err);
  }

  // Best-effort only — see reclaimFreePages() for the guarantee.
  //
  // SQLite's secure_delete is per *connection*, and `tauri-plugin-sql` hands
  // out an sqlx pool (10 connections by default), so this pragma lands on
  // whichever connection happened to serve it and the others keep the default
  // of off. It is set anyway because it costs nothing and narrows the window,
  // but nothing may be built on top of it.
  try {
    await db.execute('PRAGMA secure_delete = ON');
  } catch {
    // A pragma that will not apply is not a reason to fail to open the app.
  }

  try {
    await noteWifiFaultsLogged(db);
  } catch (err) {
    console.warn('[DB] could not note when Wi-Fi faults were first logged:', err);
  }

  await runPendingReclaim(db);
  try {
    const closed = await closeInterruptedMissions(db);
    if (closed > 0) console.info(`[DB] closed ${closed} mission(s) left ACTIVE by an earlier session`);
  } catch (err) {
    // Never a reason not to open: the missions simply stay ACTIVE until the
    // next start tries again.
    console.warn('[DB] could not close interrupted missions:', err);
  }
  return db;
}

/**
 * From when every stop in Wi-Fi scanning is written into the mission's record
 * (v2.1.5): the first time this database is opened by a version that does it.
 * Coverage reads it to say of an older survey that nobody knows, instead of
 * calling it recorded throughout (`coverageDB.ts`).
 */
export async function noteWifiFaultsLogged(database: Database): Promise<void> {
  await database.execute(
    "INSERT OR IGNORE INTO maintenance_flags (key, value) VALUES ('wifi_faults_logged_from', datetime('now'))");
}

/**
 * Close missions an earlier session left ACTIVE.
 *
 * Run once per database open, which is per page load. At that moment nothing
 * can be surveying: the mission store is not persisted, and a reload replaces
 * the engine, which stops its scan. So every ACTIVE row is a mission that was
 * never ended -- the app closed mid-survey, or a start that failed.
 *
 * The end is the later of its last scan log and last GPS fix, or its start if
 * it recorded nothing; never "now", which would claim the survey ran until the
 * app was next opened. `end_reason = 'INTERRUPTED'` records that the app, not
 * the operator, ended it. All three timestamps are SQLite's own
 * `YYYY-MM-DD HH:MM:SS`, so text comparison orders them correctly.
 */
export async function closeInterruptedMissions(database?: Database): Promise<number> {
  const d = database ?? await getDb();
  const result = await d.execute(`
    UPDATE missions
       SET status = 'COMPLETED',
           end_reason = 'INTERRUPTED',
           end_time = COALESCE(
             max(
               COALESCE((SELECT MAX(s.timestamp) FROM scan_logs s WHERE s.mission_id = missions.id),
                        (SELECT MAX(g.timestamp) FROM gps_logs g WHERE g.mission_id = missions.id)),
               COALESCE((SELECT MAX(g.timestamp) FROM gps_logs g WHERE g.mission_id = missions.id),
                        (SELECT MAX(s.timestamp) FROM scan_logs s WHERE s.mission_id = missions.id))
             ),
             start_time)
     WHERE status = 'ACTIVE'`);
  return result.rowsAffected;
}

/*
  The `maintenance_flags` keys that ask the next start for a reclaim.

  `reclaim_after_020` is the one migration 020 writes, and it is still honoured
  for a database that has not opened since. `reclaim_pending` is the general
  one: `reclaimSoon` sets it when a delete happens while something is recording,
  and a purge sets it with its deletes. Either is cleared only by a rewrite that
  finished.
*/
const RECLAIM_KEYS = "('reclaim_after_020', 'reclaim_pending')";
const ASK_FOR_RECLAIM = `INSERT INTO maintenance_flags (key, value) VALUES ('reclaim_pending', 'pending')
       ON CONFLICT(key) DO UPDATE SET value = 'pending'`;
const RECLAIM_DONE = `UPDATE maintenance_flags SET value = 'done' WHERE key IN ${RECLAIM_KEYS} AND value = 'pending'`;

/**
 * A reclaim an earlier session asked for, run as the database opens.
 *
 * Migration 020 drops the tables that held recovered credentials, cracked
 * passphrases and client MAC history. A DROP leaves their bytes in free pages,
 * and a VACUUM cannot run inside the migration's transaction, so 020 leaves a
 * flag and the first open after it does the rewrite. A delete made during a
 * survey or a sweep leaves the same kind of flag (see `reclaimSoon`). Failure
 * leaves the flag pending so the next start tries again; it never stops the app
 * opening.
 */
export async function runPendingReclaim(database: Database): Promise<void> {
  try {
    const rows = await database.select<{ key: string; value: string }[]>(
      `SELECT key, value FROM maintenance_flags WHERE key IN ${RECLAIM_KEYS}`
    );
    if (!rows.some(r => r.value === 'pending')) return;
    const outcome = await vacuumAndCheckpoint(database);
    if (outcome.checkpointed) {
      await database.execute(RECLAIM_DONE);
    }
  } catch (err) {
    // No flags table means an older schema; anything else is retried next start.
    console.warn('[DB] pending reclaim did not complete:', err);
  }
}

/**
 * Whether a survey, a LAN sweep or a passive capture is running.
 *
 * These are the moments the app writes on its own: a survey stores every
 * sighting and GPS fix as it arrives, without waiting for the result, so a
 * write that fails is simply gone.
 */
export function recordingInProgress(): boolean {
  return useMissionStore.getState().activeMission != null
    || useIntrusionStore.getState().isActive
    || usePassiveSigintStore.getState().isActive;
}

/**
 * Reclaim the space a delete freed: now if nothing is recording, otherwise at
 * the next start.
 *
 * A reclaim is a VACUUM, which rewrites the whole file, followed by a full WAL
 * checkpoint. On a 255 MB test database that held the file for 7.7 seconds and
 * grew the WAL to about the size of the database. Done in the middle of a
 * drive -- the archive lets any mission but the running one be deleted -- the
 * survey's own writes waited behind it and could fail with "database is
 * locked", and those writes are not retried. So while something is recording,
 * the reclaim is left as a `maintenance_flags` row and `runPendingReclaim` does
 * it as the database next opens, when nothing can be recording yet.
 *
 * Only the reclaim waits. The rows are deleted at once and no query returns
 * them; what waits is overwriting their bytes, which stay in free pages of the
 * file until the rewrite, exactly as after any DELETE (see `reclaimFreePages`).
 *
 * A reclaim that fails or cannot finish its checkpoint is also left for the
 * next start rather than thrown: the delete it follows has already happened,
 * and reporting it as failed would be wrong.
 */
export async function reclaimSoon(): Promise<'reclaimed' | 'deferred'> {
  const database = await getDb();
  if (!recordingInProgress()) {
    try {
      const outcome = await vacuumAndCheckpoint(database);
      if (outcome.checkpointed) {
        // This rewrite also covers any reclaim an earlier delete left for the
        // next start, so that one need not rewrite the file again.
        await database.execute(RECLAIM_DONE);
        return 'reclaimed';
      }
      console.warn(`[DB] reclaim incomplete (${outcome.detail}); it will be finished at the next start`);
    } catch (err) {
      console.warn('[DB] reclaim failed; it will be retried at the next start:', err);
    }
  }
  try {
    await database.execute(ASK_FOR_RECLAIM);
  } catch (err) {
    console.warn('[DB] could not leave a reclaim for the next start:', err);
  }
  return 'deferred';
}

/**
 * VACUUM, then fold the WAL back into the main file.
 *
 * In WAL mode a VACUUM writes the rewritten database into `ewac.db-wal`; the
 * main file keeps its old pages — deleted rows included — until a checkpoint.
 * The automatic checkpoint only runs once the WAL passes 1000 pages, which a
 * small post-purge database never reaches, so a copy of `ewac.db` taken after a
 * "successful" purge still held the purged rows. TRUNCATE copies every frame
 * back and empties the WAL; `busy` is non-zero when another connection held a
 * read lock and the copy could not finish, and that is reported, not hidden.
 */
export async function vacuumAndCheckpoint(
  database: Database,
): Promise<{ checkpointed: boolean; detail: string }> {
  await database.execute('VACUUM');
  const rows = await database.select<{ busy: number; log: number; checkpointed: number }[]>(
    'PRAGMA wal_checkpoint(TRUNCATE)'
  );
  const r = rows?.[0];
  if (!r) return { checkpointed: true, detail: 'no WAL in use' };
  const busy = Number(r.busy);
  return busy === 0
    ? { checkpointed: true, detail: `${r.checkpointed} of ${r.log} WAL frame(s) written back` }
    : { checkpointed: false, detail: 'another connection held the WAL; the main file was not fully rewritten' };
}

/**
 * Rewrite the database file so that freed pages no longer contain their old
 * contents.
 *
 * SQLite marks deleted pages free with the bytes still in them, and
 * `secure_delete` is per connection (unreliable through a pool), so a DELETE or
 * DROP alone leaves the data readable with `strings ewac.db`. See
 * `vacuumAndCheckpoint` for why the WAL has to be checkpointed as well.
 */
export async function reclaimFreePages(): Promise<{ checkpointed: boolean; detail: string }> {
  const database = await getDb();
  return vacuumAndCheckpoint(database);
}

export interface TxStep {
  sql: string;
  values?: unknown[];
}

/**
 * Run statements on one connection, in one transaction: all of them or none.
 *
 * Through the SQL plugin every call may land on a different pooled connection,
 * so a multi-statement delete could stop half way and leave half a mission
 * behind. `db_transaction` (src-tauri/src/db.rs) runs the batch against the
 * plugin's own pool inside BEGIN/COMMIT and rolls back on the first failure.
 * Returns rows affected per statement.
 */
export async function executeTransaction(steps: TxStep[]): Promise<number[]> {
  await getDb(); // the host reuses the pool the plugin opened for DB_NAME
  return invoke<number[]>('db_transaction', {
    db: DB_NAME,
    steps: steps.map(st => ({
      sql: st.sql,
      values: (st.values ?? []).map(v => (v === undefined ? null : v)),
    })),
  });
}

/** Generic query helper */
export async function query<T>(sql: string, bindValues?: unknown[]): Promise<T[]> {
  const database = await getDb();
  return database.select<T[]>(sql, bindValues);
}

/** Generic execute helper (INSERT/UPDATE/DELETE) */
export async function execute(sql: string, bindValues?: unknown[]) {
  const database = await getDb();
  return database.execute(sql, bindValues);
}

/**
 * Tables the PURGE action clears, in dependency order (children first) so the
 * deletes work whether or not foreign keys are enforced.
 *
 * engagement_scope / engagement_targets / audit_log are deliberately absent.
 * v2.0 no longer writes them (the scope gate was removed), but a database that
 * ran v1 may hold them, and they are the only record of what a past engagement
 * was authorized to do. They hold no secrets, so they are kept rather than
 * swept up with the collected data.
 */
const PURGEABLE_TABLES = [
  'intrusion_ports',
  'intrusion_hosts',
  'scan_sessions',
  'vulnerability_results',
  'scan_logs',
  'gps_logs',
  // Pauses and scan faults: survey data, cleared with the survey (migration 024).
  'mission_events',
  /*
    These do not cascade: `findings` and `evidence_files` carry `mission_id`
    as plain TEXT with no foreign key to `missions`, so deleting missions left
    their rows behind, pointing at access points the archive no longer held.

    `engagement_scope`, `engagement_targets` and `audit_log` remain deliberately
    absent, for the reason given above.
  */
  'findings',
  'evidence_files',
  'mission_coverage',
  'baseline_findings',
  'assessment_baselines',
  'mission_access_points',
  'access_points',
  'missions',
  'intel_reports',
  'antenna_benchmarks',
] as const;

export interface PurgeResult {
  table: string;
  rowsAffected: number;
}

/**
 * Actually delete collected data.
 *
 * The Settings button used to be labelled "PURGE DATABASE" while only clearing
 * the engine's in-memory dicts and a Zustand store, so every row survived. This
 * does what the label says and reports what it removed, so the operator can see
 * the wipe happened rather than trusting a toast.
 */
export async function purgeCollectedData(): Promise<PurgeResult[]> {
  const database = await getDb();
  /*
    All tables or none: a purge that stopped half way would leave the operator
    believing data was gone that is still there.

    The rewrite is asked for in the same transaction, and the request is cleared
    below only once the rewrite is done. The card said to purge once more after a
    rewrite that failed, which EXECUTE PURGE refuses with every table empty, and
    nothing else asked for it, so the deleted rows could stay readable in the
    file for good. Now the next start finishes it (`runPendingReclaim`), after a
    failure or an app closed half way.
  */
  const affected = await executeTransaction([
    ...PURGEABLE_TABLES.map(table => ({ sql: `DELETE FROM ${table}` })),
    { sql: ASK_FOR_RECLAIM },
  ]);
  const results: PurgeResult[] = PURGEABLE_TABLES.map((table, i) => ({
    table, rowsAffected: affected[i] ?? 0,
  }));

  // A DELETE that leaves the rows legible in the file is not what this button
  // says it does, and a purge is the most likely moment for an operator to
  // believe the data is gone. Reported as its own row so a failure is visible.
  try {
    const outcome = await vacuumAndCheckpoint(database);
    if (outcome.checkpointed) {
      // Left pending if this fails: the next start rewrites the file once more, to no harm.
      await database.execute(RECLAIM_DONE)
        .catch(err => console.warn('[DB] the finished rewrite could not be noted:', err));
    }
    results.push(outcome.checkpointed
      ? { table: `VACUUM (file rewritten, freed pages overwritten; ${outcome.detail})`, rowsAffected: 0 }
      : { table: `VACUUM INCOMPLETE — ${outcome.detail}.`, rowsAffected: -1 });
  } catch (err) {
    results.push({
      table: `VACUUM FAILED — deleted rows may still be readable in the file: ${String(err)}`,
      rowsAffected: -1,
    });
  }
  return results;
}

/** Whether a rewrite of the file is still waiting for the next start. */
export async function rewritePending(): Promise<boolean> {
  const database = await getDb();
  const rows = await database.select<{ value: string }[]>(
    `SELECT value FROM maintenance_flags WHERE key IN ${RECLAIM_KEYS}`);
  return rows.some(r => r.value === 'pending');
}

/** Row counts per purgeable table, for the confirmation dialog. */
export async function getDataFootprint(): Promise<PurgeResult[]> {
  const database = await getDb();
  const results: PurgeResult[] = [];
  for (const table of PURGEABLE_TABLES) {
    const rows = await database.select<{ n: number }[]>(`SELECT COUNT(*) as n FROM ${table}`);
    results.push({ table, rowsAffected: rows[0]?.n ?? 0 });
  }
  return results;
}
