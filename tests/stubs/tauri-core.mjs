/**
 * Stand-in for `@tauri-apps/api/core` under Node.
 *
 * `invoke` reaches the Rust host, which a test does not have. The one command
 * the database modules call, `db_transaction`, is reproduced against the same
 * real SQLite the SQL-plugin stub opens: BEGIN, every statement, COMMIT, and a
 * ROLLBACK on the first failure — the all-or-nothing behaviour `src-tauri/src/db.rs`
 * provides. Anything else must be scripted with `onInvoke`, and an unscripted
 * command throws rather than resolving undefined.
 *
 * Arguments the real IPC cannot carry are refused first, as the host refuses them
 * (`ipc-wire.mjs`): half a surrogate pair anywhere in them.
 */
import { hostInvoke } from './engine-host.mjs';
import { refuseWhatTheIpcRefuses } from './ipc-wire.mjs';

const handlers = (globalThis.__ewacInvokeHandlers ??= new Map());

export function onInvoke(cmd, handler) {
  handlers.set(cmd, handler);
}

export function resetInvokeStub() {
  handlers.clear();
}

function runTransaction(args) {
  const db = globalThis.__ewacSqliteCurrent?.();
  if (!db) throw new Error('tauri-core stub: no SQLite stub database is open');
  db.raw.exec('BEGIN');
  try {
    const affected = (args?.steps ?? []).map(step => db.runSync(step.sql, step.values));
    db.raw.exec('COMMIT');
    return affected;
  } catch (err) {
    db.raw.exec('ROLLBACK');
    throw err;
  }
}

export async function invoke(cmd, args) {
  refuseWhatTheIpcRefuses(cmd, args);
  const handler = handlers.get(cmd);
  if (handler) return handler(args);
  if (cmd === 'db_transaction') return runTransaction(args);
  const hosted = await hostInvoke(cmd, args);
  if (hosted !== undefined) return hosted;
  throw new Error(`tauri-core stub: command '${cmd}' was invoked but not scripted`);
}

export function convertFileSrc(path) {
  return path;
}
