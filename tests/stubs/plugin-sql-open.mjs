/**
 * A @tauri-apps/plugin-sql that records how the database is opened.
 *
 * For `tests/dbOpen.test.mjs` only. Every call yields to the event loop first,
 * the way the real plugin's IPC round trip does, so a caller that arrives while
 * the open is still running gets its chance to slip in.
 *
 * State lives on globalThis: the alias bundles this file into the test build,
 * so the copy `database.ts` uses and the copy the test imports are separate
 * module instances.
 */
const state = (globalThis.__sqlOpenStub ??= { loads: 0, failNextLoad: false, statements: [] });

const tick = () => new Promise(resolve => setTimeout(resolve, 2));

export default class Database {
  // `get`, as database.ts calls it: synchronous, like the real one. `loads`
  // keeps its name; it counts opens.
  static get(_name) {
    state.loads += 1;
    if (state.failNextLoad) {
      state.failNextLoad = false;
      throw new Error('load failed');
    }
    return new Database();
  }

  async select(sql) {
    state.statements.push(sql);
    await tick();
    if (/journal_mode/i.test(sql)) return [{ journal_mode: 'wal' }];
    if (/maintenance_flags/i.test(sql)) return [{ value: 'done' }];
    return [];
  }

  async execute(sql) {
    state.statements.push(sql);
    await tick();
    return { rowsAffected: 0, lastInsertId: 0 };
  }
}
