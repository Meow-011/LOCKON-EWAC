/**
 * The database is opened once, and nobody gets it half-open.
 *
 *   npm run test:dbopen
 *
 * `getDb` stored the handle as soon as `Database.load` resolved, before the WAL
 * switch, the post-migration VACUUM and `closeInterruptedMissions` had run. A
 * caller in that window got the handle at once, so a mission it created could
 * be closed as INTERRUPTED by the open still in progress; callers that arrived
 * before the load resolved each loaded the database again.
 *
 * Runs against a recording stub (`tests/stubs/plugin-sql-open.mjs`), not the
 * real SQLite of `test:db`: what is held here is the order of the calls, and
 * the module state has to start unopened. The tests share that state and run
 * in order.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { getDb } from '../.test-build/dbOpen.mjs';

const stub = globalThis.__sqlOpenStub;
const isClose = sql => /UPDATE missions/.test(sql) && /INTERRUPTED/.test(sql);
const isInsert = sql => /INSERT INTO missions/.test(sql);
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

test('a failed open is retried by the next caller, not cached', async () => {
  stub.failNextLoad = true;
  await assert.rejects(getDb(), /load failed/);
  assert.equal(stub.loads, 1);
  // The retry is the open the next test races against, so it is not awaited
  // here: the module is left mid-open, which is the window that matters.
});

test('a caller arriving mid-open waits for the interrupted missions to be closed', async () => {
  const first = getDb();
  // Past the load, inside the WAL / reclaim / close steps.
  await wait(3);
  const second = getDb().then(db => db.execute("INSERT INTO missions (id, status) VALUES ('NEW', 'ACTIVE')"));
  const third = getDb();
  const [a, , c] = await Promise.all([first, second, third]);

  assert.equal(a, c, 'every caller gets the same handle');
  assert.equal(stub.loads, 2, 'one load for the failure, one for every caller since');
  const closeAt = stub.statements.findIndex(isClose);
  const insertAt = stub.statements.findIndex(isInsert);
  assert.ok(closeAt >= 0, 'the open closed interrupted missions');
  assert.ok(stub.statements.some(s => /INSERT OR IGNORE INTO maintenance_flags.*wifi_faults_logged_from/.test(s)),
    'the open noted from when Wi-Fi faults are logged');
  assert.ok(insertAt > closeAt,
    'the new mission was written after the close, so the close cannot have ended it');
});

test('once open, nobody loads it again', async () => {
  const before = stub.loads;
  await Promise.all([getDb(), getDb()]);
  assert.equal(stub.loads, before);
  assert.equal(stub.statements.filter(isClose).length, 1, 'the close runs once per open');
});
