/**
 * The database's timestamps are UTC with no zone written on them.
 *
 *     npm run test:time
 *
 * `new Date("2026-12-08 10:00:00")` is local time in Chromium, so every stamp
 * SQLite's `datetime('now')` wrote was shown shifted by the machine's offset.
 * These hold whatever zone the test machine is in: they compare instants, or
 * build the expected local text from the same instant's own getters.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseDbTime, formatLocal, formatLocalDate, formatLocalWithZone, toIsoUtc, zoneLabel, showDbTime,
} from '../.test-build/time.mjs';

test("a SQLite datetime('now') stamp is read as UTC", () => {
  assert.equal(parseDbTime('2026-12-08 10:00:00').toISOString(), '2026-12-08T10:00:00.000Z');
  assert.equal(parseDbTime('2026-12-08 10:00').toISOString(), '2026-12-08T10:00:00.000Z');
  assert.equal(parseDbTime('2026-12-08 10:00:00.250').toISOString(), '2026-12-08T10:00:00.250Z');
  assert.equal(parseDbTime('2026-12-08').toISOString(), '2026-12-08T00:00:00.000Z');
});

test('a stamp that carries a zone is taken as written', () => {
  assert.equal(parseDbTime('2026-12-08T17:00:00+07:00').toISOString(), '2026-12-08T10:00:00.000Z');
  assert.equal(parseDbTime('2026-12-08T10:00:00Z').toISOString(), '2026-12-08T10:00:00.000Z');
  assert.equal(parseDbTime(Date.UTC(2026, 11, 8, 10)).toISOString(), '2026-12-08T10:00:00.000Z');
});

test('nothing unreadable becomes a date', () => {
  for (const v of [null, undefined, '', 'not a date', NaN, new Date('x')]) {
    assert.equal(parseDbTime(v), null, String(v));
  }
  assert.equal(showDbTime('garbage'), '—');
  assert.equal(showDbTime(null, { fallback: 'never' }), 'never');
});

test('local text is the same instant, Gregorian, 24-hour, with its zone', () => {
  const d = parseDbTime('2026-12-08 10:05:09');
  const p = n => String(n).padStart(2, '0');
  const date = `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  assert.equal(formatLocalDate(d), date);
  assert.equal(formatLocal(d), `${date} ${p(d.getHours())}:${p(d.getMinutes())}`);
  assert.equal(formatLocal(d, { seconds: true }), `${date} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`);
  assert.match(formatLocalWithZone(d), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC[+-]\d{2}:\d{2}$/);
  assert.ok(!/25\d\d/.test(formatLocal(d)), 'never a Buddhist-era year');
});

test('the zone label matches the offset at that instant', () => {
  const d = new Date(Date.UTC(2026, 0, 1));
  const off = -d.getTimezoneOffset() + 0;   // + 0: in UTC this is -0, which strictEqual tells apart from 0
  const m = /^UTC([+-])(\d{2}):(\d{2})$/.exec(zoneLabel(d));
  assert.ok(m);
  assert.equal((m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])), off);
});

test('exports get ISO 8601 UTC without milliseconds', () => {
  assert.equal(toIsoUtc(parseDbTime('2026-12-08 10:00:00.250')), '2026-12-08T10:00:00Z');
});
