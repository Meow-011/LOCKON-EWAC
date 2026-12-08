/**
 * Reading and printing the database's timestamps.
 *
 * SQLite's `datetime('now')` is UTC written as "YYYY-MM-DD HH:MM:SS", with no
 * zone. `new Date()` reads that form as *local* time, so every such stamp shown
 * through it was off by the machine's offset: in Bangkok a mission started at
 * 17:00 was listed at 10:00, and a KML "first seen" disagreed with the report's
 * cover by seven hours. Every stamp read from the database goes through
 * `parseDbTime`.
 *
 * Printing uses the Gregorian calendar and a 24-hour clock whatever the
 * machine's locale: `toLocaleString()` on a Thai-locale Windows prints the
 * Buddhist year, so one document carried 2569 on its cover and 2026 in its
 * appendix. Anything printed for a reader names its zone.
 */

const SQLITE_STAMP = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)$/;
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;

/**
 * A database timestamp as a Date. A stamp with no zone is UTC (that is what
 * SQLite writes); one with a zone or a `Z` is taken as written. A number is
 * milliseconds since the epoch. Anything unreadable is null, never "now" and
 * never an Invalid Date that prints as "NaN".
 */
export function parseDbTime(value: string | number | Date | null | undefined): Date | null {
  if (value == null || value === '') return null;
  if (value instanceof Date) return isNaN(value.getTime()) ? null : value;
  if (typeof value === 'number') {
    const d = new Date(value);
    return isNaN(d.getTime()) ? null : d;
  }
  const s = value.trim();
  let d: Date;
  const m = SQLITE_STAMP.exec(s);
  if (m) d = new Date(`${m[1]}T${m[2]}Z`);
  else if (DATE_ONLY.test(s)) d = new Date(`${s}T00:00:00Z`);
  else d = new Date(s);
  return isNaN(d.getTime()) ? null : d;
}

const pad = (n: number) => String(n).padStart(2, '0');

/** The machine's offset at that instant, as "UTC+07:00". */
export function zoneLabel(d: Date): string {
  const off = -d.getTimezoneOffset();
  const sign = off >= 0 ? '+' : '-';
  const a = Math.abs(off);
  return `UTC${sign}${pad(Math.floor(a / 60))}:${pad(a % 60)}`;
}

/** "2026-12-08", local, Gregorian. */
export function formatLocalDate(d: Date): string {
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** "2026-12-08 17:00" (or with seconds), local, Gregorian, 24-hour. */
export function formatLocal(d: Date, opts: { seconds?: boolean } = {}): string {
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}${opts.seconds ? `:${pad(d.getSeconds())}` : ''}`;
  return `${formatLocalDate(d)} ${time}`;
}

/** "2026-12-08 17:00 UTC+07:00": for anything a reader of a document sees. */
export function formatLocalWithZone(d: Date, opts: { seconds?: boolean } = {}): string {
  return `${formatLocal(d, opts)} ${zoneLabel(d)}`;
}

/** "2026-12-08T10:00:00Z": for machine-readable exports (CSV, KML, GeoJSON). */
export function toIsoUtc(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/**
 * A database stamp for display, or the fallback when it cannot be read.
 * The one-call form most components want.
 */
export function showDbTime(
  value: string | number | Date | null | undefined,
  opts: { seconds?: boolean; zone?: boolean; dateOnly?: boolean; fallback?: string } = {},
): string {
  const d = parseDbTime(value);
  if (!d) return opts.fallback ?? '—';
  if (opts.dateOnly) return formatLocalDate(d);
  return opts.zone ? formatLocalWithZone(d, opts) : formatLocal(d, opts);
}
