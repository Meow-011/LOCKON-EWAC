/**
 * What can be said about an archive without opening it.
 *
 * The archive list used to be built from every archive's whole `raw_data`,
 * parsed at every start of the app and held for the session: 50 surveys were
 * 37 MB of JSON and 40-80 MB of memory, and it grew with every survey kept.
 * The list is now read without it (`listReports`), and an archive's data is
 * read when it is opened (`withRawData` in reportStore.ts).
 *
 * A few questions were still answered from the data of every archive in the
 * list: which mission an archive came from and how many access points and route
 * points it holds (SAVE refuses to write the same survey twice), how many hosts
 * or access points it holds (the list's "312 APs" when the summary column is
 * empty), and whether a stored sweep is exactly the one on screen (SAVE INTEL
 * does the same). The digest carries those answers. It is computed from the
 * stored text when the archive is written, and once for archives written before
 * it existed (migration 032).
 *
 * Every accessor below reads the archive's own data when the row has it -- an
 * archive saved in this session, or one opened -- and the digest otherwise, so
 * a caller never has to know which kind of row it holds.
 */
import type { Report } from '../../stores/reportStore';

export interface ArchiveDigest {
  /** `rawData.missionId` as stored, or null. */
  missionId: unknown;
  /** Length of `rawData.accessPoints`, or null when it is not a list. */
  aps: number | null;
  /** Length of `rawData.hosts`, or null when it is not a list. */
  hosts: number | null;
  /** `rawData.pathCoords.length`, 0 when absent. */
  path: number;
  /** Length of the stored text, and its hash: see `textHash`. */
  len: number;
  hash: string;
  /** The stored text is not a readable archive. */
  unreadable?: true;
}

/**
 * A 53-bit hash of a string (cyrb53), as hex.
 *
 * Not for security: it tells whether a sweep about to be saved is the same text
 * as one already stored, without reading the stored one. With the length and
 * the archive's type and name also having to match, two different sweeps
 * colliding is not a practical concern.
 */
export function textHash(text: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 2654435761);
    h2 = Math.imul(h2 ^ c, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
}

const lengthOf = (v: unknown): number | null => (Array.isArray(v) ? v.length : null);

/**
 * The digest of one archive's stored text. `parsed` is that text already
 * parsed, when the caller has it; otherwise it is parsed here.
 */
export function digestOf(text: string, parsed?: unknown): ArchiveDigest {
  let data: any = parsed;
  if (data === undefined) {
    try { data = JSON.parse(text); } catch { data = undefined; }
  }
  const base = { len: text.length, hash: textHash(text) };
  if (data === null || typeof data !== 'object') {
    return { missionId: null, aps: null, hosts: null, path: 0, ...base, unreadable: true };
  }
  return {
    missionId: data.missionId ?? null,
    aps: lengthOf(data.accessPoints),
    hosts: lengthOf(data.hosts),
    path: data.pathCoords?.length ?? 0,
    ...base,
  };
}

/** A stored digest column, or null when it is empty or not one. */
export function parseDigest(column: unknown): ArchiveDigest | null {
  if (typeof column !== 'string' || !column) return null;
  try {
    const d = JSON.parse(column);
    return d && typeof d === 'object' && typeof d.hash === 'string' ? d : null;
  } catch {
    return null;
  }
}

type Row = Pick<Report, 'rawData' | 'digest'>;

/** Whether the row carries its archive's data, or only the list's columns. */
export const hasRawData = (r: Row): boolean => r.rawData !== undefined;

export function archivedMissionId(r: Row): unknown {
  return hasRawData(r) ? r.rawData?.missionId : r.digest?.missionId;
}

export function archivedApCount(r: Row): number | null {
  return hasRawData(r) ? lengthOf(r.rawData?.accessPoints) : r.digest?.aps ?? null;
}

export function archivedHostCount(r: Row): number | null {
  return hasRawData(r) ? lengthOf(r.rawData?.hosts) : r.digest?.hosts ?? null;
}

export function archivedPathLength(r: Row): number {
  return hasRawData(r) ? r.rawData?.pathCoords?.length ?? 0 : r.digest?.path ?? 0;
}

/**
 * Whether the row's stored text is exactly `text`: compared directly when the
 * row has its data, by length and hash otherwise. A row with neither is not a
 * match, so SAVE writes rather than wrongly saying "already archived".
 */
export function storedTextIs(r: Row, text: string): boolean {
  if (hasRawData(r)) return JSON.stringify(r.rawData) === text;
  const d = r.digest;
  return !!d && d.len === text.length && d.hash === textHash(text);
}
