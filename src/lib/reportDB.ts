/**
 * LOCKON EWAC — Intel Reports Database Layer
 */
import { getDb, reclaimSoon } from './database';
import type { Report } from '../stores/reportStore';
import { digestOf, parseDigest } from './report/archiveDigest';

/**
 * Save a report.
 *
 * Throws on a duplicate id instead of swallowing the constraint error — an
 * import that silently did nothing was indistinguishable from one that worked.
 */
export async function saveReport(report: Report): Promise<void> {
  const db = await getDb();
  const text = JSON.stringify(report.rawData);
  await db.execute(
    `INSERT INTO intel_reports (id, type, target_name, timestamp, total_nodes, critical_nodes, total_aps, vulnerable_aps, raw_data, is_simulated, digest)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
    [
      report.id,
      report.type,
      report.targetName,
      report.timestamp,
      /*
        `?? null`, not `|| null`.

        `||` treats a genuine zero as absent, so "we surveyed this area and
        found no access points" and "no count was recorded" were stored
        identically — erasing a real result at the storage layer, which is the
        same defect as reading an absent column back as a hard zero. Zero
        vulnerable access points is the single most valuable number a
        remediation report can carry, and it was the one guaranteed not to
        survive.

        `??` keeps a zero and still stores NULL when the field really is absent,
        which is what the nullable columns are for.
      */
      report.summary.totalNodes ?? null,
      report.summary.criticalNodes ?? null,
      report.summary.totalAPs ?? null,
      report.summary.vulnerableAPs ?? null,
      text,
      report.simulated ? 1 : 0,
      // What the list reads instead of the data. See archiveDigest.ts.
      JSON.stringify(digestOf(text ?? '', report.rawData)),
    ]
  );
}

export async function reportExists(id: string): Promise<boolean> {
  const db = await getDb();
  const rows = await db.select<{ n: number }[]>(
    'SELECT COUNT(*) as n FROM intel_reports WHERE id = $1',
    [id]
  );
  return (rows[0]?.n ?? 0) > 0;
}

/**
 * One archive's `raw_data`, or a marker that it could not be read.
 *
 * `JSON.parse` was called inline in the map below, so a single unreadable
 * `raw_data` — a half-written import, a row from a session that died mid-write —
 * threw out of `getAllReports()`. That is the function the Reports page calls to
 * list everything, so one bad row emptied the whole archive list with no
 * indication of which report was at fault or that any existed.
 *
 * The row is kept and marked instead. An archive whose contents cannot be read
 * is still a fact about the engagement, and the operator needs to see that it is
 * there and broken rather than that it is gone. (The list no longer reads the
 * data at all -- `listReports` -- and opening the broken archive shows the
 * marker.)
 */
function parseRawData(id: string, raw: unknown): any {
  if (typeof raw !== 'string' || raw.length === 0) {
    return { unreadable: true, reason: 'This archive stored no data.' };
  }
  try {
    const parsed = JSON.parse(raw);
    // `JSON.parse('null')` and `JSON.parse('7')` both succeed and neither is an
    // archive. Everything downstream reads properties off this object.
    if (parsed === null || typeof parsed !== 'object') {
      return { unreadable: true, reason: 'This archive\'s stored data is not an object.' };
    }
    return parsed;
  } catch (err) {
    console.error(`[DB] report ${id} has unreadable raw_data:`, err);
    return {
      unreadable: true,
      reason: `This archive's stored data could not be parsed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/** Rows the digest backfill reads at a time: a few archives' data, not all of it. */
const DIGEST_BACKFILL_BATCH = 10;

/**
 * Fill in the digest of every archive written before it existed (migration 031).
 *
 * Done here rather than in the migration because the digest holds a hash SQLite
 * cannot compute. It reads a few archives' data at a time, so the first start
 * after the upgrade pays once what every start used to pay, without holding it
 * all at once; after that the query finds nothing. A row whose digest cannot be
 * written stops the loop rather than being read again forever: the list still
 * works without it, and the next start tries again.
 */
async function backfillDigests(): Promise<void> {
  const db = await getDb();
  for (;;) {
    const rows = await db.select<{ id: string; raw_data: unknown }[]>(
      'SELECT id, raw_data FROM intel_reports WHERE digest IS NULL LIMIT $1',
      [DIGEST_BACKFILL_BATCH],
    );
    if (rows.length === 0) return;
    for (const r of rows) {
      const text = typeof r.raw_data === 'string' ? r.raw_data : '';
      const result = await db.execute('UPDATE intel_reports SET digest = $1 WHERE id = $2',
        [JSON.stringify(digestOf(text)), r.id]);
      if (!result.rowsAffected) return;
    }
  }
}

/**
 * Every archive, newest first, without its data.
 *
 * This is what the app reads at start and the archive list shows. It used to be
 * `SELECT *` with every row's `raw_data` parsed -- 37 MB of JSON for 50 surveys,
 * held for the whole session -- when the list shows none of it. A row comes back
 * with `rawData` undefined and its `digest`; `getReportRawData` reads the data
 * of one archive when it is opened, merged or exported.
 */
export async function listReports(): Promise<Report[]> {
  await backfillDigests();
  const db = await getDb();
  const rows: any[] = await db.select(
    `SELECT id, type, target_name, timestamp, is_simulated, total_nodes, critical_nodes,
            total_aps, vulnerable_aps, origin, digest
     FROM intel_reports ORDER BY timestamp DESC`);

  return rows.map(r => ({
    id: r.id,
    type: r.type,
    targetName: r.target_name,
    timestamp: r.timestamp,
    simulated: r.is_simulated === 1,
    summary: {
      totalNodes: r.total_nodes,
      criticalNodes: r.critical_nodes,
      totalAPs: r.total_aps,
      vulnerableAPs: r.vulnerable_aps,
    },
    rawData: undefined,
    digest: parseDigest(r.digest),
    // Carried through so the PDF cover can state where an archive came from.
    // This column was written, and read only by `getExportProvenance` for one
    // report at a time — the export path never saw it, so an imported archive
    // printed as "LIVE HARDWARE [FIELD DATA]".
    origin: r.origin ?? 'LOCAL',
  }));
}

/**
 * One archive's data, parsed, or a marker that it could not be read
 * (`parseRawData`). Null when there is no such archive.
 */
export async function getReportRawData(id: string): Promise<any | null> {
  const db = await getDb();
  const rows = await db.select<{ raw_data: unknown }[]>(
    'SELECT raw_data FROM intel_reports WHERE id = $1', [id]);
  return rows.length ? parseRawData(id, rows[0].raw_data) : null;
}

export async function removeReport(id: string): Promise<void> {
  const db = await getDb();
  await db.execute('DELETE FROM intel_reports WHERE id = $1', [id]);
  // The space is given back as after deleting a mission: now when nothing is
  // recording, else at the next start (`reclaimSoon`). Not awaited, so the list
  // does not wait on a rewrite of the whole file.
  void reclaimSoon();
}

export async function updateReportName(id: string, newName: string): Promise<void> {
  const db = await getDb();
  await db.execute('UPDATE intel_reports SET target_name = $1 WHERE id = $2', [newName, id]);
}

export async function clearAllReports(): Promise<void> {
  const db = await getDb();
  await db.execute('DELETE FROM intel_reports');
  // The space is given back as after deleting a mission: now when nothing is
  // recording, else at the next start (`reclaimSoon`). Not awaited, so the list
  // does not wait on a rewrite of the whole file.
  void reclaimSoon();
}

// ── Export integrity ────────────────────────────────────────────────────────

/**
 * SHA-256 of an exported artifact, computed in the browser via WebCrypto.
 *
 * A report someone acts on has to be shown to be the one the tool produced.
 * Recording the digest at export time means the holder of a PDF can verify it
 * was not altered afterwards, and the document can print its own fingerprint.
 */
export async function sha256Hex(data: ArrayBuffer | Uint8Array | Blob): Promise<string> {
  let buffer: ArrayBuffer;
  if (data instanceof Blob) {
    buffer = await data.arrayBuffer();
  } else if (data instanceof Uint8Array) {
    buffer = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
  } else {
    buffer = data;
  }
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export interface ExportProvenance {
  sha256: string;
  filename: string;
  exported_by?: string | null;
  app_version?: string | null;
  engine_version?: string | null;
  cve_data_date?: string | null;
  /** JSON snapshot of the rules that produced the severities in this document. */
  methodology?: unknown;
}

/** Record what was exported, when, by whom, and under which rule set. */
export async function recordExport(reportId: string, p: ExportProvenance): Promise<void> {
  const db = await getDb();
  const result = await db.execute(
    `UPDATE intel_reports
     SET sha256 = $1, exported_at = datetime('now'), exported_by = $2,
         export_filename = $3, app_version = $4, engine_version = $5,
         cve_data_date = $6, methodology = $7
     WHERE id = $8`,
    [
      p.sha256, p.exported_by ?? null, p.filename,
      p.app_version ?? null, p.engine_version ?? null, p.cve_data_date ?? null,
      p.methodology ? JSON.stringify(p.methodology) : null,
      reportId,
    ]
  );
  // An UPDATE that matched nothing recorded nothing, and the export toast said
  // "(recorded)" regardless -- after a PURGE, about an archive that was gone.
  if (!result.rowsAffected) {
    throw new Error(`archive ${reportId} is not in the database, so its export could not be recorded`);
  }
}

export async function getExportProvenance(reportId: string): Promise<{
  sha256: string | null; exported_at: string | null; exported_by: string | null;
  export_filename: string | null; app_version: string | null;
  engine_version: string | null; cve_data_date: string | null;
  methodology: string | null; origin: string;
} | null> {
  const db = await getDb();
  const rows = await db.select<any[]>(
    `SELECT sha256, exported_at, exported_by, export_filename, app_version,
            engine_version, cve_data_date, methodology, origin
     FROM intel_reports WHERE id = $1`,
    [reportId]
  );
  return rows[0] ?? null;
}

/** Mark a report as imported rather than produced locally. */
export async function markImported(reportId: string): Promise<void> {
  const db = await getDb();
  await db.execute(`UPDATE intel_reports SET origin = 'IMPORTED' WHERE id = $1`, [reportId]);
}
