/** LOCKON EWAC — Intrusion Database Access Layer */
import { getDb, reclaimSoon, executeTransaction } from './database';
import { probedPortsRecord, recordedEnd, sweepEndOf, type SweepEnd } from './sweepCompare';
import { sweepStopped } from './sweepChecks';

/*
  One connection layer for the whole app.

  This module opened its own `Database.load('sqlite:ewac.db')` with the database
  name written out as a literal, in a second place, with its own module-level
  cache. Two things followed. The setup `getDb()` performs — enabling WAL, which
  is what stops a read during a scan hitting SQLITE_BUSY — did not run on this
  path unless some other module happened to open first. And the name was
  duplicated: changing `DB_NAME` in `constants.ts` would have left this module
  reading a different file, silently, and the symptom would have been history
  that had simply vanished.
*/
const getDB = getDb;

// ─── Session Management ───

export async function createSession(
  id: string,
  subnet: string,
  scanMode: string,
  /**
   * Whether this sweep came from the simulator.
   *
   * `scan_sessions.is_simulated` has existed since migration 008 and was the
   * only one of that migration's six provenance flags with no writer, so every
   * sweep recorded as real. Low risk while `simulator.py` produces only access
   * points and GPS, but a provenance column that silently says "field data" is
   * the wrong thing to leave in place for the day a host simulator lands.
   */
  simulated = false,
  /** Every subnet the sweep covers, with its SSID (migration 028); the primary first. */
  subnets: SessionSubnet[] | null = null,
) {
  const conn = await getDB();
  /*
    The ports the mode probes, as this version runs it (migration 034). COMPARE
    read them from the lists of whatever version was running when it compared,
    so a DEEP sweep from before port 3000 was added and one from after it were
    compared on 3000 as if both had probed it. The retest delta read them the
    same way, and reads this record now too (`sweepCoverage` in findingsDB.ts).
  */
  await conn.execute(
    'INSERT INTO scan_sessions (id, subnet, scan_mode, is_simulated, subnets, probed_ports) VALUES ($1, $2, $3, $4, $5, $6)',
    [id, subnet, scanMode, simulated ? 1 : 0, subnets && subnets.length ? JSON.stringify(subnets) : null,
     probedPortsRecord(scanMode)]
  );
}

/** Record every subnet the sweep covers, as the engine announced them. */
export async function updateSessionSubnets(id: string, subnets: SessionSubnet[]) {
  const conn = await getDB();
  await conn.execute(
    "UPDATE scan_sessions SET subnets = $1 WHERE id = $2",
    [JSON.stringify(subnets), id]
  );
}

/**
 * Record that a sweep ended, when, with how many hosts, and how.
 *
 * `completed_at` is when it ended, however it did: a stopped sweep has one too,
 * and the retest dates its baseline by it. That a sweep was stopped was written
 * nowhere, so SCAN HISTORY called it COMPLETE and COMPARE listed every host it
 * never reached as gone. `end` keeps it in the JSON of `probed_ports`, which
 * says what the sweep looked at (`recordedEnd` reads it back).
 */
export async function completeSession(id: string, hostCount: number, end: SweepEnd | null = null) {
  const conn = await getDB();
  await conn.execute(
    `UPDATE scan_sessions
        SET completed_at = datetime('now'), host_count = $1,
            probed_ports = CASE WHEN $3 IS NULL THEN probed_ports
              ELSE json_set(CASE WHEN json_valid(probed_ports) THEN probed_ports ELSE '{}' END, '$.end', json($3)) END
      WHERE id = $2`,
    [hostCount, id, end ? JSON.stringify(end) : null]
  );
}

/**
 * Set a sweep's host count from the hosts saved under it.
 *
 * For a halted sweep whose completion arrives after the next sweep started. HALT
 * records the count on screen at the click, and hosts the engine had already
 * sent are saved after it; the engine's completion would have recorded them,
 * but by then it belongs to another sweep and the page does not act on it.
 * Distinct addresses, as the page counts them: a host seen twice is one host.
 */
export async function recountSessionHosts(id: string) {
  const conn = await getDB();
  await conn.execute(
    `UPDATE scan_sessions
        SET host_count = (SELECT COUNT(DISTINCT ip) FROM intrusion_hosts WHERE session_id = $1)
      WHERE id = $1`,
    [id]
  );
}

export async function updateSessionSubnet(id: string, subnet: string) {
  const conn = await getDB();
  await conn.execute(
    "UPDATE scan_sessions SET subnet = $1 WHERE id = $2",
    [subnet, id]
  );
}

// ─── Host Persistence ───

export async function saveHost(
  sessionId: string,
  host: { ip: string; hostname: string; os: string; mac?: string; vendor?: string; isGateway: boolean; isSelf?: boolean; open_ports: { port: number; service: string; banner?: string }[] }
): Promise<number> {
  const conn = await getDB();

  const [hostSql, hostValues]: [string, unknown[]] = [
    /*
      `intrusion_hosts.risk_score`, `.risk_level` and `.last_status` are
      declared by migration 009 and are deliberately left unwritten.

      009's stated purpose for them — "let a host's assessment be queried and
      compared between runs" — is met, but through `findings`: `assessHost`
      writes a row per finding with a stable fingerprint, which is what the
      retest comparison reads. Filling these columns as well would put a second
      risk number in the database for the same host, and five disagreeing risk
      scales is precisely the problem `riskEngine.ts` was written to end.

      Note what "unwritten" actually looks like in the file: `risk_level` and
      `last_status` are NULL, but `risk_score` is declared
      `INTEGER NOT NULL DEFAULT 0`, so it reads back as a confident **0** — the
      same shape as `wps_enabled NOT NULL DEFAULT 0`, which gave every access
      point a "no WPS" nobody had measured. Nothing reads this column today (the
      dashboard tile that filtered `risk_score >= 7.0` on it was permanently
      zero and has been replaced by the findings query), and anything that
      starts reading it must not take that 0 for an assessment.

      SQLite cannot drop a column without rebuilding the table, so they stay.
    */
    'INSERT INTO intrusion_hosts (session_id, ip, hostname, os, mac, vendor, is_gateway, is_self) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)',
    [sessionId, host.ip, host.hostname, host.os, host.mac || null, host.vendor || null, host.isGateway ? 1 : 0, host.isSelf ? 1 : 0],
  ];
  /*
    The host and its ports in one transaction, so a host is never stored with
    half its ports. Each port finds the host row just inserted by its own key,
    because `last_insert_rowid()` moves with every port insert.
  */
  await executeTransaction([
    { sql: hostSql, values: hostValues },
    ...host.open_ports.map(p => ({
      sql: `INSERT INTO intrusion_ports (host_id, port, service, banner)
            SELECT MAX(id), $3, $4, $5 FROM intrusion_hosts WHERE session_id = $1 AND ip = $2`,
      values: [sessionId, host.ip, p.port, p.service, p.banner || null],
    })),
  ]);
  const rows = await conn.select<{ id: number }[]>(
    'SELECT MAX(id) AS id FROM intrusion_hosts WHERE session_id = $1 AND ip = $2',
    [sessionId, host.ip],
  );
  return Number(rows[0]?.id);
}

// ─── Query Functions ───

/** One subnet of a sweep, and the SSID it was reached through (null when wired or unknown). */
export interface SessionSubnet {
  cidr: string;
  ssid: string | null;
}

export interface ScanSession {
  id: string;
  /** The primary subnet, with its SSID appended as " [SSID]". */
  subnet: string;
  /** JSON of `SessionSubnet[]`, every subnet swept; null before migration 028. */
  subnets?: string | null;
  scan_mode: string;
  /** JSON `{tcp, udp}` of the port numbers the sweep probed; null before migration 034. */
  probed_ports?: string | null;
  /** How the sweep ended, from a saved archive of it; set by `getSessions` when the row does not say. */
  archived_end?: SweepEnd | null;
  host_count: number;
  started_at: string;
  completed_at: string | null;
}

export interface HistoryHost {
  id: number;
  ip: string;
  hostname: string | null;
  os: string | null;
  mac: string | null;
  vendor: string | null;
  is_gateway: number;
  /** 1 for the machine that ran the sweep; null when saved before migration 023. */
  is_self: number | null;
  discovered_at: string;
  ports: { port: number; service: string; banner: string | null }[];
}

export async function getSessions(limit = 50): Promise<ScanSession[]> {
  const conn = await getDB();
  const sessions = await conn.select<ScanSession[]>(
    'SELECT * FROM scan_sessions ORDER BY started_at DESC LIMIT $1',
    [limit]
  );
  const untold = sessions.filter(s => s.completed_at && !recordedEnd(s));
  if (untold.length === 0) return sessions;
  try {
    const ends = await archivedEnds();
    for (const s of untold) s.archived_end = ends.get(s.id) ?? null;
  } catch (err) {
    // The sweeps are still listed, as ones whose end is not known.
    console.warn('[DB] could not read how older sweeps ended from their archives:', err);
  }
  return sessions;
}

/**
 * How each sweep with an archive on this computer ended, by session id.
 *
 * For rows from before v2.1.5, which do not say. An archive records that its
 * sweep was stopped, and one whose every subnet had finished that it ran to its
 * end; one that says neither (an older version's, or one saved while the sweep
 * was still going) tells nothing and is left out.
 */
async function archivedEnds(): Promise<Map<string, SweepEnd>> {
  const conn = await getDB();
  const rows = await conn.select<{ session_id: unknown; aborted: unknown; scopes: unknown }[]>(
    `SELECT json_extract(raw_data, '$.sessionId') AS session_id,
            json_extract(raw_data, '$.aborted') AS aborted,
            json_extract(raw_data, '$.sweepScopes') AS scopes
       FROM intel_reports
      WHERE type = 'INTRUSION' AND origin IS NOT 'IMPORTED' AND json_valid(raw_data)`);
  const ends = new Map<string, SweepEnd>();
  for (const row of rows) {
    if (typeof row.session_id !== 'string') continue;
    let scopes: any[] = [];
    try {
      const list = typeof row.scopes === 'string' ? JSON.parse(row.scopes) : null;
      if (Array.isArray(list)) scopes = list.filter(s => s && typeof s.subnet === 'string');
    } catch { /* unreadable: no subnet is known to have finished */ }
    // `true` in JSON comes out of SQLite as 1.
    if (sweepStopped({ aborted: Number(row.aborted) === 1, sweepScopes: scopes })) {
      ends.set(row.session_id, sweepEndOf(scopes, true));
    } else if (scopes.length > 0 && scopes.every(s => s.finished === true) && !ends.has(row.session_id)) {
      ends.set(row.session_id, sweepEndOf(scopes, false));
    }
  }
  return ends;
}

export async function getSessionHosts(sessionId: string): Promise<HistoryHost[]> {
  const conn = await getDB();
  const hosts = await conn.select<(HistoryHost & { ports?: any })[]>(
    'SELECT * FROM intrusion_hosts WHERE session_id = $1 ORDER BY ip',
    [sessionId]
  );
  // One query for every port in the session, grouped here: this was one query
  // per host, so opening a large sweep ran hundreds of round trips.
  const ports = await conn.select<{ host_id: number; port: number; service: string; banner: string | null }[]>(
    `SELECT p.host_id, p.port, p.service, p.banner
       FROM intrusion_ports p JOIN intrusion_hosts h ON h.id = p.host_id
      WHERE h.session_id = $1
      ORDER BY p.host_id, p.port`,
    [sessionId]
  );
  const byHost = new Map<number, { port: number; service: string; banner: string | null }[]>();
  for (const { host_id, ...port } of ports) {
    const list = byHost.get(host_id) ?? [];
    list.push(port);
    byHost.set(host_id, list);
  }
  for (const host of hosts) host.ports = byHost.get(host.id) ?? [];
  return hosts;
}

export interface DeviceHistoryEntry {
  session_id: string;
  ip: string;
  os: string;
  discovered_at: string;
  started_at: string;
  subnet: string;
}

/**
 * Every time this MAC has been seen, across all sweeps.
 *
 * Useful for two questions a report gets asked: "is this device new here?" and
 * "has it moved?" — a MAC that appears under several IPs or subnets over time is
 * either roaming or being re-addressed, and that distinction matters when the
 * finding is about an unexpected host.
 *
 * Matching is case-insensitive because MAC formatting is inconsistent between
 * the ARP table and the scanner.
 */
export async function getDeviceHistory(mac: string): Promise<DeviceHistoryEntry[]> {
  const conn = await getDB();
  return await conn.select(
    `SELECT h.session_id, h.ip, h.os, h.discovered_at, s.started_at, s.subnet
     FROM intrusion_hosts h
     JOIN scan_sessions s ON h.session_id = s.id
     WHERE UPPER(REPLACE(h.mac, '-', ':')) = UPPER(REPLACE($1, '-', ':'))
     ORDER BY h.discovered_at DESC`,
    [mac]
  );
}

/** Distinct IPs this MAC has held, newest first — the "has it moved" answer. */
export async function getDeviceAddressChanges(mac: string): Promise<{ ip: string; first: string; last: string; sightings: number }[]> {
  const conn = await getDB();
  return await conn.select(
    `SELECT h.ip as ip,
            MIN(h.discovered_at) as first,
            MAX(h.discovered_at) as last,
            COUNT(*) as sightings
     FROM intrusion_hosts h
     WHERE UPPER(REPLACE(h.mac, '-', ':')) = UPPER(REPLACE($1, '-', ':'))
     GROUP BY h.ip
     ORDER BY last DESC`,
    [mac]
  );
}

/**
 * Delete one sweep and everything that described it.
 *
 * `intrusion_hosts` and `intrusion_ports` cascade from `scan_sessions`, so the
 * last statement would clear them on its own — but only while
 * `PRAGMA foreign_keys` is on, which is a per-connection setting on a pooled
 * connection nobody here controls. Deleted explicitly for the same reason
 * `deleteMission` does.
 *
 * `findings` carries a plain `session_id TEXT` with no foreign key, so nothing
 * cascades to it. Those rows were left behind, still counted by every query
 * that does not filter by session — a deleted sweep went on contributing to the
 * headline risk figure. A finding is a statement about a sweep's observations;
 * deleting the sweep deletes the grounds for it.
 */
export async function deleteSession(id: string) {
  /*
    One transaction: a failure part-way must not leave half a sweep behind.

    `evidence_files` carries `session_id` with no foreign key, so nothing
    cascades to it; it is deleted explicitly, and the pages are reclaimed
    afterwards because a deleted row leaves the index, not the file -- at the
    next start instead if a survey, a sweep or a passive capture is running
    (see `reclaimSoon`).
  */
  await executeTransaction([
    { sql: 'DELETE FROM intrusion_ports WHERE host_id IN (SELECT id FROM intrusion_hosts WHERE session_id = $1)', values: [id] },
    { sql: 'DELETE FROM intrusion_hosts WHERE session_id = $1', values: [id] },
    { sql: 'DELETE FROM findings WHERE session_id = $1', values: [id] },
    { sql: 'DELETE FROM baseline_findings WHERE baseline_id IN (SELECT id FROM assessment_baselines WHERE session_id = $1)', values: [id] },
    { sql: 'DELETE FROM assessment_baselines WHERE session_id = $1', values: [id] },
    { sql: 'DELETE FROM evidence_files WHERE session_id = $1', values: [id] },
    { sql: 'DELETE FROM scan_sessions WHERE id = $1', values: [id] },
  ]);
  await reclaimSoon();
}

export async function deleteAllSessions() {
  // Ports before hosts before sessions, and the session-scoped findings with
  // them. `session_id IS NOT NULL` so a finding from a wardriving mission —
  // which has a mission_id and no session — is not caught by this.
  await executeTransaction([
    { sql: 'DELETE FROM intrusion_ports' },
    { sql: 'DELETE FROM intrusion_hosts' },
    { sql: 'DELETE FROM findings WHERE session_id IS NOT NULL' },
    { sql: 'DELETE FROM baseline_findings WHERE baseline_id IN (SELECT id FROM assessment_baselines WHERE session_id IS NOT NULL)' },
    { sql: 'DELETE FROM assessment_baselines WHERE session_id IS NOT NULL' },
    // As in `deleteSession`: no foreign key, so nothing cascades to it. A
    // survey's rows (mission_id, no session) stay.
    { sql: 'DELETE FROM evidence_files WHERE session_id IS NOT NULL' },
    { sql: 'DELETE FROM scan_sessions' },
  ]);
  // A deleted row leaves the index, not the file; see `reclaimFreePages`. Now,
  // or at the next start if something is recording: see `reclaimSoon`.
  await reclaimSoon();
}
