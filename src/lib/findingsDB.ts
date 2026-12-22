/**
 * LOCKON EWAC — Findings, evidence, clients, coverage
 *
 * These are the records that make the report defensible:
 *
 *  - `findings` stores each assessed risk with the reason and the rule that
 *    produced it, so the PDF reads severities from one place instead of
 *    recomputing them per view (which is how one document ended up calling a
 *    network vulnerable in its headline and LOW in its table).
 *  - `evidence_files` ties an artifact (a pcap, a .hc22000) to its SHA-256, so a
 *    "handshake captured" claim points at a file that can be shown unaltered.
 *  - `clients` answers "who was connected to that AP", keeping probe-only
 *    sightings separate from observed associations.
 *  - `mission_coverage` records what was actually surveyed, so "no findings
 *    here" can be told apart from "never went here".
 */
import { getDb, executeTransaction } from './database';
import type { Finding, Severity, Confidence } from './riskEngine';
import { portsProbedBy } from './sweepCompare';
import { archiveChecks, emptyChecks, type ArchiveChecks } from './sweepChecks';

// ── Findings ────────────────────────────────────────────────────────────────

export interface FindingRow extends Finding {
  id: number;
  mission_id: string | null;
  session_id: string | null;
  evidence_refs: string | null;
  status: 'OPEN' | 'FIXED' | 'ACCEPTED' | 'REGRESSED' | 'FALSE_POSITIVE';
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
}

/**
 * Insert or refresh findings.
 *
 * Upserts on `fingerprint` within one mission or sweep, so seeing the same
 * issue again in that survey updates its row rather than adding a duplicate.
 *
 * Within, not across (migration 030). Keyed on the fingerprint alone, a later
 * survey took over an earlier one's row and moved its mission_id or session_id
 * to itself, and deleting the later survey then deleted the earlier one's
 * finding. Recognising the same issue across surveys is the retest's job, and
 * it compares the fingerprints a baseline recorded, not these rows.
 *
 * A finding marked FIXED (or ACCEPTED) and seen again becomes REGRESSED. With a
 * row per mission or sweep that can only happen within the survey that marked
 * it: a later survey seeing the issue writes a new OPEN row of its own, and
 * whether it came back since an earlier survey is the retest's answer.
 */
export async function upsertFindings(
  findings: Finding[],
  context: { mission_id?: string | null; session_id?: string | null } = {}
): Promise<void> {
  if (findings.length === 0) return;
  const db = await getDb();

  for (const f of findings) {
    await db.execute(
      `INSERT INTO findings (
         subject_type, subject_id, mission_id, session_id, category, title,
         severity, risk_score, confidence, rationale, methodology, remediation,
         status, first_seen, last_seen, is_simulated, fingerprint
       )
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'OPEN',datetime('now'),datetime('now'),$13,$14)
       ON CONFLICT(fingerprint, COALESCE(mission_id, ''), COALESCE(session_id, '')) DO UPDATE SET
         last_seen   = datetime('now'),
         severity    = excluded.severity,
         risk_score  = excluded.risk_score,
         confidence  = excluded.confidence,
         rationale   = excluded.rationale,
         methodology = excluded.methodology,
         remediation = excluded.remediation,
         title       = excluded.title,
         -- Seen again after being closed: that is a regression, not a new issue.
         status      = CASE WHEN findings.status IN ('FIXED','ACCEPTED') THEN 'REGRESSED' ELSE findings.status END,
         resolved_at = CASE WHEN findings.status IN ('FIXED','ACCEPTED') THEN NULL ELSE findings.resolved_at END,
         is_simulated = MIN(findings.is_simulated, excluded.is_simulated)`,
      [
        f.subject_type, f.subject_id, context.mission_id ?? null, context.session_id ?? null,
        f.category, f.title, f.severity, Math.max(0, Math.min(100, Math.round(f.risk_score))),
        f.confidence, f.rationale, f.methodology, f.remediation ?? null,
        f.is_simulated ? 1 : 0, f.fingerprint,
      ]
    );
  }

}

export async function getFindings(options: {
  mission_id?: string;
  session_id?: string;
  subject_id?: string;
  status?: string;
  limit?: number;
} = {}): Promise<FindingRow[]> {
  const db = await getDb();
  const where: string[] = [];
  const params: unknown[] = [];

  if (options.mission_id) { params.push(options.mission_id); where.push(`mission_id = $${params.length}`); }
  if (options.session_id) { params.push(options.session_id); where.push(`session_id = $${params.length}`); }
  if (options.subject_id) { params.push(options.subject_id); where.push(`subject_id = $${params.length}`); }
  if (options.status) { params.push(options.status); where.push(`status = $${params.length}`); }

  params.push(options.limit ?? 2000);
  return db.select<FindingRow[]>(
    `SELECT * FROM findings
     ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
     ORDER BY risk_score DESC, last_seen DESC
     LIMIT $${params.length}`,
    params
  );
}

export async function setFindingStatus(
  id: number,
  status: FindingRow['status'],
  note?: string
): Promise<void> {
  const db = await getDb();
  const closing = status === 'FIXED' || status === 'ACCEPTED' || status === 'FALSE_POSITIVE';
  await db.execute(
    `UPDATE findings
     SET status = $1,
         resolved_at = CASE WHEN $2 = 1 THEN datetime('now') ELSE NULL END,
         rationale = CASE WHEN $3 IS NOT NULL THEN rationale || char(10) || '[' || $1 || '] ' || $3 ELSE rationale END
     WHERE id = $4`,
    [status, closing ? 1 : 0, note ?? null, id]
  );
}

export interface FindingsSummary {
  total: number;
  bySeverity: Record<Severity, number>;
  byStatus: Record<string, number>;
  byConfidence: Record<Confidence, number>;
  /** CRITICAL + HIGH that are not SUSPECTED, as `summarise()` counts them. */
  significant: number;
  /** CRITICAL + HIGH held out of `significant` because they are SUSPECTED. */
  toVerify: number;
}

/*
  Rows, not issues: the table has no network column, so unlike `summarise()`
  this does not fold one SSID's access points into one issue. Nothing on screen
  reads it today; the report and the archive view count through `summarise()`.
*/
export async function getFindingsSummary(missionId?: string): Promise<FindingsSummary> {
  const db = await getDb();
  const params = missionId ? [missionId] : [];
  const scope = missionId ? 'WHERE mission_id = $1' : '';

  const sev = await db.select<{ severity: Severity; n: number }[]>(
    `SELECT severity, COUNT(*) as n FROM findings ${scope} GROUP BY severity`, params);
  const st = await db.select<{ status: string; n: number }[]>(
    `SELECT status, COUNT(*) as n FROM findings ${scope} GROUP BY status`, params);
  const conf = await db.select<{ confidence: Confidence; n: number }[]>(
    `SELECT confidence, COUNT(*) as n FROM findings ${scope} GROUP BY confidence`, params);
  const top = await db.select<{ suspected: number; n: number }[]>(
    `SELECT (confidence = 'SUSPECTED') as suspected, COUNT(*) as n FROM findings
     ${scope ? scope + ' AND' : 'WHERE'} severity IN ('CRITICAL', 'HIGH')
     GROUP BY (confidence = 'SUSPECTED')`, params);

  const bySeverity: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  sev.forEach(r => { bySeverity[r.severity] = r.n; });
  const byConfidence: Record<Confidence, number> = { CONFIRMED: 0, LIKELY: 0, SUSPECTED: 0 };
  conf.forEach(r => { byConfidence[r.confidence] = r.n; });
  const byStatus: Record<string, number> = {};
  st.forEach(r => { byStatus[r.status] = r.n; });

  return {
    total: sev.reduce((a, r) => a + r.n, 0),
    bySeverity, byStatus, byConfidence,
    significant: top.find(r => !r.suspected)?.n ?? 0,
    toVerify: top.find(r => !!r.suspected)?.n ?? 0,
  };
}

// ── Retest / baseline comparison ────────────────────────────────────────────

/** One finding as a retest delta lists it. */
export interface DeltaFinding {
  fingerprint: string;
  subject_type: string | null;
  subject_id: string;
  category: string | null;
  title: string;
  severity: Severity;
  risk_score: number;
}

export interface RetestDelta {
  /** In the baseline and in this export. */
  still_open: DeltaFinding[];
  /** In this export, not in the baseline, and not in `not_checked_then`. */
  newly_found: DeltaFinding[];
  /**
   * In this export, not in the baseline, and the baseline's sweep did not look
   * for it: a host finding on a port that sweep is not known to have probed, or
   * an advisory inferred from the Windows version, which only a DEEP sweep
   * reads, against one that was not DEEP. Also, from the baseline's own
   * archive, an SMB signing or SMBv1 finding on a host it lists with 445 open
   * but recorded neither reading for, and a weak cipher accepted only in
   * families the baseline's TLS check marked not tested. Absent from the
   * baseline because nobody looked, so it is not called new. Always empty when
   * the baseline's sweep cannot be told (`baseline_sweep_mode` null): those
   * findings stay in `newly_found`, as they always were.
   */
  not_checked_then: DeltaFinding[];
  /**
   * In the baseline; its subject was surveyed again by a check that would have
   * raised it (encryption and rogue scoring on an access point; on a host, a
   * port a retest sweep is known to have probed, or an SMB or TLS check the
   * DEEP sweep itself ran there at the baseline and completed at the retest),
   * and the issue was not observed. The closest this tool comes to "fixed"
   * without someone marking it so.
   */
  no_longer_seen: DeltaFinding[];
  /**
   * In the baseline, not in this export, and nothing here re-checked it: the
   * subject was not surveyed, the check that raised it (a WPS reading from the
   * beacon, an inspection, the default-login test) was not run this time or
   * did not complete, or no retest sweep is known to have probed that port.
   */
  not_rechecked: DeltaFinding[];
  baseline_label: string | null;
  baseline_at: string | null;
  /**
   * The mode of the LAN sweep the baseline was recorded from, when what it
   * probed can be told from its row; null when it cannot: the baseline names no
   * sweep (a wireless survey, a single host), the sweep's row is gone or was
   * never on this computer, or the row names a mode this version does not know
   * and lists no ports.
   */
  baseline_sweep_mode: string | null;
  /**
   * The baseline predates migration 022 and kept only a count, so there is
   * nothing to compare against.
   */
  baseline_unrecorded: boolean;
}

/**
 * Access-point categories evaluated on every access point a survey saw.
 *
 * An absence in one of these, on a subject that was observed, is an
 * observation. Every other category comes from a check that runs only where
 * the scan returned what it needs (WPS, which needs the access point's beacon
 * elements) or only when asked for (an inspection, the default-login test,
 * SNMP in a DEEP sweep), so its absence may only mean the check was not run --
 * apart from the two host categories below, which depend on what the sweep
 * probed, and the SMB and TLS checks a DEEP sweep runs itself, whose archive
 * says whether they completed (`compareToBaseline`).
 */
const ALWAYS_EVALUATED = new Set(['encryption', 'rogue_ap']);

/*
  The advisories inferred from the Windows version rather than from a banner:
  `OS_INFERRED_CVES` in engine/scanner/cve_db.py, which owns them, and which
  tests/database.test.mjs reads to fail if this copy drifts. Only a DEEP sweep
  reads the SMB version they rest on.
*/
export const OS_INFERRED_CVE_IDS: readonly string[] = ['CVE-2017-0144', 'CVE-2019-0708'];

/*
  The ports those advisories are filed on: the keys of `OS_INFERRED_CVES`, read
  by the same test. An advisory inferred on any other port rests on a banner
  (vsftpd 2.3.4, Redis 5.0, an OpenSSL named over plain HTTP), which every mode
  reads, so a port only needs to have been probed.
*/
export const OS_INFERRED_PORTS: readonly number[] = [445, 3389];

/** The host categories a sweep raises per port, which is all its probes decide. */
const PER_PORT = new Set(['exposed_service', 'service_cve']);

/** What one LAN sweep is known to have probed, as the retest reads it. */
export interface SweepCoverage {
  tcp: ReadonlySet<number>;
  udp: ReadonlySet<number>;
  /** A DEEP sweep: the only mode that reads the Windows version the OS-inferred advisories rest on. */
  deep: boolean;
}

/**
 * What a sweep is known to have probed: the ports its row lists (migration
 * 034), or for a row from before the list, what every version probed in its
 * mode (`portsProbedBy`, whose frozen list this reads rather than copies). A
 * port it only may have probed does not count -- 3000 in a DEEP sweep from
 * before the list, which v2.0.17 added. Null when neither tells.
 *
 * Read from the sweep, not from this version's lists. From them, a DEEP sweep
 * recorded before v2.0.17 was taken to have probed 3000, so a baseline finding
 * on 3000 read as NO LONGER SEEN after it.
 */
export function sweepCoverage(sweep: { scan_mode: string | null; probed_ports?: string | null }): SweepCoverage | null {
  const mode = String(sweep.scan_mode ?? '').trim().toUpperCase();
  const ports = portsProbedBy({ scan_mode: mode, probed_ports: sweep.probed_ports ?? null });
  return ports && { tcp: ports.tcp.sure, udp: ports.udp.sure, deep: mode === 'DEEP' };
}

/**
 * Whether a sweep that probed what `sweep` says would have raised this host
 * finding: one at the baseline, or again at the retest.
 *
 * Read from the fingerprint, which names the port (`…|exposed_service|6379`,
 * `…|exposed_service|udp/1900`, `…|service_cve|80`, `…|service_cve|445:inferred`,
 * and before rule set 7 one per CVE, `…|service_cve|445:CVE-2017-0144`). Anything
 * it cannot place is "no", which claims nothing either way: NOT RE-CHECKED for a
 * baseline finding, NOT CHECKED IN THE BASELINE for a new one.
 */
export function sweepCovers(sweep: SweepCoverage, category: string | null, fingerprint: string): boolean {
  const key = String(fingerprint ?? '').split('|')[3] ?? '';
  if (category === 'exposed_service') {
    const udp = /^udp\/(\d+)$/i.exec(key);
    if (udp) return sweep.udp.has(Number(udp[1]));
    return /^\d+$/.test(key) && sweep.tcp.has(Number(key));
  }
  if (category === 'service_cve') {
    const cve = /^(\d+)(?::(.+))?$/.exec(key);
    if (!cve) return false;
    // Inferred from the Windows version the SMB service reports, which only a
    // DEEP sweep reads; a banner match, or an inference from a banner, needs
    // only the port to have been probed. Every `:inferred` used to need DEEP,
    // which would have read vsftpd 2.3.4, inferred on port 21 since v2.1.0,
    // as NOT RE-CHECKED after a QUICK retest that found it again.
    const kind = (cve[2] ?? '').toUpperCase();
    const port = Number(cve[1]);
    const fromWindowsVersion = OS_INFERRED_CVE_IDS.includes(kind)
      || (kind === 'INFERRED' && OS_INFERRED_PORTS.includes(port));
    if (fromWindowsVersion && !sweep.deep) return false;
    return sweep.tcp.has(port);
  }
  return false;
}

/**
 * One sweep in an export that saw a host: its session id on this computer, and
 * the mode its archive records. Either may be missing.
 */
export interface SweepRef {
  sessionId?: string | null;
  mode?: string | null;
}

/**
 * What the archives of one sweep recorded about the SMB and TLS checks it ran:
 * every LAN archive on this computer whose data names that session (SAVE can
 * write one sweep more than once). Read as text and matched after parsing, so
 * an archive whose data cannot be read establishes nothing and fails nothing.
 */
async function sweepArchiveChecks(sessionId: string): Promise<ArchiveChecks | null> {
  const db = await getDb();
  const rows = await db.select<{ raw_data: unknown }[]>(
    `SELECT raw_data FROM intel_reports WHERE type = 'INTRUSION' AND instr(raw_data, $1) > 0`, [sessionId]);
  let checks: ArchiveChecks | null = null;
  for (const { raw_data } of rows) {
    let raw: any;
    try { raw = typeof raw_data === 'string' ? JSON.parse(raw_data) : null; } catch { continue; }
    if (raw && typeof raw === 'object' && (raw.sessionId ?? raw.session_id) === sessionId) {
      checks = archiveChecks(raw, checks ?? emptyChecks());
    }
  }
  return checks;
}

/**
 * Whether the baseline's own archive shows it did not run the check behind
 * this new finding, where the finding could have been there all along.
 *
 * Two cases, both one-time effects of a baseline from before v2.1.0, and only
 * on that evidence:
 *
 *   - SMB signing and SMBv1, which a DEEP sweep reads from v2.1.0: the
 *     baseline lists the host with TCP 445 open and none of its records (the
 *     sweep's `smb`, or the drawer's SMB check) read that field.
 *   - A weak cipher, when every weak suite the retest saw on that port belongs
 *     to a family the baseline's TLS check marked not tested and none of its
 *     records settled: RC4, 3DES, DES and EXPORT on every host up to v2.0.18.
 *     A weak suite seen only as the negotiated one has no family, and could
 *     have been seen then; that keeps the finding NEWLY FOUND.
 */
function uncheckedInBaseline(f: DeltaFinding, baseline: ArchiveChecks, current: ArchiveChecks | null): boolean {
  if (f.category !== 'service_config') return false;
  const host = String(f.subject_id ?? '').trim().toUpperCase();
  const key = String(f.fingerprint ?? '').split('|')[3] ?? '';
  if (key === '445:smb_signing' || key === '445:smb_v1_enabled') {
    return baseline.smbOpen.has(host) && !baseline.settled.has(`${host}|${key}`);
  }
  const weak = /^(\d+):tls_weak_cipher$/.exec(key);
  if (!weak || !current) return false;
  const service = `${host}|${weak[1]}`;
  const seen = current.weak.get(service) ?? [];
  const then = baseline.families.get(service);
  return !!then && seen.length > 0
    && seen.every(family => family !== null && then.untested.has(family) && !then.settled.has(family));
}

/** The rows of these sweeps this computer holds, by session id. */
async function sweepRows(ids: Iterable<string>): Promise<Map<string, { scan_mode: string; probed_ports: string | null }>> {
  const db = await getDb();
  const rows = new Map<string, { scan_mode: string; probed_ports: string | null }>();
  for (const id of new Set(ids)) {
    const [row] = await db.select<{ scan_mode: string; probed_ports: string | null }[]>(
      `SELECT scan_mode, probed_ports FROM scan_sessions WHERE id = $1`, [id]);
    if (row) rows.set(id, row);
  }
  return rows;
}

function toDelta(f: Finding | DeltaFinding): DeltaFinding {
  return {
    fingerprint: f.fingerprint,
    subject_type: f.subject_type ?? null,
    subject_id: f.subject_id,
    category: f.category ?? null,
    title: f.title,
    severity: f.severity,
    risk_score: f.risk_score,
  };
}

/**
 * Record a baseline: the findings of one archive, kept as they are now.
 *
 * It recorded a mission id and a count, and the comparison then looked the
 * findings up by that mission. A finding is one row per fingerprint and a later
 * sighting moved it to the newer mission, so by the time of the retest the
 * baseline's surviving issues had left its mission: STILL OPEN listed what had
 * not been seen again, which is closer to the opposite. The baseline now keeps
 * its own copy (migration 022), and `finding_count` is the size of that copy.
 */
export async function createBaseline(label: string, context: {
  mission_id?: string | null; session_id?: string | null; scope_id?: number | null; notes?: string;
  findings: Finding[];
}): Promise<number> {
  const unique = new Map<string, Finding>();
  for (const f of context.findings) if (f.fingerprint) unique.set(f.fingerprint, f);

  const affected = await executeTransaction([
    {
      sql: `INSERT INTO assessment_baselines (label, mission_id, session_id, scope_id, finding_count, notes)
            VALUES ($1,$2,$3,$4,$5,$6)`,
      values: [label, context.mission_id ?? null, context.session_id ?? null,
               context.scope_id ?? null, unique.size, context.notes ?? null],
    },
    ...[...unique.values()].map(f => ({
      sql: `INSERT INTO baseline_findings
              (baseline_id, fingerprint, subject_type, subject_id, category, title, severity, risk_score)
            VALUES ((SELECT MAX(id) FROM assessment_baselines), $1, $2, $3, $4, $5, $6, $7)`,
      values: [f.fingerprint, f.subject_type ?? null, f.subject_id, f.category ?? null,
               f.title, f.severity, Math.max(0, Math.min(100, Math.round(f.risk_score)))],
    })),
  ]);
  if (!affected[0]) throw new Error('The baseline was not recorded.');
  const db = await getDb();
  const [{ id }] = await db.select<{ id: number }[]>(`SELECT id FROM assessment_baselines ORDER BY id DESC LIMIT 1`);
  return id;
}

export async function listBaselines(): Promise<{ id: number; label: string; created_at: string; finding_count: number }[]> {
  const db = await getDb();
  return db.select(`SELECT id, label, created_at, finding_count FROM assessment_baselines ORDER BY created_at DESC`);
}

/**
 * Compare the findings of the archives being exported against a baseline.
 *
 * Both sides are sets of fingerprints -- the baseline's as recorded, this
 * export's as assessed from its archives -- so the delta says what changed
 * between the two surveys, and nothing that happened in between on other
 * missions leaks into it.
 *
 * Nothing is called FIXED. An issue that is gone is NO LONGER SEEN only when
 * its subject was surveyed again by a check that would have raised it;
 * otherwise it is NOT RE-CHECKED, because an access point out of range, an
 * inspection not repeated or a port a QUICK retest never probed would
 * otherwise read as remediation.
 *
 * Nor is a host finding on a port the baseline's sweep did not probe called
 * new: it is NOT CHECKED IN THE BASELINE (`not_checked_then`). Both sides read
 * what a sweep probed from its row (`sweepCoverage`), the baseline's through the
 * session id it was recorded with.
 *
 * `sweeps` gives, per host IP, each sweep in this export that saw it. A sweep
 * whose row this computer does not hold is read from the mode its archive
 * records; a host with neither re-checks no host finding.
 *
 * The SMB and TLS checks are read from the archives (`sweepChecks`): the
 * baseline's from every archive of its sweep on this computer, this export's
 * from `checks`. A finding those checks raise is settled by a DEEP retest when
 * the sweep's own check ran on that host and port at the baseline and
 * completed at the retest: absent then, it is NO LONGER SEEN. Up to v2.1.0
 * every such finding was NOT RE-CHECKED, whatever the retest had read.
 */
export async function compareToBaseline(
  baselineId: number,
  current: {
    findings: Finding[];
    observedSubjects: Iterable<string>;
    sweeps?: Map<string, Iterable<SweepRef>>;
    /**
     * Access points whose WPS was measured in this export (`wpsMeasured`). From
     * v2.0.7 the survey reads WPS from every beacon, so a WPS finding that is gone
     * from one of these was looked for and not found.
     */
    wpsMeasuredSubjects?: Iterable<string>;
    /** What this export's LAN archives recorded about their SMB and TLS checks (`archiveChecks`). */
    checks?: ArchiveChecks | null;
  },
): Promise<RetestDelta> {
  const db = await getDb();
  const base = await db.select<{ label: string; created_at: string; finding_count: number; session_id: string | null }[]>(
    `SELECT label, created_at, finding_count, session_id FROM assessment_baselines WHERE id = $1`, [baselineId]);
  if (base.length === 0) throw new Error(`Baseline ${baselineId} not found`);

  const recorded = await db.select<DeltaFinding[]>(
    `SELECT fingerprint, subject_type, subject_id, category, title, severity, risk_score
       FROM baseline_findings WHERE baseline_id = $1`, [baselineId]);

  const byRisk = (a: DeltaFinding, b: DeltaFinding) => b.risk_score - a.risk_score;
  const delta: RetestDelta = {
    still_open: [], newly_found: [], not_checked_then: [], no_longer_seen: [], not_rechecked: [],
    baseline_label: base[0].label, baseline_at: base[0].created_at, baseline_sweep_mode: null,
    // A count with no rows behind it: recorded before the rows were kept.
    baseline_unrecorded: recorded.length === 0 && (base[0].finding_count ?? 0) > 0,
  };
  if (delta.baseline_unrecorded) return delta;

  const now = new Map<string, DeltaFinding>();
  for (const f of current.findings) if (f.fingerprint) now.set(f.fingerprint, toDelta(f));
  const then = new Map(recorded.map(r => [r.fingerprint, r]));
  const observed = new Set([...current.observedSubjects].map(s => String(s).toUpperCase()));
  const wpsMeasured = new Set([...(current.wpsMeasuredSubjects ?? [])].map(s => String(s).toUpperCase()));
  const sweepsOf = new Map<string, SweepRef[]>();
  for (const [subject, refs] of current.sweeps ?? []) {
    const key = String(subject).toUpperCase();
    sweepsOf.set(key, [...(sweepsOf.get(key) ?? []), ...refs]);
  }

  // Every sweep involved, read once: the baseline's and this export's.
  const baselineSession = base[0].session_id || null;
  const rows = await sweepRows([baselineSession, ...[...sweepsOf.values()].flat().map(r => r.sessionId)]
    .filter((id): id is string => typeof id === 'string' && id !== ''));
  /*
    The baseline's sweep, from the row its session id names. With no session (a
    wireless survey, a single host), its row gone, or nothing readable in it,
    what it probed cannot be told, and a finding it lacks is NEWLY FOUND as it
    always was.
  */
  const baselineRow = baselineSession ? rows.get(baselineSession) : undefined;
  const baselineSweep = baselineRow ? sweepCoverage(baselineRow) : null;
  delta.baseline_sweep_mode = baselineSweep && baselineRow ? baselineRow.scan_mode : null;
  /*
    This export's sweeps, from their rows too. One whose row this computer does
    not hold (deleted, or an archive imported from another computer) is read
    from the mode its archive records, through the same frozen list, so a DEEP
    sweep is not taken to have probed 3000 unless its row says so.
  */
  const coverageOf = (ref: SweepRef): SweepCoverage | null => {
    const row = ref.sessionId ? rows.get(ref.sessionId) : undefined;
    return (row ? sweepCoverage(row) : null) ?? (ref.mode ? sweepCoverage({ scan_mode: ref.mode }) : null);
  };
  const coverage = new Map([...sweepsOf].map(([subject, refs]) =>
    [subject, refs.map(coverageOf).filter((c): c is SweepCoverage => c !== null)]));

  // What the SMB and TLS checks recorded, at the baseline and now.
  const baselineChecks = baselineSession ? await sweepArchiveChecks(baselineSession) : null;
  const currentChecks = current.checks ?? null;
  /*
    A finding the DEEP sweep's own SMB or TLS check raises, on this host and
    port: the baseline's sweep ran that check there (it settled it, or raised
    the finding itself), and this export's completed it. A check that did not
    complete at the retest (a family left untested, HSTS unanswered, no SMB
    reading) settles nothing, and the finding stays NOT RE-CHECKED.
  */
  const sweepRechecked = (f: DeltaFinding): boolean => {
    if (f.category !== 'service_config' || !baselineChecks || !currentChecks) return false;
    const key = `${String(f.subject_id ?? '').trim().toUpperCase()}|${String(f.fingerprint ?? '').split('|')[3] ?? ''}`;
    return baselineChecks.sweepRan.has(key) && currentChecks.sweepSettled.has(key);
  };

  for (const [fp, f] of now) {
    if (then.has(fp)) delta.still_open.push(f);
    // Absent from the baseline because its sweep did not look there.
    else if (baselineSweep && PER_PORT.has(String(f.category ?? ''))
             && !sweepCovers(baselineSweep, f.category, f.fingerprint)) delta.not_checked_then.push(f);
    // Absent because the baseline's own record shows its check did not run.
    else if (baselineSweep && baselineChecks && uncheckedInBaseline(f, baselineChecks, currentChecks)) delta.not_checked_then.push(f);
    else delta.newly_found.push(f);
  }
  for (const [fp, f] of then) {
    if (now.has(fp)) continue;
    const subject = String(f.subject_id).toUpperCase();
    const rechecked = observed.has(subject) && (
      ALWAYS_EVALUATED.has(String(f.category ?? ''))
      || (f.category === 'wps' && wpsMeasured.has(subject))
      || (coverage.get(subject) ?? []).some(c => sweepCovers(c, f.category, f.fingerprint))
      || sweepRechecked(f));
    (rechecked ? delta.no_longer_seen : delta.not_rechecked).push(f);
  }
  delta.still_open.sort(byRisk);
  delta.newly_found.sort(byRisk);
  delta.not_checked_then.sort(byRisk);
  delta.no_longer_seen.sort(byRisk);
  delta.not_rechecked.sort(byRisk);
  return delta;
}