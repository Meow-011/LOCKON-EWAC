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
  /** In this export, not in the baseline. */
  newly_found: DeltaFinding[];
  /**
   * In the baseline; its subject was surveyed again by a check that would have
   * raised it (encryption and rogue scoring on an access point; a port the
   * retest sweep's mode probes, on a host), and the issue was not observed.
   * The closest this tool comes to "fixed" without someone marking it so.
   */
  no_longer_seen: DeltaFinding[];
  /**
   * In the baseline, not in this export, and nothing here re-checked it: the
   * subject was not surveyed, the check that raised it (a WPS reading from the
   * beacon, an inspection, the default-login test) was not run this time, or
   * the retest sweep's mode does not probe that port or is not recorded.
   */
  not_rechecked: DeltaFinding[];
  baseline_label: string | null;
  baseline_at: string | null;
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
 * probed.
 */
const ALWAYS_EVALUATED = new Set(['encryption', 'rogue_ap']);

/*
  What a LAN sweep probes, by mode. Mirrors the engine, which owns it:
  `TARGET_PORTS` in engine/scanner/lan_probe.py for every mode, the DEEP
  additions and the UDP list in `scan_host` (engine/scanner/lan.py), and
  `OS_INFERRED_CVES` in engine/scanner/cve_db.py. tests/database.test.mjs reads
  those files and fails if this copy drifts.

  A QUICK or STEALTH sweep never probes Redis or UDP and never reads the SMB
  version the OS-inferred advisories need, so a baseline DEEP finding there is
  absent from a QUICK retest because nobody looked, not because it is gone.
*/
export const SWEEP_TCP_PORTS: readonly number[] = [21, 22, 23, 80, 139, 443, 445, 3389, 8080];
export const DEEP_TCP_PORTS: readonly number[] = [
  25, 53, 88, 110, 135, 143, 389, 636, 1433, 1521, 2049, 3000, 3306, 5000, 5432, 5900,
  5985, 5986, 6379, 6443, 8000, 8443, 8888, 9090, 9200, 9443, 11211, 27017,
];
export const DEEP_UDP_PORTS: readonly number[] = [53, 123, 137, 161, 500, 1900, 5353];
export const OS_INFERRED_CVE_IDS: readonly string[] = ['CVE-2017-0144', 'CVE-2019-0708'];

/**
 * Whether a sweep in `mode` would have raised this host finding again.
 *
 * Read from the fingerprint, which names the port (`…|exposed_service|6379`,
 * `…|exposed_service|udp/1900`, `…|service_cve|80`, `…|service_cve|445:inferred`,
 * and before rule set 7 one per CVE, `…|service_cve|445:CVE-2017-0144`). Anything
 * it cannot place, and any mode it does not know, is "no": the caller then
 * reports NOT RE-CHECKED, which claims nothing.
 */
export function sweepRechecks(mode: string, category: string | null, fingerprint: string): boolean {
  const m = String(mode ?? '').toUpperCase();
  if (m !== 'QUICK' && m !== 'STEALTH' && m !== 'DEEP') return false;
  const deep = m === 'DEEP';
  const key = String(fingerprint ?? '').split('|')[3] ?? '';
  const tcpProbed = (port: number) =>
    SWEEP_TCP_PORTS.includes(port) || (deep && DEEP_TCP_PORTS.includes(port));

  if (category === 'exposed_service') {
    const udp = /^udp\/(\d+)$/i.exec(key);
    if (udp) return deep && DEEP_UDP_PORTS.includes(Number(udp[1]));
    return /^\d+$/.test(key) && tcpProbed(Number(key));
  }
  if (category === 'service_cve') {
    const cve = /^(\d+)(?::(.+))?$/.exec(key);
    if (!cve) return false;
    // Inferred from the Windows version the SMB service reports, which only a
    // DEEP sweep reads; a banner match needs only the port to have been probed.
    const kind = (cve[2] ?? '').toUpperCase();
    if ((kind === 'INFERRED' || OS_INFERRED_CVE_IDS.includes(kind)) && !deep) return false;
    return tcpProbed(Number(cve[1]));
  }
  return false;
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
 * `sweepModes` gives, per host IP, the mode of each sweep in this export that
 * saw it. A host with no recorded mode re-checks no host finding.
 */
export async function compareToBaseline(
  baselineId: number,
  current: {
    findings: Finding[];
    observedSubjects: Iterable<string>;
    sweepModes?: Map<string, Iterable<string>>;
    /**
     * Access points whose WPS was measured in this export (`wpsMeasured`). From
     * v2.0.7 the survey reads WPS from every beacon, so a WPS finding that is gone
     * from one of these was looked for and not found.
     */
    wpsMeasuredSubjects?: Iterable<string>;
  },
): Promise<RetestDelta> {
  const db = await getDb();
  const base = await db.select<{ label: string; created_at: string; finding_count: number }[]>(
    `SELECT label, created_at, finding_count FROM assessment_baselines WHERE id = $1`, [baselineId]);
  if (base.length === 0) throw new Error(`Baseline ${baselineId} not found`);

  const recorded = await db.select<DeltaFinding[]>(
    `SELECT fingerprint, subject_type, subject_id, category, title, severity, risk_score
       FROM baseline_findings WHERE baseline_id = $1`, [baselineId]);

  const byRisk = (a: DeltaFinding, b: DeltaFinding) => b.risk_score - a.risk_score;
  const delta: RetestDelta = {
    still_open: [], newly_found: [], no_longer_seen: [], not_rechecked: [],
    baseline_label: base[0].label, baseline_at: base[0].created_at,
    // A count with no rows behind it: recorded before the rows were kept.
    baseline_unrecorded: recorded.length === 0 && (base[0].finding_count ?? 0) > 0,
  };
  if (delta.baseline_unrecorded) return delta;

  const now = new Map<string, DeltaFinding>();
  for (const f of current.findings) if (f.fingerprint) now.set(f.fingerprint, toDelta(f));
  const then = new Map(recorded.map(r => [r.fingerprint, r]));
  const observed = new Set([...current.observedSubjects].map(s => String(s).toUpperCase()));
  const wpsMeasured = new Set([...(current.wpsMeasuredSubjects ?? [])].map(s => String(s).toUpperCase()));
  const modes = new Map<string, string[]>();
  for (const [subject, ms] of current.sweepModes ?? []) {
    modes.set(String(subject).toUpperCase(), [...ms]);
  }

  for (const [fp, f] of now) {
    (then.has(fp) ? delta.still_open : delta.newly_found).push(f);
  }
  for (const [fp, f] of then) {
    if (now.has(fp)) continue;
    const subject = String(f.subject_id).toUpperCase();
    const rechecked = observed.has(subject) && (
      ALWAYS_EVALUATED.has(String(f.category ?? ''))
      || (f.category === 'wps' && wpsMeasured.has(subject))
      || (modes.get(subject) ?? []).some(m => sweepRechecks(m, f.category, f.fingerprint)));
    (rechecked ? delta.no_longer_seen : delta.not_rechecked).push(f);
  }
  delta.still_open.sort(byRisk);
  delta.newly_found.sort(byRisk);
  delta.no_longer_seen.sort(byRisk);
  delta.not_rechecked.sort(byRisk);
  return delta;
}