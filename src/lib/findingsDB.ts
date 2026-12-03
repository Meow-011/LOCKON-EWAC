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
import { getDb } from './database';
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
 * Upserts on `fingerprint` so a retest updates the existing row rather than
 * creating a duplicate — that is what lets the tool say "this is the same issue
 * we reported last time" instead of reporting everything as new every run.
 *
 * A finding that had been marked FIXED and is seen again becomes REGRESSED,
 * which is a more useful thing to hand a manager than a fresh OPEN row.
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
       ON CONFLICT(fingerprint) DO UPDATE SET
         last_seen   = datetime('now'),
         severity    = excluded.severity,
         risk_score  = excluded.risk_score,
         confidence  = excluded.confidence,
         rationale   = excluded.rationale,
         methodology = excluded.methodology,
         remediation = excluded.remediation,
         title       = excluded.title,
         mission_id  = COALESCE(excluded.mission_id, findings.mission_id),
         session_id  = COALESCE(excluded.session_id, findings.session_id),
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
  significant: number;
}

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

  const bySeverity: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  sev.forEach(r => { bySeverity[r.severity] = r.n; });
  const byConfidence: Record<Confidence, number> = { CONFIRMED: 0, LIKELY: 0, SUSPECTED: 0 };
  conf.forEach(r => { byConfidence[r.confidence] = r.n; });
  const byStatus: Record<string, number> = {};
  st.forEach(r => { byStatus[r.status] = r.n; });

  return {
    total: sev.reduce((a, r) => a + r.n, 0),
    bySeverity, byStatus, byConfidence,
    significant: bySeverity.CRITICAL + bySeverity.HIGH,
  };
}

// ── Retest / baseline comparison ────────────────────────────────────────────

export interface RetestDelta {
  fixed: FindingRow[];
  regressed: FindingRow[];
  still_open: FindingRow[];
  newly_found: FindingRow[];
  baseline_label: string | null;
  baseline_at: string | null;
}

export async function createBaseline(label: string, context: {
  mission_id?: string | null; session_id?: string | null; scope_id?: number | null; notes?: string;
} = {}): Promise<number> {
  const db = await getDb();
  // Count what this baseline is actually a baseline *of*.
  //
  // It counted every OPEN finding on the installation and then stored that
  // number against the named mission, so a baseline for a ten-finding
  // engagement could record eighty. `finding_count` is what the retest section
  // prints as the starting position, so a wrong number there misstates the
  // denominator of every percentage derived from it. Scoped the same way
  // `compareToBaseline` scopes its groups, so the two agree.
  const countScope: string[] = [];
  const countArgs: unknown[] = [];
  if (context.mission_id) {
    countScope.push(`mission_id = $${countArgs.length + 1}`);
    countArgs.push(context.mission_id);
  }
  if (context.session_id) {
    countScope.push(`session_id = $${countArgs.length + 1}`);
    countArgs.push(context.session_id);
  }
  const counted = await db.select<{ n: number }[]>(
    `SELECT COUNT(*) as n FROM findings WHERE status = 'OPEN'`
    + (countScope.length ? ` AND (${countScope.join(' OR ')})` : ''),
    countArgs
  );
  await db.execute(
    `INSERT INTO assessment_baselines (label, mission_id, session_id, scope_id, finding_count, notes)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [label, context.mission_id ?? null, context.session_id ?? null,
     context.scope_id ?? null, counted[0]?.n ?? 0, context.notes ?? null]
  );
  const [{ id }] = await db.select<{ id: number }[]>(`SELECT id FROM assessment_baselines ORDER BY id DESC LIMIT 1`);
  return id;
}

export async function listBaselines(): Promise<{ id: number; label: string; created_at: string; finding_count: number }[]> {
  const db = await getDb();
  return db.select(`SELECT id, label, created_at, finding_count FROM assessment_baselines ORDER BY created_at DESC`);
}

/**
 * Compare the current findings against a baseline.
 *
 * This is the "did the fixes work" answer, which the tool previously could not
 * give at all: the only comparison anywhere was an in-memory, IP-only new-device
 * diff whose "disappeared" half the UI discarded.
 */
export async function compareToBaseline(baselineId: number): Promise<RetestDelta> {
  const db = await getDb();
  const base = await db.select<{
    label: string; created_at: string;
    mission_id: string | null; session_id: string | null;
  }[]>(
    `SELECT label, created_at, mission_id, session_id
       FROM assessment_baselines WHERE id = $1`, [baselineId]);
  if (base.length === 0) throw new Error(`Baseline ${baselineId} not found`);
  const at = base[0].created_at;

  /*
    Scope the comparison to what the baseline was taken over.

    `assessment_baselines` records `mission_id` and `session_id` and neither was
    ever used, so every group below was a query across the whole database. A
    retest of engagement A reported engagement B's remediation as its own
    progress — and "FIXED SINCE THE BASELINE" is a number a client reads as
    work delivered.

    A baseline with neither recorded is a deliberate rig-wide baseline, and
    compares rig-wide, which is why this is built rather than mandatory.
  */
  const scope: string[] = [];
  const scopeArgs: unknown[] = [];
  if (base[0].mission_id) {
    scope.push(`mission_id = $${scopeArgs.length + 2}`);
    scopeArgs.push(base[0].mission_id);
  }
  if (base[0].session_id) {
    scope.push(`session_id = $${scopeArgs.length + 2}`);
    scopeArgs.push(base[0].session_id);
  }
  const scoped = scope.length ? ` AND (${scope.join(' OR ')})` : '';

  /*
    "Fixed since the baseline" has to mean closed *after* it.

    The predicate was `first_seen <= baseline AND status IN ('FIXED','ACCEPTED')`,
    which counts a finding that was already closed months before the baseline
    was taken. Those rows padded the green FIXED tile and the
    "FIXED SINCE THE BASELINE (n)" heading with work that predates the retest
    entirely. `resolved_at` is set by `setFindingStatus` when a finding is
    closed, so it is the field that answers the question the heading asks.
  */
  const fixed = await db.select<FindingRow[]>(
    `SELECT * FROM findings
      WHERE first_seen <= $1
        AND status IN ('FIXED','ACCEPTED')
        AND resolved_at IS NOT NULL
        AND resolved_at > $1${scoped}
      ORDER BY risk_score DESC`, [at, ...scopeArgs]);

  /*
    A regression belongs to this retest only if it was observed after the
    baseline.

    This had no baseline predicate at all — `WHERE status = 'REGRESSED'` — so
    every regression ever recorded on this installation was attributed to
    whichever retest happened to be running. `markAsRegressed` does not stamp a
    time of its own, but it only fires when a closed finding is seen again, and
    that sighting updates `last_seen`. So `last_seen > baseline` is what
    distinguishes "came back during this retest" from "came back last year".
  */
  const regressed = await db.select<FindingRow[]>(
    `SELECT * FROM findings
      WHERE status = 'REGRESSED'
        AND last_seen > $1${scoped}
      ORDER BY risk_score DESC`, [at, ...scopeArgs]);

  const stillOpen = await db.select<FindingRow[]>(
    `SELECT * FROM findings
      WHERE first_seen <= $1 AND status = 'OPEN'${scoped}
      ORDER BY risk_score DESC`, [at, ...scopeArgs]);

  const newlyFound = await db.select<FindingRow[]>(
    `SELECT * FROM findings
      WHERE first_seen > $1 AND status = 'OPEN'${scoped}
      ORDER BY risk_score DESC`, [at, ...scopeArgs]);

  return {
    fixed, regressed, still_open: stillOpen, newly_found: newlyFound,
    baseline_label: base[0].label, baseline_at: at,
  };
}
