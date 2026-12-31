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
import { SUPERSEDES_EXPOSED_PORT, type Finding, type Severity, type Confidence } from './riskEngine';
import { portsProbedBy } from './sweepCompare';
import {
  archiveChecks, emptyChecks, packChecks, sweepStopped, unpackChecks, type ArchiveChecks, type CveDataRead, type StoppedSweep,
} from './sweepChecks';
import {
  apReads, apUnreadThen, cveEvidenceRead, cveGoneWithPort, cveKeyOf, cveUnreadThen, encryptionRead, packGaps, rogueBases,
  rogueComparisonRepeated, sameCveIssue, surveyGaps, unpackGaps, unpackRogueBases, wifiOutagesOf,
  OS_INFERRED_CVE_IDS, OS_INFERRED_PORTS, type ApRead, type RogueBasis, type WifiOutages,
} from './retestEvidence';

export { OS_INFERRED_CVE_IDS, OS_INFERRED_PORTS };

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

/**
 * The archive a baseline was recorded from, kept with it from v2.1.4.
 *
 * A baseline named only the sweep (session id) or survey (mission id) of its
 * archive, so one recorded from EXPORT NODE REPORT, or from a sweep archive
 * with no session id, named nothing: the retest could neither date it nor read
 * its checks, and said the archive was not on this computer when it was (the
 * review of v2.1.3). And of a sweep saved twice, before and after INSPECT, the
 * retest read both archives as the baseline's, whichever it was recorded from.
 */
export interface BaselineSource {
  /** What the archive holds: a LAN sweep, one host (EXPORT NODE REPORT), or a Wi-Fi survey. */
  kind: 'sweep' | 'host' | 'survey';
  /** Its id in `intel_reports`. */
  archive_id: string;
  /** When it was saved, epoch ms; null when the archive records no time. */
  saved_at: number | null;
}

const SOURCE_KINDS: readonly BaselineSource['kind'][] = ['sweep', 'host', 'survey'];

/*
  Where a baseline keeps its source: `assessment_baselines.notes`, a free-text
  column since migration 009 that nothing wrote or read, so no migration. As a
  small versioned JSON object, `{"v": 1, "source": {...}}`, so a later version
  can add to it, and anything else in the column reads as no source.

  From v2.1.5 `kept` beside it holds what a retest reads from that archive
  (`BaselineEvidence`), with a version of its own: v2.1.4 still reads the
  source of a baseline recorded now, and a `kept` this version does not know is
  read as none, as for an older baseline.
*/
const KEPT_VERSION = 1;

function baselineNotes(source: BaselineSource | null | undefined, archive: unknown, findings: Iterable<Finding>): string | null {
  if (!source || typeof source.archive_id !== 'string' || !source.archive_id || !SOURCE_KINDS.includes(source.kind)) return null;
  const at = Number(source.saved_at);
  return JSON.stringify({
    v: 1,
    source: { kind: source.kind, archive_id: source.archive_id, saved_at: Number.isFinite(at) && at > 0 ? at : null },
    ...keptEvidence(source.kind, archive, findings),
  });
}

/** What a retest reads from the baseline's side, beside its findings. */
interface BaselineEvidence {
  checks: ArchiveChecks | null;
  stopped: StoppedSweep | null;
  /** Per rogue access point, what it was compared with; null when that cannot be told. */
  rogue: Map<string, RogueBasis> | null;
  /** What a survey left unread of the access points it heard (`surveyGaps`); null when that cannot be told. */
  unread: ReturnType<typeof unpackGaps>;
  /** The Wi-Fi outages the survey's coverage records. */
  outages: WifiOutages | null;
}

const NO_EVIDENCE: BaselineEvidence = { checks: null, stopped: null, rogue: null, unread: null, outages: null };

/** `kept`, for a baseline recorded from an archive with this data; nothing when the data cannot be read. */
function keptEvidence(kind: BaselineSource['kind'], archive: unknown, findings: Iterable<Finding>): { kept?: Record<string, unknown> } {
  if (!archive || typeof archive !== 'object' || Array.isArray(archive)) return {};
  if (kind === 'survey') {
    const aps = apReads(archive);
    const outages = wifiOutagesOf(archive);
    return { kept: {
      v: KEPT_VERSION, rogue: Object.fromEntries(rogueBases(aps)), unread: packGaps(surveyGaps(aps)), ...(outages ? { outages } : {}),
    } };
  }
  const subjects = new Set([...findings].map(f => hostAddress(f.subject_id)));
  const stopped = sweepStopped(archive);
  return { kept: { v: KEPT_VERSION, checks: packChecks(archiveChecks(archive), subjects), ...(stopped ? { stopped } : {}) } };
}

/** What a baseline's `notes` kept of its archive, or null: recorded before v2.1.5, by a later version, or not readable. */
function evidenceFromNotes(notes: unknown): BaselineEvidence | null {
  let parsed: any;
  try { parsed = typeof notes === 'string' ? JSON.parse(notes) : null; } catch { return null; }
  const kept = parsed && typeof parsed === 'object' && parsed.v === 1 ? parsed.kept : null;
  if (!kept || typeof kept !== 'object' || kept.v !== KEPT_VERSION) return null;
  const checks = unpackChecks(kept.checks);
  const rogue = unpackRogueBases(kept.rogue);
  if (!checks && !rogue) return null;
  const count = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null);
  const stopped = checks && kept.stopped && typeof kept.stopped === 'object'
    ? { reached: count(kept.stopped.reached), planned: count(kept.stopped.planned) } : null;
  const o = rogue && kept.outages && typeof kept.outages === 'object' ? kept.outages : {};
  const known = count(o.count) && count(o.seconds) ? { count: o.count, seconds: o.seconds } : { count: 0, seconds: 0 };
  const unsure = count(o.unsure) ? { unsure: o.unsure } : null;
  const outages = known.count || unsure ? { ...known, ...unsure } : null;
  return { checks, stopped, rogue, unread: rogue ? unpackGaps(kept.unread) : null, outages };
}

/** The source a baseline's `notes` keeps (`baselineNotes`), or null for anything else. */
function sourceFromNotes(notes: unknown): BaselineSource | null {
  if (typeof notes !== 'string' || !notes.trim().startsWith('{')) return null;
  let parsed: any;
  try { parsed = JSON.parse(notes); } catch { return null; }
  const s = parsed && typeof parsed === 'object' && parsed.v === 1 ? parsed.source : null;
  if (!s || typeof s !== 'object' || !SOURCE_KINDS.includes(s.kind) || typeof s.archive_id !== 'string' || !s.archive_id) return null;
  const at = typeof s.saved_at === 'number' ? s.saved_at : NaN;
  return { kind: s.kind, archive_id: s.archive_id, saved_at: Number.isFinite(at) && at > 0 ? at : null };
}

export interface RetestDelta {
  /**
   * In the baseline and in this export, listed as this export holds it. A
   * port-only Telnet, Redis or MySQL finding and the service check's finding
   * that proved the problem on the same host and port are one issue
   * (`exposureOf`), so the pair is here whichever visit ran the check.
   */
  still_open: DeltaFinding[];
  /** In this export, not in the baseline, and not in `not_checked_then`. */
  newly_found: DeltaFinding[];
  /**
   * In this export, not in the baseline, and the baseline's sweep did not look
   * for it: a host finding on a port that sweep is not known to have probed
   * (an exposed service, a CVE match, or a service check's finding, which a
   * check can only have examined where the sweep found the port open), or an
   * advisory inferred from the Windows version, which only a DEEP sweep reads,
   * against one that was not DEEP. Also, from the baseline's own archive, an
   * SMB signing or SMBv1 finding on a host it lists with 445 open but recorded
   * neither reading for, a TLS finding on a host and port it lists open but
   * holds no TLS record for (QUICK and STEALTH inspect no TLS, DEEP only a
   * host's first HTTPS port), a weak cipher accepted only in families the
   * baseline's TLS check marked not tested, a finding of a check the operator
   * runs by hand (INSPECT, WEB EXPOSURE, the SMB drawer's share check) on a
   * host and port it lists open but holds no record of that check for there
   * (v2.1.4), and any finding on a host a sweep scope of it names as not
   * probed (v2.1.4). Absent from the baseline because nobody looked, so it is
   * not called new. When the baseline's sweep cannot be told
   * (`baseline_sweep_mode` null) those findings stay in `newly_found`, as they
   * always were.
   *
   * From v2.1.5 also, whether or not its sweep can be told, where what the
   * baseline read shows that
   *
   *   - it lists a CVE's port open but read no other version of the product
   *     there, or no Windows version for an advisory inferred from it, or its
   *     CVE data does not cover this export's (`cveUnreadThen`);
   *   - it left the host out of what it kept, to bound its size;
   *   - its survey heard the access point but did not read what the finding
   *     rests on: its security, its WPS, or for a rogue verdict the network it
   *     copies (`apUnreadThen`).
   */
  not_checked_then: DeltaFinding[];
  /**
   * In the baseline; its subject was surveyed again by a check that would have
   * raised it, which read what it rests on, and the issue was not observed. The
   * closest this tool comes to "fixed" without someone marking it so. That is,
   *
   *   - an access point's security, where its mode was read (and its ciphers
   *     and key management, for a finding that rests on them); a rogue access
   *     point, heard and scored together with the network it was compared with;
   *     WPS, read from the beacon;
   *   - an exposed port a retest sweep is known to have probed;
   *   - a CVE match, where the product was read again with another version
   *     against CVE data no older than the baseline's, or for one inferred from
   *     the Windows version, where the sweep read that version;
   *   - an SMB or TLS check the DEEP sweep itself ran there at the baseline and
   *     completed at the retest;
   *   - any finding on a port a retest sweep that saw the host probed and found
   *     closed: the service it was about is not there.
   *
   * Never a host finding at an address that answered with another MAC address
   * (v2.1.4): that is `not_rechecked`.
   */
  no_longer_seen: DeltaFinding[];
  /**
   * In the baseline, not in this export, and nothing here shows it is gone:
   * the subject was not surveyed, the check that raised it (a WPS reading from
   * the beacon, the default-login test) was not run this time or did not
   * complete, no retest sweep is known to have probed that port, or the retest
   * did not read what the finding rests on (`retestEvidence`).
   *
   * A finding of a check run by hand (INSPECT, WEB EXPOSURE, the SMB drawer)
   * is here while its port is open even when that check ran again and found
   * nothing. Its record does not say whether a service passed or never
   * answered: every check in vuln_engine.py returns None for both.
   *
   * Also every host finding at an address where the baseline and this export
   * each record a MAC address and none is the same: hosts are matched by
   * address, and another device may hold it now (DHCP).
   */
  not_rechecked: DeltaFinding[];
  baseline_label: string | null;
  /** When the baseline was recorded: its row's `created_at`, SQLite UTC. */
  baseline_at: string | null;
  /**
   * When the baseline's data was gathered, which can be weeks before it was
   * recorded (`baseline_at`): the time the row of the sweep it names records it
   * ended (`completed_at`, written at the end and at HALT; SQLite UTC), or else
   * when the archive it was recorded from was saved, as the baseline keeps it
   * (v2.1.4), or for an older baseline when the earliest archive on this
   * computer holding its sweep, or for a survey its mission, was saved (epoch
   * ms). Null when none of them can be told.
   */
  baseline_gathered_at: string | number | null;
  /** What `baseline_gathered_at` is: the sweep's end, or an archive's save. */
  baseline_gathered_from: 'sweep' | 'archive' | null;
  /**
   * The archive the baseline was recorded from, as the baseline keeps it
   * (v2.1.4 on): its id, when it was saved and what it holds. Null for a
   * baseline recorded before v2.1.4, which names only its sweep or survey.
   */
  baseline_source: BaselineSource | null;
  /**
   * What the baseline was recorded from: a LAN sweep, one host (EXPORT NODE
   * REPORT) or a Wi-Fi survey. Its source's kind where it keeps one; for an
   * older baseline `sweep` when it names a sweep and `survey` when it names a
   * mission, and null when it names neither (one recorded from a host report,
   * or from a sweep archive with no session id).
   */
  baseline_kind: BaselineSource['kind'] | null;
  /**
   * The baseline's sweep was stopped before it finished, as its archive
   * records (`sweepStopped`): the addresses it had probed, of those it
   * planned, each null where not recorded. Null when its archive does not say
   * so, or this computer holds no archive of it.
   */
  baseline_stopped: StoppedSweep | null;
  /**
   * The Wi-Fi outages the baseline's survey recorded: an access point passed in
   * one was not heard, so its findings here are not known to be new. Null for
   * none, for a LAN baseline, and for a survey from before they were logged.
   */
  baseline_wifi_outages: WifiOutages | null;
  /**
   * The CVE data the baseline's LAN archive and this export's were matched
   * against, one entry an archive (its date or size null where not recorded).
   * Empty for a side with no LAN archive, or one whose record cannot be read.
   */
  baseline_cve_data: CveDataRead[];
  retest_cve_data: CveDataRead[];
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

/** The TCP port a `service_config` finding names (`…|service_config|445:smb_signing`), or null. */
function portOf(f: DeltaFinding): number | null {
  const m = /^(\d+):/.exec(String(f.fingerprint ?? '').split('|')[3] ?? '');
  return m ? Number(m[1]) : null;
}

/**
 * Whether the baseline's sweep looked where a new host finding is, as far as
 * its probes decide: the port of an exposed service or a CVE match as
 * `sweepCovers` reads it, and the port of a service check's finding (SMB, TLS,
 * a web file, Redis ...), which a check can only have examined where the sweep
 * had found the port open. True for anything its probes do not decide.
 *
 * A service check's finding used to be NEWLY FOUND whatever the baseline's
 * sweep had probed: an unauthenticated Redis, or a self-signed certificate on
 * 8443, after a QUICK baseline that never probed either port.
 */
function lookedThen(sweep: SweepCoverage, f: DeltaFinding): boolean {
  const category = String(f.category ?? '');
  if (PER_PORT.has(category)) return sweepCovers(sweep, category, f.fingerprint);
  const port = category === 'service_config' ? portOf(f) : null;
  return port === null || sweep.tcp.has(port);
}

/** The ports a service check's finding can stand in for (`SUPERSEDES_EXPOSED_PORT`). */
const DEMONSTRABLE_PORTS = new Set(Object.values(SUPERSEDES_EXPOSED_PORT));

/**
 * The port-only exposure a host finding is, or stands in for, as that
 * finding's fingerprint (`HOST|<ip>|exposed_service|<port>`); null for any
 * other finding.
 *
 * When a service check proves the problem on a port (Telnet in cleartext,
 * Redis without a password, MySQL reachable), `dedupeFindings` drops the
 * port-only finding and keeps the check's, whose fingerprint differs. The check
 * runs only on the hosts the operator inspects, so a baseline and a retest
 * often inspected different hosts, and an exposure nothing had changed read
 * as NO LONGER SEEN beside a NEWLY FOUND (the review of v2.1.2). Both findings
 * give the exposure's fingerprint here, read through `dedupeFindings`' own map,
 * so the pair compares as one issue.
 */
function exposureOf(f: DeltaFinding): string | null {
  const [type = '', id = '', , key = ''] = String(f.fingerprint ?? '').split('|');
  let port = '';
  if (f.category === 'exposed_service') port = key;
  else if (f.category === 'service_config') {
    const [p = '', code = ''] = key.split(':');
    if (code && SUPERSEDES_EXPOSED_PORT[code] === Number(p)) port = p;
  }
  return /^\d+$/.test(port) && DEMONSTRABLE_PORTS.has(Number(port)) ? `${type}|${id}|exposed_service|${port}` : null;
}

/**
 * One sweep in an export that saw a host: its session id on this computer, and
 * the mode its archive records. Either may be missing.
 */
export interface SweepRef {
  sessionId?: string | null;
  mode?: string | null;
  /**
   * What that sweep's own archive recorded (v2.1.5). Without it the export's
   * pooled `checks` answer for it, and an export of several archives could
   * settle a finding with a reading from another device's archive.
   */
  checks?: ArchiveChecks | null;
}

/** An archive's stored data as an object, or null when it cannot be read. */
function parsedRaw(rawData: unknown): Record<string, any> | null {
  try {
    const raw = typeof rawData === 'string' ? JSON.parse(rawData) : null;
    return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : null;
  } catch {
    return null;
  }
}

/**
 * What the baseline's archive recorded: the checks it ran, whether its sweep
 * was stopped, and what each rogue access point was compared with. Read from
 *
 *   1. what the baseline kept of the archive it was recorded from (v2.1.5),
 *      whether or not this computer still holds that archive, so deleting it
 *      changes no retest. The archive was read first, and a baseline too large
 *      to keep whole was then compared differently once it was deleted (the
 *      review of the v2.1.5 candidate);
 *   2. else that archive, where the baseline names one (v2.1.4);
 *   3. else, for an older baseline, every archive on this computer whose data
 *      names its sweep or its survey (SAVE can write one more than once), read
 *      as text and matched after parsing.
 *
 * An archive whose data cannot be read establishes nothing and fails nothing.
 * Read from its one archive, a sweep saved before INSPECT and again after is
 * the archive the baseline holds the findings of, not both.
 */
async function baselineEvidence(source: BaselineSource | null, notes: unknown, sessionId: string | null, missionId: string | null)
  : Promise<BaselineEvidence> {
  const kept = evidenceFromNotes(notes);
  if (kept) return kept;
  const db = await getDb();
  if (source) {
    const [row] = await db.select<{ type: string; raw_data: unknown }[]>(
      `SELECT type, raw_data FROM intel_reports WHERE id = $1`, [source.archive_id]);
    const raw = row && (row.type === 'INTRUSION') === (source.kind !== 'survey') ? parsedRaw(row.raw_data) : null;
    if (raw) return evidenceOf([raw], source.kind === 'survey');
  }

  const survey = source ? source.kind === 'survey' : !sessionId;
  const id = survey ? missionId : sessionId;
  if (!id) return NO_EVIDENCE;
  const rows = await db.select<{ raw_data: unknown }[]>(
    `SELECT raw_data FROM intel_reports WHERE type ${survey ? '<>' : '='} 'INTRUSION' AND instr(raw_data, $1) > 0 ORDER BY timestamp`, [id]);
  const raws = rows.map(r => parsedRaw(r.raw_data)).filter((raw): raw is Record<string, any> => raw !== null
    && (survey ? raw.missionId ?? raw.mission_id ?? raw.mission?.id : raw.sessionId ?? raw.session_id) === id);
  return raws.length ? evidenceOf(raws, survey) : NO_EVIDENCE;
}

function evidenceOf(raws: Record<string, any>[], survey: boolean): BaselineEvidence {
  if (survey) {
    // Of a survey archived twice, the first that marked an access point says what it was compared with,
    // and the last, which holds all the survey heard, what was left unread.
    return {
      ...NO_EVIDENCE,
      rogue: new Map(raws.map(raw => [...rogueBases(apReads(raw))]).reverse().flat()),
      unread: { gaps: surveyGaps(apReads(raws[raws.length - 1])), more: false },
      outages: wifiOutagesOf(raws[raws.length - 1]),
    };
  }
  return {
    ...NO_EVIDENCE,
    checks: raws.reduce<ArchiveChecks>((into, raw) => archiveChecks(raw, into), emptyChecks()),
    stopped: raws.map(sweepStopped).find(s => s !== null) ?? null,
  };
}

/** The address a host finding is about: its subject, without the `:port` a web path's subject can carry. */
function hostAddress(subject: unknown): string {
  const s = String(subject ?? '').trim().toUpperCase();
  return /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/.exec(s)?.[1] ?? s;
}

/** Whether a finding is about a host (`HOST|<ip>|...`), read from its fingerprint as the rest of the delta is. */
function isHostFinding(f: DeltaFinding): boolean {
  return String(f.fingerprint ?? '').split('|')[0] === 'HOST';
}

/*
  The codes of the checks the operator runs by hand, by what has to have run
  for a finding with that code to have been raised (riskEngine's SERVICE_RULES,
  as engine/scanner/vuln_engine.py, web_exposure.py and smb_enum.py send them).
  INSPECT's `smb_signing` is read as the SMB signing finding it shares a
  fingerprint with, below.
*/
/** INSPECT (the vulnerability scan), on the finding's own port. */
const INSPECT_CODES = new Set([
  'ftp_anonymous', 'ssh_protocol_v1', 'ssh_openssh_outdated', 'ssh_openssh_aging', 'ssh_dropbear',
  'redis_no_auth', 'mysql_exposed', 'telnet_cleartext',
  'http_server_version', 'http_powered_by', 'http_missing_frame_options',
]);
/** The web exposure check, run from the drawer (WEB EXPOSURE) or by INSPECT on a web port. */
const WEB_EXPOSURE_CODES = new Set([
  'web_exposure_critical', 'web_exposure_high', 'web_exposure_medium', 'web_exposure_low',
  'web_debug_console', 'web_debug_console_open',
  'web_cleartext_login', 'web_cleartext_basic_auth', 'web_http_no_https_redirect',
]);
/** The SMB drawer's null-session share check. */
const SHARE_CODES = new Set(['smb_null_session_ipc', 'smb_null_session_admin_share', 'smb_null_session_share']);

/**
 * Whether the baseline's own archive shows it did not run the check behind
 * this new finding, where the finding could have been there all along.
 *
 * Three cases, each only on that evidence:
 *
 *   - SMB signing and SMBv1, which a DEEP sweep reads from v2.1.0: the
 *     baseline lists the host with TCP 445 open and none of its records (the
 *     sweep's `smb`, or the drawer's SMB check) read that field.
 *   - A TLS finding, on a host and port the baseline lists open but holds no
 *     TLS record for, the sweep's or the drawer's: QUICK and STEALTH inspect
 *     no TLS, and DEEP inspects a host's first HTTPS port only. Every one was
 *     NEWLY FOUND after a QUICK or STEALTH baseline (the review of v2.1.2). A
 *     port the baseline did not list open was closed then or not probed, which
 *     `lookedThen` has already settled: the service is what is new, and so is
 *     what it serves.
 *   - A weak cipher, when every weak suite the retest saw on that port belongs
 *     to a family the baseline's TLS check marked not tested and none of its
 *     records settled: RC4, 3DES, DES and EXPORT on every host up to v2.0.18.
 *     A weak suite seen only as the negotiated one has no family, and could
 *     have been seen then; that keeps the finding NEWLY FOUND.
 *   - From v2.1.4, a finding of a check the operator runs by hand, on a host
 *     and port the baseline lists open, where its archive holds no record of
 *     that check there: INSPECT on that port (`ports_examined`), the web
 *     exposure check anywhere on the host (a run follows a redirect to HTTPS
 *     on the same address, wherever it leads), or the SMB drawer's share check
 *     answered on that port. The review of v2.1.3 found anonymous FTP, a
 *     readable `/.git/config` and an open share NEWLY FOUND on a host nothing
 *     had changed on, because only the retest had run the check. A record from
 *     before INSPECT listed the ports it examined is read as having looked at
 *     every port, and a check that ran in part as having looked.
 */
function uncheckedInBaseline(f: DeltaFinding, baseline: ArchiveChecks, current: ArchiveChecks | null): boolean {
  if (f.category !== 'service_config') return false;
  const host = String(f.subject_id ?? '').trim().toUpperCase();
  const key = String(f.fingerprint ?? '').split('|')[3] ?? '';
  if (key === '445:smb_signing' || key === '445:smb_v1_enabled') {
    return baseline.smbOpen.has(host) && !baseline.settled.has(`${host}|${key}`);
  }
  const byHand = /^(\d+):([a-z0-9_]+)(?::.*)?$/.exec(key);
  if (byHand && (INSPECT_CODES.has(byHand[2]) || WEB_EXPOSURE_CODES.has(byHand[2]) || SHARE_CODES.has(byHand[2]))) {
    const port = Number(byHand[1]);
    const code = byHand[2];
    // Closed or not probed then: the service is what is new, and so is what it serves.
    if (!baseline.tcpOpen.has(`${host}|${port}`)) return false;
    const inspected = baseline.inspected.get(host);
    if (INSPECT_CODES.has(code)) return !(inspected === 'all' || inspected?.has(port));
    if (WEB_EXPOSURE_CODES.has(code)) return !baseline.webChecked.has(host);
    return !baseline.sharesRead.has(`${host}|${port}`);
  }
  const tls = /^(\d+):(tls_\w+)$/.exec(key);
  if (!tls) return false;
  const service = `${host}|${tls[1]}`;
  const then = baseline.families.get(service);
  if (!then) return baseline.tcpOpen.has(service);
  if (tls[2] !== 'tls_weak_cipher' || !current) return false;
  const seen = current.weak.get(service) ?? [];
  return seen.length > 0
    && seen.every(family => family !== null && then.untested.has(family) && !then.settled.has(family));
}

/**
 * Whether a host finding is on a host the baseline's sweep names as not
 * probed (`failedHosts`: its probe failed) and holds no host record of: the
 * baseline knows nothing about it, so nothing found there is new to it.
 *
 * The other addresses a stopped sweep never reached are only counted, so a
 * finding on one of them stays NEWLY FOUND, and the section says the sweep was
 * stopped (the review of v2.1.3).
 */
function unprobedInBaseline(f: DeltaFinding, baseline: ArchiveChecks): boolean {
  if (!isHostFinding(f)) return false;
  const host = hostAddress(f.subject_id);
  return baseline.unprobed.has(host) && !baseline.hosts.has(host);
}

/**
 * Whether the baseline kept no record of a finding's host because its sweep was
 * too large to keep whole. Whether it saw the host, or what it read there,
 * cannot be told, so nothing found there is called new.
 */
function leftOutOfBaseline(f: DeltaFinding, baseline: ArchiveChecks): boolean {
  return baseline.truncated && isHostFinding(f) && !baseline.hosts.has(hostAddress(f.subject_id));
}

interface SweepRow { scan_mode: string; probed_ports: string | null; completed_at: string | null }

/** The rows of these sweeps this computer holds, by session id. */
async function sweepRows(ids: Iterable<string>): Promise<Map<string, SweepRow>> {
  const db = await getDb();
  const rows = new Map<string, SweepRow>();
  for (const id of new Set(ids)) {
    const [row] = await db.select<SweepRow[]>(
      `SELECT scan_mode, probed_ports, completed_at FROM scan_sessions WHERE id = $1`, [id]);
    if (row) rows.set(id, row);
  }
  return rows;
}

/**
 * When the earliest archive on this computer holding the baseline's sweep (by
 * its session id) or, for a baseline that names no sweep, its survey (by its
 * mission id) was saved, in epoch ms; null when none does. Matched after
 * parsing, as `sweepArchiveChecks` matches, so an archive whose text merely
 * contains the id is not taken for it, and one that cannot be read is skipped.
 */
async function baselineArchivedAt(sessionId: string | null, missionId: string | null): Promise<number | null> {
  const id = sessionId ?? missionId;
  if (!id) return null;
  const db = await getDb();
  const rows = await db.select<{ timestamp: unknown; raw_data: unknown }[]>(
    `SELECT timestamp, raw_data FROM intel_reports WHERE instr(raw_data, $1) > 0`, [id]);
  let earliest: number | null = null;
  for (const { timestamp, raw_data } of rows) {
    let raw: any;
    try { raw = typeof raw_data === 'string' ? JSON.parse(raw_data) : null; } catch { continue; }
    if (!raw || typeof raw !== 'object') continue;
    const holds = sessionId
      ? (raw.sessionId ?? raw.session_id) === sessionId
      : (raw.missionId ?? raw.mission_id ?? raw.mission?.id) === missionId;
    const at = Number(timestamp);
    if (holds && Number.isFinite(at) && at > 0 && (earliest === null || at < earliest)) earliest = at;
  }
  return earliest;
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
 *
 * From v2.1.4 it also keeps the archive it was recorded from (`source`, in
 * `notes`), so a retest dates it and reads its checks from that archive. From
 * v2.1.5 it keeps what a retest reads there (`archive`, the archive's stored
 * data), so the comparison is the same once that archive is deleted: a MAC
 * address or a CVE version that nobody could look up any more had turned NOT
 * RE-CHECKED into NO LONGER SEEN.
 */
export async function createBaseline(label: string, context: {
  mission_id?: string | null; session_id?: string | null; scope_id?: number | null;
  source?: BaselineSource | null;
  archive?: unknown;
  findings: Finding[];
}): Promise<number> {
  const unique = new Map<string, Finding>();
  for (const f of context.findings) if (f.fingerprint) unique.set(f.fingerprint, f);

  const affected = await executeTransaction([
    {
      sql: `INSERT INTO assessment_baselines (label, mission_id, session_id, scope_id, finding_count, notes)
            VALUES ($1,$2,$3,$4,$5,$6)`,
      values: [label, context.mission_id ?? null, context.session_id ?? null,
               context.scope_id ?? null, unique.size, baselineNotes(context.source, context.archive, unique.values())],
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
 * new: it is NOT CHECKED IN THE BASELINE (`not_checked_then`), a service
 * check's finding included from v2.1.3 (`lookedThen`). Both sides read what a
 * sweep probed from its row (`sweepCoverage`), the baseline's through the
 * session id it was recorded with.
 *
 * `sweeps` gives, per host IP, each sweep in this export that saw it. A sweep
 * whose row this computer does not hold is read from the mode its archive
 * records; a host with neither re-checks no host finding.
 *
 * The SMB and TLS checks are read from the archives (`sweepChecks`): the
 * baseline's from the archive it was recorded from (v2.1.4), or for an older
 * baseline every archive of its sweep on this computer, this export's
 * from `checks`. A finding those checks raise is settled by a DEEP retest when
 * the sweep's own check ran on that host and port at the baseline and
 * completed at the retest: absent then, it is NO LONGER SEEN. Up to v2.1.0
 * every such finding was NOT RE-CHECKED, whatever the retest had read. From
 * v2.1.3 any service check's finding is also NO LONGER SEEN when a retest
 * sweep that saw the host probed its port and no archive in `checks` lists the
 * port open: the fix was closing the port.
 *
 * A port-only Telnet, Redis or MySQL finding and the service check's finding
 * that proved it on the same host and port compare as one issue
 * (`exposureOf`): until v2.1.3 a retest that inspected a host the baseline had
 * not called the exposure NO LONGER SEEN and the proof NEWLY FOUND.
 *
 * Hosts are matched by address. From v2.1.4 a baseline finding is never NO
 * LONGER SEEN at an address where both sides record a MAC address and none is
 * the same: another device may hold the address now. A host that moved shows
 * at its new address as NEWLY FOUND, which the section's key says. From v2.1.5
 * each archive in the export is asked by itself: where one of them met another
 * device at the address, only a sweep that met the baseline's own settles
 * anything there.
 *
 * From v2.1.5 a CVE match, a rogue access point and an access point's security
 * are NO LONGER SEEN only when the retest read what they rest on
 * (`retestEvidence`), and one CVE filed under another kind of evidence is one
 * issue (`sameCveIssue`). A finding only this export has is asked the same of
 * the baseline: where it did not read what the finding rests on, the finding is
 * NOT CHECKED IN THE BASELINE, not new.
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
    /** What this export's LAN archives recorded, all of them together (`archiveChecks`). */
    checks?: ArchiveChecks | null;
    /** The access points of each archive in this export, one list an archive (`apReads`). */
    surveys?: ApRead[][];
  },
): Promise<RetestDelta> {
  const db = await getDb();
  const base = await db.select<{
    label: string; created_at: string; finding_count: number; session_id: string | null; mission_id: string | null;
    notes: string | null;
  }[]>(
    `SELECT label, created_at, finding_count, session_id, mission_id, notes FROM assessment_baselines WHERE id = $1`, [baselineId]);
  if (base.length === 0) throw new Error(`Baseline ${baselineId} not found`);

  const recorded = await db.select<DeltaFinding[]>(
    `SELECT fingerprint, subject_type, subject_id, category, title, severity, risk_score
       FROM baseline_findings WHERE baseline_id = $1`, [baselineId]);

  const source = sourceFromNotes(base[0].notes);
  const byRisk = (a: DeltaFinding, b: DeltaFinding) => b.risk_score - a.risk_score;
  const delta: RetestDelta = {
    still_open: [], newly_found: [], not_checked_then: [], no_longer_seen: [], not_rechecked: [],
    baseline_label: base[0].label, baseline_at: base[0].created_at, baseline_sweep_mode: null,
    baseline_gathered_at: null, baseline_gathered_from: null,
    baseline_source: source,
    baseline_kind: source?.kind ?? (base[0].session_id ? 'sweep' : base[0].mission_id ? 'survey' : null),
    baseline_stopped: null, baseline_wifi_outages: null, baseline_cve_data: [], retest_cve_data: [],
    // A count with no rows behind it: recorded before the rows were kept.
    baseline_unrecorded: recorded.length === 0 && (base[0].finding_count ?? 0) > 0,
  };
  if (delta.baseline_unrecorded) return delta;

  const now = new Map<string, DeltaFinding>();
  for (const f of current.findings) if (f.fingerprint) now.set(f.fingerprint, toDelta(f));
  /*
    A port-only Telnet, Redis or MySQL finding and the service check's proof of
    it on the same host and port are one issue: `dedupeFindings` keeps the proof
    within one archive. Two archives of one sweep in the export, saved before
    and after INSPECT, held both, and one baseline issue was STILL OPEN twice
    (the review of v2.1.3). The baseline needs no such step: it was recorded
    from one archive, through `dedupeFindings`.
  */
  const proved = new Set([...now.values()]
    .filter(f => f.category === 'service_config').map(exposureOf).filter((e): e is string => e !== null));
  for (const [fp, f] of now) if (f.category === 'exposed_service' && proved.has(fp)) now.delete(fp);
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
    When the baseline's data was gathered. The section printed only when the
    baseline was recorded, so a sweep four weeks old, recorded on the day of the
    retest, read as taken that day (the review of v2.1.2). When the sweep ended,
    as its row records it, or else (the app closed during the sweep, the row is
    gone, or the baseline names no sweep) when the archive it was recorded from
    was saved, as it keeps that (v2.1.4), whether or not this computer still
    holds the archive; for an older baseline, when its earliest archive was.
  */
  if (baselineRow?.completed_at) {
    delta.baseline_gathered_at = baselineRow.completed_at;
    delta.baseline_gathered_from = 'sweep';
  } else if (source?.saved_at) {
    delta.baseline_gathered_at = source.saved_at;
    delta.baseline_gathered_from = 'archive';
  } else {
    const saved = await baselineArchivedAt(baselineSession, base[0].mission_id || null);
    if (saved !== null) {
      delta.baseline_gathered_at = saved;
      delta.baseline_gathered_from = 'archive';
    }
  }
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

  // What the checks recorded, at the baseline and now, and whether the baseline's sweep was stopped.
  const baselineRead = await baselineEvidence(source, base[0].notes, baselineSession, base[0].mission_id || null);
  const baselineChecks = baselineRead.checks;
  const currentChecks = current.checks ?? null;
  delta.baseline_stopped = baselineRead.stopped;
  delta.baseline_wifi_outages = baselineRead.outages;
  delta.baseline_cve_data = baselineChecks?.cveData ?? [];
  delta.retest_cve_data = currentChecks?.cveData ?? [];

  /** One sweep of this export at a host: what it probed, and what its archive recorded. */
  interface Visit { coverage: SweepCoverage | null; checks: ArchiveChecks | null }
  /*
    The sweeps of this export that can settle a finding on a host: all that saw
    it, or, where one of them met another device there, only those that met the
    baseline's.

    Hosts are matched by address, so the RDP machine that DHCP moved from .41 to
    .42 read NO LONGER SEEN at .41, evidence of remediation, because the device
    there now has no RDP (the review of v2.1.3). An archive that records none of
    the baseline's MAC addresses for the host met another device. Only ever
    towards NOT RE-CHECKED: a MAC missing at the baseline or in every archive
    changes nothing, and a gateway answering for every routed host, or a phone
    that randomises its MAC, can only leave a finding not re-checked.

    The export's archives were pooled until v2.1.5: with the baseline's device
    in one and another device at its address in the next, the pool held both
    MAC addresses, one matched, and the other device's closed ports settled the
    finding (the review of v2.1.4).
  */
  const visitsTo = (f: DeltaFinding, subject: string): Visit[] => {
    const visits = (sweepsOf.get(subject) ?? []).map((ref): Visit => ({ coverage: coverageOf(ref), checks: ref.checks ?? currentChecks }));
    if (!isHostFinding(f) || !baselineChecks) return visits;
    const host = hostAddress(f.subject_id);
    // What the baseline kept left this host out, so nothing says which device it was.
    if (baselineChecks.truncated && !baselineChecks.hosts.has(host)) return [];
    const before = baselineChecks.macs.get(host);
    if (!before?.size) return visits;
    const macs = (v: Visit) => [...(v.checks?.macs.get(host) ?? [])];
    const same = (v: Visit) => macs(v).some(mac => before.has(mac));
    return visits.some(v => macs(v).length > 0 && !same(v)) ? visits.filter(same) : visits;
  };
  /*
    A finding the DEEP sweep's own SMB or TLS check raises, on this host and
    port: the baseline's sweep ran that check there (it settled it, or raised
    the finding itself), and this export's completed it. A check that did not
    complete at the retest (a family left untested, HSTS unanswered, no SMB
    reading) settles nothing, and the finding stays NOT RE-CHECKED.
  */
  const sweepRechecked = (f: DeltaFinding, visits: Visit[]): boolean => {
    if (f.category !== 'service_config' || !baselineChecks) return false;
    const key = `${String(f.subject_id ?? '').trim().toUpperCase()}|${String(f.fingerprint ?? '').split('|')[3] ?? ''}`;
    return baselineChecks.sweepRan.has(key) && visits.some(v => v.checks?.sweepSettled.has(key));
  };
  /*
    A service check's finding on a port that a retest sweep which saw the host
    probed and found closed: the service it was about is not there. It stayed
    NOT RE-CHECKED, "nothing looked again", while the port's own exposure
    finding read NO LONGER SEEN (the review of v2.1.2). Every archive in this
    export is asked, so a port any of them lists open is not called closed.
  */
  const closedNow = (host: string, port: number | null, visits: Visit[]): boolean =>
    port !== null && !!currentChecks && !currentChecks.tcpOpen.has(`${host}|${port}`)
      && visits.some(v => v.coverage?.tcp.has(port));
  /*
    A CVE match: its port was found closed, or a sweep that found it open read
    what the match rests on and matched nothing. A probed port alone counted
    until v2.1.5, so a service that hid its version, or was slow to answer, read
    as fixed (the review of v2.1.4).
  */
  const cveRechecked = (f: DeltaFinding, visits: Visit[]): boolean => {
    const key = f.category === 'service_cve' ? cveKeyOf(f.fingerprint) : null;
    if (!key || !currentChecks) return false;
    if (closedNow(key.host, key.port, visits)) return cveGoneWithPort(key, baselineChecks, currentChecks);
    return visits.some(v => v.coverage && v.checks && sweepCovers(v.coverage, f.category, f.fingerprint)
      && cveEvidenceRead(key, baselineChecks, v.checks));
  };
  /** An access point finding, on what each survey in this export read of it (`retestEvidence`). */
  const surveys = current.surveys ?? [];
  const readsOf = new Map<string, ApRead[]>();
  for (const ap of surveys.flat()) readsOf.set(ap.bssid, [...(readsOf.get(ap.bssid) ?? []), ap]);
  const marked = new Set(recorded.filter(r => r.category === 'rogue_ap').map(r => String(r.subject_id).toUpperCase()));
  const apRechecked = (f: DeltaFinding, bssid: string): boolean => {
    if (f.category === 'wps') return wpsMeasured.has(bssid);
    if (f.category === 'encryption') return (readsOf.get(bssid) ?? []).some(ap => encryptionRead(f.fingerprint, ap));
    if (f.category !== 'rogue_ap') return false;
    const basis = baselineRead.rogue?.get(bssid) ?? null;
    return surveys.some(aps => rogueComparisonRepeated(bssid, basis, marked, aps));
  };

  /*
    Whether what the baseline read shows it could not have raised this finding,
    whichever sweep it names: the evidence is its own archive's.
  */
  const unreadThen = (f: DeltaFinding): boolean => {
    if (baselineChecks) {
      const cve = f.category === 'service_cve' ? cveKeyOf(f.fingerprint) : null;
      return leftOutOfBaseline(f, baselineChecks) || (cve !== null && cveUnreadThen(cve, baselineChecks, currentChecks));
    }
    if (!baselineRead.unread || String(f.fingerprint ?? '').split('|')[0] !== 'AP') return false;
    const { gaps, more } = baselineRead.unread;
    const bssid = String(f.subject_id ?? '').trim().toUpperCase();
    const left = gaps.get(bssid);
    return left === undefined ? more : apUnreadThen(f, left, readsOf.get(bssid) ?? []);
  };

  // The exposures each side holds, so a port-only finding on one visit and the
  // check's proof of it on the other are one issue (`exposureOf`).
  const exposuresOf = (findings: Iterable<DeltaFinding>) =>
    new Set([...findings].map(exposureOf).filter((e): e is string => e !== null));
  const exposedThen = exposuresOf(then.values());
  const exposedNow = exposuresOf(now.values());
  const sameExposure = (f: DeltaFinding, held: Set<string>): boolean => {
    const exposure = exposureOf(f);
    return exposure !== null && held.has(exposure);
  };

  // One CVE filed under another kind of evidence at each visit is one issue too (`sameCveIssue`).
  const cveKeysOf = (findings: Iterable<DeltaFinding>) =>
    [...findings].map(f => cveKeyOf(f.fingerprint)).filter((k): k is NonNullable<typeof k> => k !== null);
  const cvesThen = cveKeysOf(then.values());
  const cvesNow = cveKeysOf(now.values());
  const sameCveThen = (f: DeltaFinding): boolean => {
    const key = cveKeyOf(f.fingerprint);
    return key !== null && cvesThen.some(k => sameCveIssue(k, baselineChecks, key, currentChecks));
  };
  const sameCveNow = (f: DeltaFinding): boolean => {
    const key = cveKeyOf(f.fingerprint);
    return key !== null && cvesNow.some(k => sameCveIssue(key, baselineChecks, k, currentChecks));
  };

  for (const [fp, f] of now) {
    if (then.has(fp) || sameExposure(f, exposedThen) || sameCveThen(f)) delta.still_open.push(f);
    // Absent from the baseline because its sweep did not look there.
    else if (baselineSweep && !lookedThen(baselineSweep, f)) delta.not_checked_then.push(f);
    // Absent because the baseline did not read what it rests on, or kept no record of its host.
    else if (unreadThen(f)) delta.not_checked_then.push(f);
    // Absent because the baseline's own record shows its check did not run.
    else if (baselineSweep && baselineChecks && uncheckedInBaseline(f, baselineChecks, currentChecks)) delta.not_checked_then.push(f);
    // Absent because the baseline's sweep names the host as not probed.
    else if (baselineSweep && baselineChecks && unprobedInBaseline(f, baselineChecks)) delta.not_checked_then.push(f);
    else delta.newly_found.push(f);
  }
  for (const [fp, f] of then) {
    if (now.has(fp) || sameExposure(f, exposedNow) || sameCveNow(f)) continue;
    const subject = String(f.subject_id).toUpperCase();
    const visits = visitsTo(f, subject);
    const rechecked = observed.has(subject) && (
      apRechecked(f, subject)
      || (f.category === 'exposed_service' && visits.some(v => v.coverage && sweepCovers(v.coverage, f.category, f.fingerprint)))
      || cveRechecked(f, visits)
      || sweepRechecked(f, visits)
      || (f.category === 'service_config' && closedNow(hostAddress(f.subject_id), portOf(f), visits)));
    (rechecked ? delta.no_longer_seen : delta.not_rechecked).push(f);
  }
  delta.still_open.sort(byRisk);
  delta.newly_found.sort(byRisk);
  delta.not_checked_then.sort(byRisk);
  delta.no_longer_seen.sort(byRisk);
  delta.not_rechecked.sort(byRisk);
  return delta;
}