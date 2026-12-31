/**
 * LOCKON EWAC — everything a report says, gathered before anything is drawn.
 *
 * This was the first third of `buildAndSavePDF`, a 2,900-line function inside
 * `ReportsPage`'s closure. The split is along a line that was already there in
 * the comments: the function opened with seven labelled blocks that read the
 * database and reconcile the numbers, and only then started emitting pages.
 * Nothing above the cover page touched `doc`.
 *
 * Why it matters that this half is out here. Every figure a manager reads is
 * decided in this file — the headline counts, the deduplication that stops one
 * access point surveyed twice from doubling the risk figure, which rogue verdict
 * wins when two archives disagree, whether a coverage row is the archive's own
 * frozen copy or a recomputed one. All of it was unreachable from a test because
 * it lived in a component closure, and the defects this project has actually
 * shipped were all of that shape: a number that was right in one place and wrong
 * in another, in a document nobody could assert against.
 *
 * Moved verbatim. The compiler verified the move and `pdfdiff` verified the
 * output: same 101 text streams, same 16,129 strings, page for page.
 *
 * **Every read here is allowed to fail without taking the export down.** A
 * report that cannot be produced because a table is locked is worse than one
 * that prints "the baseline comparison could not be made" — so each block records
 * its own error string and the document states it. Do not turn these into
 * throws; the section that renders each one knows how to say "unavailable", and
 * silence would be the only unacceptable outcome.
 */
import { type Report as IntelReport } from '../../stores/reportStore';
import { useEngineStore } from '../../stores/engineStore';
import {
  assessAccessPoint,
  describeMethodology,
  summarise,
  SEVERITY_ORDER,
  type Confidence,
  type Finding,
  type Severity,
} from '../riskEngine';
import {
  compareToBaseline,
  type RetestDelta,
  type SweepRef,
} from '../findingsDB';
import { computeAndStoreCoverage, getCoverage, type CoverageRow } from '../coverageDB';
import { deviceCount } from '../devices';
import { archiveChecks, emptyChecks } from '../sweepChecks';
import { apReads } from '../retestEvidence';
import {
  apsOf,
  assessReport,
  cveDataAsSaved,
  errText,
  fetchEngineMethodology,
  hostsOf,
  isWirelessReport,
  localSessionIdOf,
  missionIdOf,
  rogueVerdictOf,
  sweepModeOf,
  toApInput,
  wpsMeasured,
  worstBySubject,
  wpsObserved,
  type EngineMethodology,
  type RogueIndicator,
} from './archive';

/** One rogue/evil-twin access point. */
export interface RogueEntry {
  report: IntelReport;
  ap: any;
  verdict: string;
  score: number | null;
  heuristicOnly: boolean;
  indicators: RogueIndicator[];
  severity: Severity;
  confidence: Confidence | null;
}

export interface WpsEntry {
  report: IntelReport;
  ap: any;
  severity: Severity;
}

export interface CoverageSection {
  report: IntelReport;
  missionId: string | null;
  row: CoverageRow | null;
  error: string | null;
}

/** The two values the page owns rather than the database. */
export interface AssembleOptions {
  /** The archive chosen as the retest baseline, or null for no comparison. */
  baselineId: number | null;
  /** A delta the page has already computed for that baseline, if it has one. */
  baselineDelta: RetestDelta | null;
}

/** Everything the document is built from. Read-only from here on. */
export interface ReportData {
  /** The archives this export covers, in the order the operator selected them. */
  reportsArray: IntelReport[];
  isMulti: boolean;
  /**
   * When this document was generated: one instant, read once.
   *
   * The page header and the method appendix each called `new Date()` and
   * printed it in a different clock -- local with no zone in one, UTC in the
   * other -- so a reader comparing them found two times for one export.
   */
  generatedAt: Date;

  // Provenance
  simulatedReports: IntelReport[];
  fieldReports: IntelReport[];
  anySimulated: boolean;
  allSimulated: boolean;
  isMixedProvenance: boolean;

  // One rule set, one set of numbers
  assessed: { report: IntelReport; findings: Finding[]; summary: ReturnType<typeof summarise> }[];
  allFindings: Finding[];
  overall: ReturnType<typeof summarise>;
  totalAPs: number;
  /**
   * The devices those networks came from (`deviceCount`), or null when an
   * archive in the export predates device grouping.
   */
  totalDevices: number | null;
  totalNodes: number;
  worstFor: ReturnType<typeof worstBySubject>;

  // Rogue / WPS
  rogueEntries: RogueEntry[];
  wpsEntries: WpsEntry[];

  // Survey coverage
  coverageSections: CoverageSection[];

  // Method appendix
  methodology: ReturnType<typeof describeMethodology>;
  /** The engine's own answer to `get_methodology`, or null when it did not answer. */
  engineMethodology: EngineMethodology | null;
  cveData: EngineMethodology['cve_data'] | null;
  capabilities: Record<string, any> | null;
  evilTwinMethod: NonNullable<EngineMethodology['evil_twin']> | null;
  appVersion: string | undefined;
  engineVersion: string | null;
  /** Settings → Report: who prepared this assessment, or null when not set. */
  preparedBy: string | null;

  // Retest
  retest: RetestDelta | null;
  retestError: string | null;
}

/**
 * The CVE data the archives' matches were made against, when they recorded it
 * at the time of the sweep. Preferred over the data in force at export, which
 * may have been updated since and would put the wrong date under every CVE.
 *
 * With several archives on different data sets, the oldest is the one stated,
 * because it bounds what the document can have missed, and the coverage note
 * says there was more than one.
 */
export function recordedCveDataOf(reports: IntelReport[]): EngineMethodology['cve_data'] | null {
  /*
    An imported archive's `cveData` is the file's own statement about matches
    made on another computer, and nothing here can check it. The appendix prints
    one date for the whole document, so in a merge with this rig's own sweeps an
    imported date would stand for them -- and, being free text, could claim to be
    the oldest. It is left out there, and the note says so. When every archive is
    imported it is the only account of how their matches were made, so it is
    stated, as their claim.
  */
  const isImported = (r: IntelReport) => r.origin === 'IMPORTED';
  const allImported = reports.length > 0 && reports.every(isImported);
  // With the age the data had when each sweep was saved, where the archive says so.
  const recordedOf = (rs: IntelReport[]) => rs
    .map(r => cveDataAsSaved((r.rawData as any)?.cveData, r.timestamp))
    .filter((c: any) => c && typeof c === 'object' && c.generated_at);
  const recorded = recordedOf(allImported ? reports : reports.filter(r => !isImported(r)));
  if (!recorded.length) return null;
  /*
    On the same data set, the archive saved last, when the data was oldest: two
    sweeps a month apart on one data set were matched against it fresh and stale.
    Only among archives that recorded their age at the save; older ones keep
    their order, and read as before.
  */
  const savedAge = (c: any) => (c.age_at === 'saved' && typeof c.age_days === 'number' ? c.age_days : -1);
  const sorted = [...recorded].sort((a: any, b: any) => String(a.generated_at).localeCompare(String(b.generated_at)) || savedAge(b) - savedAge(a));
  const distinct = new Set(sorted.map((c: any) => String(c.generated_at))).size;
  const oldest = sorted[0];
  const note = distinct > 1
    ? `The archives in this report were matched against ${distinct} different CVE data sets; the oldest is stated here.`
    : 'Recorded when the sweep was saved.';
  const leftOut = allImported ? 0 : recordedOf(reports.filter(isImported)).length;
  const provenance = allImported
    ? 'As stated by the imported archive(s): those matches were made on another computer and this tool cannot verify the data set.'
    : leftOut > 0
      ? `${leftOut} imported archive(s) state a CVE data set of their own; it is not counted here, because their matches were made on another computer and cannot be verified.`
      : '';
  return { ...oldest, coverage_note: [oldest.coverage_note, note, provenance].filter(Boolean).join(' ') };
}

export async function assembleReportData(
  reportsArray: IntelReport[],
  { baselineId, baselineDelta }: AssembleOptions,
): Promise<ReportData> {
  const isMulti = reportsArray.length > 1;

  // ── Provenance: which of these operations came from the hardware simulator ──
  const simulatedReports = reportsArray.filter(r => r.simulated);
  const fieldReports = reportsArray.filter(r => !r.simulated);
  const anySimulated = simulatedReports.length > 0;
  const allSimulated = anySimulated && fieldReports.length === 0;
  const isMixedProvenance = anySimulated && fieldReports.length > 0;

  // ── One rule set, one set of numbers ──────────────────────────────────────
  //
  // Everything severity-shaped in this document is derived here and nowhere
  // else. Previously the headline "VULNERABLE APs" figure came from the
  // engine's binary `is_vulnerable` flag while the per-AP table recomputed
  // `WEP || OPEN` on the same page, so a WPA1 network was counted in the
  // headline and printed as [LOW] in the table below it.
  let totalAPs = 0;
  let totalNodes = 0;
  /** Per-archive assessment, reused by every section below. */
  const assessed = reportsArray.map(r => {
    const findings = assessReport(r);
    return { report: r, findings, summary: summarise(findings) };
  });
  /**
   * One row per real-world issue, across every archive in this export.
   *
   * A multi-archive export is the normal way a manager-facing report is
   * produced, and this used to be a plain `flatMap`. An access point present in
   * two archives — the same physical device, surveyed twice — was therefore
   * counted twice in the ACCESS POINTS tile, FINDINGS RAISED, the CRITICAL +
   * HIGH headline, the severity and confidence tables, the WPS and rogue-AP
   * counts, POSITIONS, and FINDINGS, which printed the
   * identical row twice. Two archives of one estate doubled the headline risk
   * figure.
   *
   * `fingerprint` is exactly the right key and it already existed:
   * subject + category, with no timestamp, score or archive component, which is
   * what `upsertFindings` upserts on. The database was already deduplicating
   * while the document it produced was not.
   *
   * The worst instance wins, so a later survey that saw an AP under better
   * conditions is the one that gets reported, and `occurrences` keeps the fact
   * that it was seen more than once from being lost.
   *
   * A LAN subject is keyed by its archive as well. A BSSID names one radio
   * anywhere; an IP address names a host only within its network, and two
   * sites both using 192.168.1.10 are two machines, not one seen twice.
   */
  const dedupedFindings: Finding[] = (() => {
    const best = new Map<string, Finding & { occurrences?: number }>();
    for (const { report, f } of assessed.flatMap(a => a.findings.map(f => ({ report: a.report, f })))) {
      const identity = f.fingerprint || `${f.subject_type}|${f.subject_id}|${f.category}`;
      const key = isWirelessReport(report) ? identity : `${report.id}|${identity}`;
      const seen = best.get(key);
      if (!seen) {
        best.set(key, { ...f, occurrences: 1 });
        continue;
      }
      const occurrences = (seen.occurrences ?? 1) + 1;
      if (f.risk_score > seen.risk_score) best.set(key, { ...f, occurrences });
      else seen.occurrences = occurrences;
    }
    return [...best.values()];
  })();
  const allFindings: Finding[] = dedupedFindings;
  const overall = summarise(allFindings);

  // Subjects are counted the same way, and for the same reason: one physical
  // access point seen in two archives is one access point. A host is counted
  // once per archive, as its findings are above.
  const seenBssids = new Set<string>();
  const seenHostIps = new Set<string>();
  /** One record per network counted above, for the device count. */
  const countedAps: any[] = [];
  reportsArray.forEach(r => {
    if (isWirelessReport(r)) {
      for (const ap of apsOf(r)) {
        const id = String(ap?.bssid ?? '').toUpperCase();
        // An AP with no BSSID cannot be deduplicated, so it is counted as its
        // own row rather than silently collapsed with every other blank one.
        if (!id) { totalAPs++; countedAps.push(ap); continue; }
        if (seenBssids.has(id)) continue;
        seenBssids.add(id);
        totalAPs++;
        countedAps.push(ap);
      }
    } else {
      for (const h of hostsOf(r)) {
        const ip = String(h?.ip ?? '');
        if (!ip) { totalNodes++; continue; }
        const id = `${r.id}|${ip}`;
        if (seenHostIps.has(id)) continue;
        seenHostIps.add(id);
        totalNodes++;
      }
    }
  });
  // Devices across the export: one router seen in two archives is one device,
  // as its networks are one network each. About, because a device is inferred.
  const totalDevices = deviceCount(countedAps)?.devices ?? null;

  /**
   * Worst severity per subject id across the whole export, by the same rule
   * the on-screen table and the CSV/KML/GeoJSON exports use. For views of the
   * export as one estate (the survey map); a per-archive table labels its rows
   * from that archive's own findings in `assessed`, or an access point fixed
   * between two surveys would carry its earlier severity in the later one.
   */
  const worstFor = worstBySubject(allFindings);

  // ── Rogue / evil twin and WPS ─────────────────────────────────────────────
  const rogueEntries: RogueEntry[] = [];
  const wpsEntries: WpsEntry[] = [];

  // One device, one row. Both of these tables state a count in prose — "N
  // access point(s) advertise WPS", "N access point(s) carry rogue-AP
  // indicators" — so an access point present in two archives was inflating a
  // sentence a reader takes as a population figure. Keyed on BSSID, keeping the
  // more severe sighting.
  const wpsSeen = new Map<string, number>();
  const rogueSeen = new Map<string, number>();

  for (const r of reportsArray) {
    if (!isWirelessReport(r)) continue;
    for (const ap of apsOf(r)) {
      const bssid = String(ap?.bssid ?? '').toUpperCase();
      const findings = assessAccessPoint(toApInput(ap, !!r.simulated));
      if (wpsObserved(ap)) {
        const wpsFinding = findings.find(f => f.category === 'wps');
        const entry = { report: r, ap, severity: wpsFinding?.severity ?? 'INFO' as Severity };
        const at = bssid ? wpsSeen.get(bssid) : undefined;
        if (at === undefined) {
          if (bssid) wpsSeen.set(bssid, wpsEntries.length);
          wpsEntries.push(entry);
        } else if (SEVERITY_ORDER[entry.severity] > SEVERITY_ORDER[wpsEntries[at].severity]) {
          wpsEntries[at] = entry;
        }
      }
      const { verdict, indicators, heuristicOnly } = rogueVerdictOf(ap);
      if (!verdict || verdict === 'CLEAR') continue;
      const rogueFinding = findings.find(f => f.category === 'rogue_ap');
      const entry: RogueEntry = {
        report: r, ap, verdict, indicators, heuristicOnly,
        score: typeof ap.rogue_score === 'number' ? ap.rogue_score : null,
        severity: rogueFinding?.severity ?? 'INFO',
        confidence: rogueFinding?.confidence ?? null,
      };
      const at = bssid ? rogueSeen.get(bssid) : undefined;
      if (at === undefined) {
        if (bssid) rogueSeen.set(bssid, rogueEntries.length);
        rogueEntries.push(entry);
      } else if ((entry.score ?? -1) > (rogueEntries[at].score ?? -1)) {
        // Better-informed verdict wins, decided by the engine's own score
        // rather than by which archive happened to be exported first.
        rogueEntries[at] = entry;
      }
    }
  }
  rogueEntries.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);

  // ── Survey coverage, computed at export time and then frozen ─────────────
  const coverageSections: CoverageSection[] = [];
  for (const r of reportsArray) {
    if (!isWirelessReport(r)) continue;
    const missionId = missionIdOf(r);
    if (!missionId) {
      coverageSections.push({ report: r, missionId: null, row: null, error: null });
      continue;
    }
    // The archive's own frozen copy wins.
    //
    // `mission_coverage` cascades away when its mission is deleted, so the
    // table cannot be relied on to still hold what this archive was surveyed
    // over — which is the opposite of why migration 009 freezes it. Archives
    // written before the snapshot existed fall through to the table.
    const frozen = (r.rawData as any)?.coverage;
    if (frozen && typeof frozen === 'object') {
      coverageSections.push({ report: r, missionId, row: frozen as CoverageRow, error: null });
      continue;
    }
    /*
      An imported archive with no coverage of its own stops here. Its mission id
      names a mission on the computer that recorded it; looked up in this one it
      either finds nothing or finds a different survey that shares the id -- whose
      coverage was then computed, written to `mission_coverage` and printed as the
      imported survey's. Said instead, in the section's own words for a coverage
      that could not be established.
    */
    if (r.origin === 'IMPORTED') {
      coverageSections.push({
        report: r, missionId, row: null,
        error: 'this archive was imported and carries no coverage record of its own; this computer\'s records are not consulted for a mission recorded elsewhere',
      });
      continue;
    }
    try {
      let row = await getCoverage(missionId);
      if (!row) row = await computeAndStoreCoverage(missionId);
      coverageSections.push({ report: r, missionId, row, error: null });
    } catch (err) {
      coverageSections.push({ report: r, missionId, row: null, error: errText(err) });
    }
  }

  // ── Method appendix inputs ──────────────────────────────────────────────
  const methodology = describeMethodology();
  const engineState = useEngineStore.getState();
  const engineMethodology = await fetchEngineMethodology();
  const cveData = recordedCveDataOf(reportsArray)
    ?? engineMethodology?.cve_data ?? engineState.cveInfo ?? null;
  const capabilities = engineMethodology?.capabilities ?? engineState.capabilities ?? null;
  const evilTwinMethod = engineMethodology?.evil_twin ?? null;
  const appVersion = (import.meta as any).env?.VITE_APP_VERSION as string | undefined;
  /*
    The engine identity recorded against an exported document.

    `engineState.engineVersion` was the only fallback and it was never written
    — the store declared the field and nothing set it — so a document produced
    with no `get_methodology` answer recorded no engine at all. The build stamp
    is the identity that actually distinguishes one sidecar from another: a
    severity traced to a rule set is auditable only if the software that
    applied it can be named, and "0.1.0" names every build ever made.
  */
  const build = engineState.engineBuild;
  const buildIdentity = build
    ? [build.version,
       build.git_describe ?? null,
       build.built_at ? `built ${build.built_at}` : null,
       build.frozen ? null : 'from source']
      .filter(Boolean).join(' · ')
    : null;
  const engineVersion = engineMethodology?.engine_version ?? buildIdentity
    ?? engineState.engineVersion ?? null;
  const preparedBy = engineState.config.operatorName?.trim() || null;

  // ── Retest delta against the selected baseline ──────────────────────────
  let retest: RetestDelta | null = baselineDelta;
  let retestError: string | null = null;
  if (baselineId !== null && !retest) {
    try {
      // This export's findings against the baseline's recorded ones. The
      // subjects it surveyed decide whether a missing issue was re-checked.
      const observedSubjects = reportsArray.flatMap(r => [
        ...apsOf(r).map((ap: any) => String(ap?.bssid ?? '')),
        ...hostsOf(r).map((h: any) => String(h?.ip ?? '')),
      ]).filter(Boolean);
      // A missing port finding was re-checked only if a sweep that saw the host
      // is known to have probed that port: as the sweep's row records it, or,
      // for a sweep whose row this computer does not hold, as its mode tells.
      const sweeps = new Map<string, SweepRef[]>();
      for (const r of reportsArray) {
        if (r.type !== 'INTRUSION') continue;   // only a LAN sweep's archive names a sweep
        // Each with what its own archive recorded: which device it met at an
        // address, and what a CVE match there rests on.
        const sweep: SweepRef = { sessionId: localSessionIdOf(r), mode: sweepModeOf(r), checks: archiveChecks(r.rawData) };
        for (const h of hostsOf(r)) {
          const ip = String(h?.ip ?? '').toUpperCase();
          if (ip) sweeps.set(ip, [...(sweeps.get(ip) ?? []), sweep]);
        }
      }
      const wpsMeasuredSubjects = reportsArray.flatMap(r => apsOf(r))
        .filter(wpsMeasured).map((ap: any) => String(ap?.bssid ?? '')).filter(Boolean);
      // What the export's sweeps recorded between them: a port any of them
      // lists open is not closed.
      const checks = reportsArray.filter(r => r.type === 'INTRUSION')
        .reduce((into, r) => archiveChecks(r.rawData, into), emptyChecks());
      // Each survey's access points apart: a rogue verdict comes from comparing
      // the ones heard together.
      const surveys = reportsArray.map(r => apReads(r.rawData));
      retest = await compareToBaseline(baselineId,
        { findings: allFindings, observedSubjects, sweeps, wpsMeasuredSubjects, checks, surveys });
    } catch (err) {
      retestError = errText(err);
    }
  }

  return {
    reportsArray,
    isMulti,
    generatedAt: new Date(),
    simulatedReports, fieldReports, anySimulated, allSimulated, isMixedProvenance,
    assessed, allFindings, overall, totalAPs, totalDevices, totalNodes,
    worstFor,
    rogueEntries, wpsEntries,
    coverageSections,
    methodology, engineMethodology, cveData, capabilities, evilTwinMethod, appVersion, engineVersion,
    preparedBy,
    retest, retestError,
  };
}
