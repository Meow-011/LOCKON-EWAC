/**
 * The archive records the LAN audit writes: a whole sweep (SAVE INTEL) and a
 * single host (EXPORT NODE REPORT).
 *
 * Built here rather than inline in the page so what goes into an archive can be
 * read in one place. The PDF derives every finding from these blobs, not from
 * the `findings` table, so anything the operator saw on screen and that is not
 * frozen in here is something the report cannot raise.
 */
import { assessHost, countsInHeadline, type Finding } from '../riskEngine';
import { toHostInput } from './archive';
import type { DiscoveredHost, SweepScope } from '../../stores/intrusionStore';
import type { WebExposureRun, VulnByTarget, TracePath } from '../../stores/auditResultsStore';

/**
 * A host with a CRITICAL finding the headline counts: what `critical_nodes`
 * records. A SUSPECTED one (an OS-era guess, a distribution's banner) is not
 * enough to call the host critical in the archive index.
 */
function hasHeadlineCritical(findings: Finding[]): boolean {
  return findings.some(f => f.severity === 'CRITICAL' && countsInHeadline(f));
}

export interface SweepInspections {
  vulnByTarget: Record<string, VulnByTarget>;
  webExposure: Record<string, WebExposureRun>;
  smbFindings: any | null;
  tlsReport: any | null;
  vlanReport: any | null;
  vlanError: string | null;
  trace: { hops: any[]; analysis: any[]; target: string | null };
  /** Every SMB, TLS and trace result of the sweep, keyed by subject. */
  smbByTarget?: Record<string, any>;
  tlsByTarget?: Record<string, any>;
  traceByTarget?: Record<string, TracePath>;
}

/**
 * What PASSIVE SIGINT heard: addresses seen in broadcasts, never contacted.
 *
 * Kept apart from `hosts`, which are hosts the sweep probed. A passive row says a
 * station was on the link; it says nothing about its ports, so merged into the
 * host list it would read as "probed, nothing open".
 */
export interface PassiveCapture {
  hosts: { ip: string; mac: string; hostname: string | null; source: string; detail?: string | null; timestamp: string }[];
  /** When the capture started, epoch ms; null if not recorded. */
  startedAt: number | null;
  /** The adapter it listened on, or null for the engine's default. */
  interface: string | null;
  /** Rows dropped past the list's cap, so the report can say it is not complete. */
  dropped: number;
}

/**
 * The CVE data a sweep's matches were made against, as the engine described it
 * when the sweep was saved. The report printed the data in force at *export*,
 * so updating the CVE data between a sweep and its report put the wrong date
 * and size under every CVE in it.
 */
export interface RecordedCveData {
  generated_at?: string | null;
  source?: string;
  origin?: string;
  entry_count?: number;
  age_days?: number | null;
  stale?: boolean;
  coverage_note?: string;
}

function recordedCveData(info: any): RecordedCveData | null {
  if (!info || typeof info !== 'object') return null;
  const { generated_at, source, origin, entry_count, age_days, stale, coverage_note } = info;
  return { generated_at: generated_at ?? null, source, origin, entry_count, age_days: age_days ?? null, stale: !!stale, coverage_note };
}

export function sweepReport({ hosts, targetSubnet, sessionId, sweepScopes, defaultCredentialCheck = null, aborted = false, inspections, passive = null, cveData = null, now = Date.now() }: {
  /** The engine's `cve_info` when the sweep is saved; see `RecordedCveData`. */
  cveData?: unknown;
  hosts: DiscoveredHost[];
  targetSubnet: string | null;
  sessionId: string | null;
  sweepScopes: SweepScope[];
  /** Whether the sweep was asked to try factory logins; null when not known. */
  defaultCredentialCheck?: boolean | null;
  /**
   * The sweep was stopped before it finished. Also set per subnet on its scope
   * record, but a sweep stopped before any subnet reported its scope has no
   * record to carry it, and its archive would otherwise read as complete.
   */
  aborted?: boolean;
  inspections: SweepInspections;
  /** The passive capture held when SAVE INTEL was pressed; left out when it heard nothing. */
  passive?: PassiveCapture | null;
  now?: number;
}) {
  const i = inspections;
  return {
    id: `INT-${now}-${Math.floor(Math.random() * 1000)}`,
    type: 'INTRUSION' as const,
    // A capture saved with no sweep behind it is named for what it is.
    targetName: targetSubnet
      || (hosts.length === 0 && (passive?.hosts.length ?? 0) > 0 ? 'PASSIVE CAPTURE' : 'UNKNOWN SUBNET'),
    timestamp: now,
    summary: {
      totalNodes: hosts.length,
      /*
        Counted through the rule set, not from a port list. This figure is
        persisted to `intel_reports.critical_nodes` and shown in the archive
        index, so a port-number heuristic here put a number in the database
        that the report's own findings table would not reproduce.
      */
      criticalNodes: hosts.filter(h => hasHeadlineCritical(assessHost(toHostInput(h, false)))).length,
    },
    rawData: {
      subnet: targetSubnet,
      ...(aborted ? { aborted: true } : {}),
      // So a retest baseline taken from this archive is scoped to this sweep.
      sessionId,
      hosts,
      // Service-inspection results, frozen into the archive so the report can
      // raise them. Web exposure results travel the same way, one entry per
      // (host, port) checked, with their completeness.
      serviceObservations: [
        ...Object.entries(i.vulnByTarget).map(([target, v]) => ({ target, ...v })),
        ...Object.values(i.webExposure)
          .filter(w => w.state === 'DONE')
          .map(w => ({
            target: w.target, source: 'web_exposure', port: w.port, findings: w.findings,
            complete: w.complete, caveat: w.caveat ?? null,
          })),
      ],
      /*
        The other deep-inspection results, frozen into the archive.

        Persisting to the database is only half the journey — without these the
        report still raises nothing for an SMBv1 host the operator watched
        appear on screen.

        Traceroute is carried as context rather than as observations: "NAT
        boundary detected at hop 4" and "possible firewall" describe the path,
        not a weakness in it, and routing them through the risk rule set would
        pad the findings table with rows that are not findings.
      */
      smbEnum: i.smbFindings,
      // The TLS inspection, frozen in alongside the rest. Without this the
      // operator can watch an expired certificate appear on screen and then
      // export a report that raises nothing for it.
      //
      // The error case is deliberately not archived. A TLS error means no
      // measurement was taken, and an archive is a record of measurements; a
      // report that listed a failed attempt among its results would invite it
      // to be read as one.
      tlsInspection: i.tlsReport,
      /*
        Every host inspected, not only the last. The single fields above stay,
        so an older build reading a new archive still finds one of each; the
        report reads these lists when present. The latest result is folded in
        in case it never reached the maps (a result restored from before them).
      */
      smbEnums: mergeLatest(i.smbByTarget, i.smbFindings, r => String(r?.target ?? '')),
      tlsInspections: mergeLatest(i.tlsByTarget, i.tlsReport, r => `${r?.target ?? ''}:${r?.port ?? ''}`),
      traceroutePaths: mergeLatest(
        i.traceByTarget,
        i.trace.analysis.length ? { target: i.trace.target, hops: i.trace.hops, analysis: i.trace.analysis } : null,
        r => String(r?.target ?? '')),
      // Segmentation, frozen in as context. Not routed through the risk rule
      // set: everything here except gateway reachability is inferred from
      // address ranges, and a findings count is a figure management acts on.
      // The error case is not archived, for the same reason the TLS one is not.
      segmentation: i.vlanError ? null : i.vlanReport,
      traceroutePath: i.trace.analysis.length
        ? { target: i.trace.target, hops: i.trace.hops, analysis: i.trace.analysis }
        : null,
      // How much of each subnet was actually probed. Without it the report can
      // say "6 hosts found" but not "6 hosts found out of 253 addresses, 247 of
      // which were never contacted", and those are very different statements to
      // put in front of a manager.
      sweepScopes,
      // Which authentication the sweep attempted, for the method appendix. A
      // sweep that found no accepted login looks the same with the check on or
      // off, so this cannot be inferred from the hosts.
      defaultCredentialCheck,
      /*
        PASSIVE SIGINT's capture, which reached no archive at all: whatever it
        heard was gone when the app closed. Frozen here with when and where it
        listened, so the report can list it as heard rather than probed.
      */
      ...(passive && passive.hosts.length > 0 ? { passiveCapture: passive } : {}),
      ...(recordedCveData(cveData) ? { cveData: recordedCveData(cveData) } : {}),
    },
  };
}

/**
 * Whether `stored` already holds exactly what `fresh` would write.
 *
 * SAVE INTEL wrote a new archive on every press, so pressing it twice put the
 * same sweep in INTEL ARCHIVE twice, and merging the two into one PDF counted
 * every host twice. The survey's ARCHIVE has refused that since the same thing
 * happened there. Compared as JSON because that is how `raw_data` is stored: an
 * archive read back from the database and one still in memory serialise alike.
 * Anything that changed since, a host, an inspection, a passive row, makes it a
 * different archive, and it is written.
 */
export function sameSweepArchive(
  stored: { type: string; targetName: string; rawData: unknown },
  fresh: { targetName: string; rawData: unknown },
): boolean {
  return stored.type === 'INTRUSION'
    && stored.targetName === fresh.targetName
    && JSON.stringify(stored.rawData) === JSON.stringify(fresh.rawData);
}

/** The map's values, with `latest` added under its key when the map lacks it. */
function mergeLatest<T>(byKey: Record<string, T> | undefined, latest: T | null | undefined, keyOf: (v: T) => string): T[] {
  const out: Record<string, T> = { ...(byKey ?? {}) };
  if (latest) {
    const k = keyOf(latest);
    if (!(k in out)) out[k] = latest;
  }
  return Object.values(out);
}

export function nodeReport(host: DiscoveredHost, targetSubnet: string | null, now = Date.now()) {
  return {
    // `NODE-<ip>-<time>` collides on a double-click; `addReport` rejects the
    // duplicate and the caller says so.
    id: `NODE-${host.ip.replace(/\./g, '-')}-${now}`,
    type: 'INTRUSION' as const,
    targetName: `NODE: ${host.ip}`,
    timestamp: now,
    summary: {
      totalNodes: 1,
      /*
        Asked of the rule set, not inferred from a port count.

        This was `open_ports.length > 0 ? 1 : 0`, so a host whose only open port
        is 22 was persisted to `intel_reports.critical_nodes` as 1 CRITICAL
        while the report's own findings table listed none.
      */
      criticalNodes: hasHeadlineCritical(assessHost(toHostInput(host, false))) ? 1 : 0,
    },
    rawData: {
      subnet: targetSubnet,
      hosts: [host],
    },
  };
}
