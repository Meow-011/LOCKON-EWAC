/**
 * The LAN audit: a sweep's progress, scope, hosts and diff, and the
 * inspections whose results are persisted as they finish.
 *
 * Registered by `registerEngineHandlers` in `src/lib/engineRouter.ts`, which
 * documents the contract every handler here keeps.
 */
import { engineIPC } from '../ipc';
import { createSession, saveHost, completeSession, recountSessionHosts, updateSessionSubnet, updateSessionSubnets, type SessionSubnet } from '../intrusionDB';
import { ssidOf, viaOf } from '../../components/intrusion/sweepTargets';
import { upsertFindings } from '../findingsDB';
import { assessHost, assessServiceObservations, smbObservations } from '../riskEngine';
import { useEngineStore } from '../../stores/engineStore';
import { useIntrusionStore } from '../../stores/intrusionStore';
import { useAuditResultsStore } from '../../stores/auditResultsStore';
import { probedWholeRange } from '../sweepScope';
import { sweepEndOf } from '../sweepCompare';
import { ipInCidr } from '../cidr';
import type { EngineMessage, SweepTarget } from '../../types/engine';
import type { RouterContext } from './context';

/**
 * Whether an engine event belongs to a sweep other than the current one.
 *
 * The page sends its session id with `start_intrusion` and the engine echoes it
 * on every event of that run. Without it, a DEEP sweep that was stopped and
 * followed by a RE-SCAN of another subnet kept delivering hosts from workers
 * still finishing their probes, and they were added to the new sweep, saved
 * under its session and archived by SAVE INTEL as site B's. A late
 * `intrusion_complete` from the old run also ended the new one.
 *
 * An event without a session id is accepted: the engine sends none for errors
 * outside a run, and an older engine sends none at all.
 */
export function fromAnotherSweep(msg: EngineMessage): boolean {
  const sid = (msg.data as any)?.session_id;
  if (typeof sid !== 'string' || !sid) return false;
  return sid !== useIntrusionStore.getState().currentSessionId;
}

export function registerIntrusionEvents(ctx: RouterContext): () => void {
  const { stopIntrusion, setProgress, addHost, showEngineToast } = ctx;

  /** `engineIPC.on` for an event of one sweep: another sweep's is dropped. */
  const onSweep = (event: Parameters<typeof engineIPC.on>[0], handler: (msg: EngineMessage) => void) =>
    engineIPC.on(event, (msg: EngineMessage) => {
      if (fromAnotherSweep(msg)) {
        console.info(`[Intrusion] ${event} from an earlier sweep ignored`);
        return;
      }
      handler(msg);
    });

  const unsubIntrusionProgress = onSweep('intrusion_progress', (msg) => {
    const { progress, scanned, total, all_subnets } = msg.data as any;
    /*
      Progress across every subnet, sent while the run waits for its
      additional subnets once the primary has drained. Kept apart: the bar and
      the counts stay the primary's, so the bar never falls back from 100%, and
      a disconnect never records the all-subnet count as the primary's figure.
    */
    if (all_subnets === true) {
      useIntrusionStore.getState().setAllSubnetsProgress(Number(scanned) || 0, Number(total) || 0);
      return;
    }
    setProgress(progress, scanned, total);
  });

  /**
   * The engine never emitted `intrusion_started`, so the listener that used to
   * live here was dead code and `targetSubnet` was never populated — which is
   * why archived intrusion reports were all labelled 'UNKNOWN SUBNET'. This is
   * the first event that actually tells us what is being swept, so the session
   * row and the target subnet are established here.
   */
  const unsubIntrusionSubnets = onSweep('intrusion_subnets_found', (msg) => {
    const foundSubnets: string[] = (msg.data as any).subnets || [];
    const store = useIntrusionStore.getState();
    store.setSubnets(foundSubnets);

    const primary = foundSubnets[0];
    if (primary) {
      useIntrusionStore.setState({ targetSubnet: primary });
    }

    const sessionId = store.currentSessionId;
    if (sessionId && primary) {
      /*
        Every subnet, each with its own SSID. The row recorded the primary and
        one SSID, the first connected radio's, so a sweep of two networks was
        recorded as one and RE-SCAN and COMPARE knew only that one.
      */
      const net = useEngineStore.getState().netContext;
      const subnets: SessionSubnet[] = foundSubnets.map(cidr => ({
        cidr,
        // A null from START (read from a context that may be stale) is not an
        // answer: the context now may name it.
        ssid: store.subnetSsids[cidr] ?? ssidOf(cidr, net, viaOf(cidr, store.sweepTargets)),
      }));
      const ssid = subnets[0].ssid;
      const ssidContext = ssid ? ` [${ssid}]` : '';
      // Create the session if the page has not already done so, then record
      // the subnets it resolved to.
      createSession(sessionId, primary, store.currentScanMode,
                    useEngineStore.getState().config.emulateHardware)
        .catch(() => { /* already exists — the updates below are what matter */ })
        .finally(() => {
          updateSessionSubnet(sessionId, primary + ssidContext).catch(console.error);
          updateSessionSubnets(sessionId, subnets).catch(console.error);
        });
    }
  });

  /**
   * How much of each subnet was actually probed.
   *
   * The engine has emitted this since the ARP pre-filter was added, carrying
   * `addresses_in_range` against `addresses_probed` and the caveat that
   * "absence here is not evidence that nothing is there" — and nothing
   * subscribed to it. A sweep that probed six addresses out of 253 reported
   * exactly the same as one that probed all of them, in the UI and in the
   * report, so a false negative was indistinguishable from a clean result.
   */
  /** Sweep and subnet pairs whose ARP read failure has already been said. */
  const arpToasted = new Set<string>();
  const unsubIntrusionScope = onSweep('intrusion_scope', (msg) => {
    const d = msg.data as any;
    if (!d?.subnet) return;
    /*
      A count is a count only when the engine sent one. `Number(x) || 0` made a
      figure the event did not carry a measured 0, so the report could never
      say "not recorded"; it is null here (left out of the update) instead.
    */
    const count = (v: unknown): number | null => {
      if (v === null || v === undefined || v === '') return null;
      const n = Number(v);
      return Number.isFinite(n) && n >= 0 ? n : null;
    };
    const inRangeOrNull = count(d.addresses_in_range);
    const probedOrNull = count(d.addresses_probed);
    const neverSweptOrNull = count(d.addresses_never_swept);
    // For the notices below, which only fire on figures that were sent.
    const inRange = inRangeOrNull ?? 0;
    const probed = probedOrNull ?? 0;
    const neverSwept = neverSweptOrNull ?? 0;
    /*
      Only the fields this event carried. A secondary subnet that was cut short
      sends a second event with the addresses it actually probed and a new
      caveat, and nothing else; written as a whole record it read every other
      figure as 0 and wiped what the first event had said.
    */
    const has = (k: string) => k in d && d[k] !== undefined;
    useIntrusionStore.getState().recordSweepScope({
      subnet: String(d.subnet),
      ...(inRangeOrNull !== null ? { addressesInRange: inRangeOrNull } : {}),
      ...(probedOrNull !== null ? { addressesProbed: probedOrNull } : {}),
      ...(has('skipped_by_arp_filter') ? { skippedByArpFilter: Number(d.skipped_by_arp_filter) || 0 } : {}),
      ...(neverSweptOrNull !== null ? { addressesNeverSwept: neverSweptOrNull } : {}),
      // A stopped subnet's second event: what was planned, and what of it was never reached.
      ...(count(d.addresses_planned) !== null ? { addressesPlanned: count(d.addresses_planned) } : {}),
      ...(count(d.addresses_not_reached) !== null ? { addressesNotReached: count(d.addresses_not_reached) } : {}),
      // Hosts whose probe failed: tried, and nothing is known about them.
      ...(count(d.addresses_failed) !== null ? { addressesFailed: count(d.addresses_failed) } : {}),
      ...(Array.isArray(d.failed_hosts) ? {
        failedHosts: d.failed_hosts
          .filter((f: any) => f && f.ip)
          .map((f: any) => ({ ip: String(f.ip), error: String(f.error ?? '') })),
      } : {}),
      // Only ever set, never cleared: a later notice for the subnet does not un-stop it.
      ...(d.aborted === true ? { aborted: true } : {}),
      // The subnet probed its whole plan: final, whether or not the sweep is stopped later.
      ...(d.finished === true ? { finished: true } : {}),
      ...(has('arp_read_error') ? { arpReadError: d.arp_read_error ? String(d.arp_read_error) : null } : {}),
      ...(has('scan_mode') ? { scanMode: String(d.scan_mode ?? '') } : {}),
      ...(has('discovery') ? { discovery: String(d.discovery ?? '') } : {}),
      ...(has('caveat') ? { caveat: String(d.caveat ?? '') } : {}),
    });
    // Surface a materially narrow sweep at the moment it happens, not only in
    // the export. Probing nothing at all is the case that most needs saying:
    // it is what an ARP read failure looks like from here.
    // The ARP read failing is the most consequential thing that can go wrong
    // in a sweep and the least visible: the pre-filter decides what gets
    // probed, so a failed read silently narrows a /24 to two addresses and
    // the run still completes looking normal. It leads.
    //
    // Not for the engine's restatement of a subnet after a stop: it repeats the
    // first event's fields with what was reached, so the notices below fired
    // again with a reason that was not the reason -- "no address answered ARP",
    // "hosts that did not answer ARP were never contacted" -- when the operator
    // had pressed HALT, and the ARP failure was said twice. A subnet that
    // stopped on an error says that instead. Nor for a subnet saying it finished.
    const restated = d.aborted === true || d.finished === true || count(d.addresses_not_reached) !== null;
    if (restated) {
      const failed = count(d.addresses_failed);
      if (failed) {
        showEngineToast(
          `${d.subnet}: ${failed} address(es) could not be probed — the probe failed (${String(d.failed_hosts?.[0]?.error ?? 'error not recorded')}). They are counted neither as probed nor as silent.`,
          'warning', 9000
        );
      }
      if (d.error) {
        showEngineToast(
          `${d.subnet}: the sweep of this subnet stopped early (${String(d.error)}) after ${probedOrNull ?? 'an unrecorded number of'} address(es). The rest were never contacted.`,
          'error', 9000
        );
      }
      return;
    }
    const arpKey = `${useIntrusionStore.getState().currentSessionId ?? ''}|${d.subnet}`;
    if (d.arp_read_error && arpToasted.has(arpKey)) {
      return;
    }
    if (d.arp_read_error) arpToasted.add(arpKey);
    if (d.arp_read_error && probedWholeRange(inRangeOrNull, probedOrNull, d.discovery, d.aborted === true)) {
      // DEEP probes the whole range directly, so the failure narrowed nothing.
      showEngineToast(
        `${d.subnet}: the ARP table could not be read (${d.arp_read_error}). The whole range was probed directly, so the coverage is unaffected; hardware addresses and the comparison with the previous sweep may be missing.`,
        'warning', 9000
      );
    } else if (d.arp_read_error) {
      showEngineToast(
        `${d.subnet}: the ARP table could not be read (${d.arp_read_error}). Only a fallback sample was probed — treat this subnet as unsurveyed, not quiet. DEEP mode ignores the pre-filter.`,
        'error', 12000
      );
    } else if (inRange > 0 && probedOrNull === 0) {
      showEngineToast(
        `${d.subnet}: nothing was probed — no address answered ARP. This says nothing about what is on that subnet.`,
        'error', 9000
      );
    } else if (neverSwept > 0) {
      // Being never contacted is a different and stronger caveat than being
      // asked and staying silent, so it gets said on its own.
      showEngineToast(
        `${d.subnet}: ${neverSwept} of ${inRange} addresses were never contacted — the ARP sweep is capped per subnet. Nothing in this result describes them.`,
        'warning', 9000
      );
    } else if (inRange > 0 && probedOrNull !== null && probed < inRange / 4) {
      showEngineToast(
        `${d.subnet}: probed ${probed} of ${inRange} addresses. Hosts that did not answer ARP were never contacted.`,
        'warning', 7000
      );
    }
  });

  /**
   * The engine emits both halves of this diff — `new` and `disappeared` — but
   * only `new` was ever handled, so a device that dropped off the network was
   * silently discarded. On a retest that is exactly the signal that matters:
   * a host that is gone may be the thing that was remediated.
   */
  const unsubIntrusionDiff = onSweep('intrusion_diff', (msg) => {
    const data = msg.data as any;

    /*
      `unavailable` carries no devices, and the early return below would drop it.

      The diff is built from the ARP cache, so a failed ARP read made every device
      seen last sweep look as though it had left the network. The engine now says it
      could not compare instead, and the previous list is cleared rather than left on
      screen describing a comparison that did not happen.
    */
    if (data?.type === 'unavailable') {
      useIntrusionStore.getState().setNewDevices([]);
      useIntrusionStore.getState().setDisappearedDevices([]);
      showEngineToast(
        String(data.reason || 'No comparison with the previous sweep was possible.'),
        'warning', 9000,
      );
      return;
    }

    if (!data?.devices?.length) return;

    if (data.type === 'new') {
      useIntrusionStore.getState().setNewDevices(data.devices);
      showEngineToast(`${data.devices.length} new device(s) since the last sweep`, 'info', 4000);
    } else if (data.type === 'disappeared') {
      useIntrusionStore.getState().setDisappearedDevices(data.devices);
      showEngineToast(
        `${data.devices.length} device(s) no longer responding: ${data.devices.slice(0, 3).join(', ')}${data.devices.length > 3 ? '…' : ''}`,
        'info', 5000
      );
    }
  });

  const unsubIntrusionHost = onSweep('intrusion_host_found', (msg) => {
    const hostData = msg.data as any;
    addHost(hostData);
    // Auto-persist to SQLite
    const sessionId = useIntrusionStore.getState().currentSessionId;
    if (sessionId) {
      saveHost(sessionId, hostData).catch(err => console.error('[DB] saveHost error:', err));

      // Host findings used to survive only inside a report's JSON blob, so a
      // host's assessment could not be queried or compared between runs.
      try {
        const findings = assessHost(hostData);
        if (findings.length) {
          upsertFindings(findings, { session_id: sessionId })
            .catch(err => console.error('[DB] upsertFindings(host) error:', err));
        }
      } catch (err) {
        console.error('[Risk] host assessment failed:', err);
      }
    }
  });

  /**
   * Service-inspection results, persisted so they reach the report.
   *
   * `vuln_scan_completed` was handled only in `IntrusionPage`, which kept the
   * findings in component state. `findings` was written from two places in this
   * file and nowhere else, so an unauthenticated Redis or an anonymous FTP
   * login appeared on screen at CRITICAL while the exported PDF raised nothing
   * for that host — and the state was gone as soon as the page unmounted.
   *
   * Severity comes from `assessServiceObservations`, not from the engine's own
   * `severity` field, so these rows are scored by the same rule set as
   * everything else in the document.
   */
  const unsubVulnScanPersist = engineIPC.on('vuln_scan_completed', (msg) => {
    const d = msg.data as any;
    // On screen and in SAVE INTEL whether or not LAN AUDIT is open when it lands.
    useAuditResultsStore.getState().recordVulnScan(d);
    const target = String(d?.target ?? '').trim();
    // The engine emits `target: null` with an error when the request was
    // malformed. There is nothing to attribute a finding to in that case.
    if (!target) return;
    const observations = Array.isArray(d?.findings) ? d.findings : [];
    if (!observations.length) return;
    const sessionId = useIntrusionStore.getState().currentSessionId;
    try {
      const findings = assessServiceObservations(target, observations);
      if (findings.length) {
        upsertFindings(findings, { session_id: sessionId ?? undefined })
          .catch(err => console.error('[DB] upsertFindings(service) error:', err));
      }
    } catch (err) {
      console.error('[Risk] service assessment failed:', err);
    }
  });

  /**
   * SMB enumeration results, persisted through the one rule set.
   *
   * Same gap as `vuln_scan`: the panel held them in component state and the
   * PDF raised nothing, so an operator could see SMBv1 enabled on screen
   * while the report for that host said nothing about it.
   */
  const unsubSmbPersist = engineIPC.on('smb_enum_completed', (msg) => {
    const d = msg.data as any;
    useAuditResultsStore.getState().recordSmb(d);
    const target = String(d?.target ?? '').trim();
    if (!target) return;
    const sessionId = useIntrusionStore.getState().currentSessionId;
    try {
      const findings = assessServiceObservations(target, smbObservations(d));
      if (findings.length) {
        upsertFindings(findings, { session_id: sessionId ?? undefined })
          .catch(err => console.error('[DB] upsertFindings(smb) error:', err));
      }
    } catch (err) {
      console.error('[Risk] SMB assessment failed:', err);
    }
  });

  /**
   * Web exposure results, persisted from the completion event.
   *
   * Each finding arrives already proven by its content and graded per file, so
   * one batch per (target, port) is written once the run finishes rather than a
   * transaction per file.
   */
  const unsubWebExposureDone = engineIPC.on('web_exposure_completed', (msg) => {
    const d = msg.data as any;
    useAuditResultsStore.getState().webExposureDone(d);
    const target = typeof d?.target === 'string' ? d.target : null;
    if (!target || !Array.isArray(d?.findings) || d.findings.length === 0) return;
    try {
      const findings = assessServiceObservations(target, d.findings);
      const sessionId = useIntrusionStore.getState().currentSessionId;
      upsertFindings(findings, { session_id: sessionId ?? undefined })
        .catch(err => console.error('[DB] upsertFindings(web_exposure) error:', err));
    } catch (err) {
      console.error('[Risk] web exposure assessment failed:', err);
    }
  });

  /*
    The rest of the inspections' results, recorded where they land.

    These listeners lived only in the LAN AUDIT page. A TLS check and the
    segmentation check are slow enough that the operator goes elsewhere, and a
    result that finished meanwhile reached nothing: it was not on screen when
    they came back and SAVE INTEL archived the sweep without it. The page keeps
    its own listeners for what is only about the screen -- which panel is
    spinning, a toast -- and reads the results from the store.
  */
  const results = () => useAuditResultsStore.getState();
  const unsubWeStart = engineIPC.on('web_exposure_started', (msg) => results().webExposureStarted(msg.data));
  const unsubWeFinding = engineIPC.on('web_exposure_finding', (msg) => results().webExposureFinding(msg.data));
  const unsubWeError = engineIPC.on('web_exposure_error', (msg) => {
    const d = msg.data as any;
    if (!results().webExposureError(d)) {
      showEngineToast(String(d?.message ?? 'Web exposure check failed.'), 'error');
    }
  });
  const unsubTls = engineIPC.on('deep_ssl_scan_completed', (msg) => results().recordTls(msg.data));
  const unsubTlsError = engineIPC.on('ssl_scan_error', (msg) => results().recordTlsError(msg.data));
  const unsubVlan = engineIPC.on('vlan_scan_completed', (msg) => results().recordVlan(msg.data));
  const unsubTrace = engineIPC.on('traceroute_completed', (msg) => results().recordTrace(msg.data));

  /*
    The end of a sweep -- or of a sweep that was stopped.

    `aborted: true` was in this payload and nothing read it, so a sweep torn
    down part way ended on screen exactly as a finished one did and archived as
    one. It now marks the sweep and every subnet record of it as stopped (the
    archive carries `sweepScopes`, so the report can say so), takes the primary
    subnet's probed figure from the completion's `scanned_count` -- what was
    reached, where the scope event said what was planned -- and tells the
    operator. A HALT has already said all of that; it is not said twice.
  */
  const unsubIntrusionComplete = engineIPC.on('intrusion_complete', (msg: EngineMessage) => {
    /*
      A halted sweep finishing after the next one started. Nothing about the
      current sweep changes, but the halted one's row took its host count at the
      HALT click, before the hosts already on their way were saved; it is
      counted again from what was saved.
    */
    if (fromAnotherSweep(msg)) {
      console.info('[Intrusion] intrusion_complete from an earlier sweep: its host count only');
      recountSessionHosts(String((msg.data as any).session_id))
        .catch(err => console.error('[DB] recountSessionHosts error:', err));
      return;
    }
    const d = (msg.data ?? {}) as any;
    const store = useIntrusionStore.getState();
    const sessionId = store.currentSessionId;
    const hostCount = Object.keys(store.hosts).length;
    if (sessionId) {
      // Recorded as stopped after a HALT too, whose own record this replaces:
      // the engine has since said which subnets finished. And when it never
      // started, which is no more a finished sweep than a stopped one.
      const stopped = d.aborted === true || d.not_started === true || store.sweepAborted;
      completeSession(sessionId, hostCount, sweepEndOf(Object.values(store.sweepScopes), stopped))
        .catch(err => console.error('[DB] completeSession error:', err));
    }
    /*
      A sweep that never started is not a stopped one.

      With no subnet found, or every requested subnet rejected, the engine ends
      the run before probing anything. It said `aborted: true`, so the page
      showed "The last sweep was stopped before it finished" over a sweep that
      had not begun. It now sends `not_started: true` and a reason; an older
      engine's `aborted: true` with nothing scoped, probed or found -- and no
      HALT or error to explain it -- is read the same way.
    */
    const scannedNone = d.scanned_count === undefined || d.scanned_count === null || d.scanned_count === 0;
    const legacyNotStarted = d.aborted === true && !d.error && !store.sweepAborted && scannedNone
      && Object.keys(store.sweepScopes).length === 0 && hostCount === 0;
    if (d.not_started === true || legacyNotStarted) {
      if (d.not_started === true) {
        showEngineToast(
          `The sweep did not start: ${String(d.reason || 'the engine found nothing it could sweep.')}`,
          'error', 9000,
        );
      }
      stopIntrusion();
      return;
    }
    if (d.aborted === true) {
      const alreadySaid = store.sweepAborted;
      const primary = store.targetSubnet;
      const reached = typeof d.scanned_count === 'number' && Number.isFinite(d.scanned_count) ? d.scanned_count : null;
      // Marked first: the stop turns every planned figure into "not recorded",
      // and the completion's figure for the primary subnet is what replaces it.
      store.markSweepAborted();
      /*
        Never a figure below what is already known. A run that failed on an
        exception reported `scanned_count: 0` whatever it had reached, and the
        report then said no address was probed above a list of probed hosts. The
        larger of the restated figure and the completion's is kept, and a figure
        smaller than the hosts found on the subnet is not recorded at all.
      */
      let probed: number | null = null;
      if (primary && reached !== null && store.sweepScopes[primary]) {
        const known = useIntrusionStore.getState().sweepScopes[primary]?.addressesProbed ?? null;
        const figure = known !== null ? Math.max(known, reached) : reached;
        const found = Object.values(store.hosts).filter(h => ipInCidr(h.ip, primary)).length;
        if (figure >= found) {
          store.recordSweepScope({ subnet: primary, addressesProbed: figure, aborted: true });
          probed = figure;
        }
      }
      const probedLine = probed !== null
        ? ` (${probed} address${probed === 1 ? '' : 'es'} probed on ${primary ?? 'the primary subnet'})` : '';
      if (d.error) {
        // The reason, not only the fact: a sweep that failed is not one the operator stopped.
        showEngineToast(
          `The sweep failed before it finished: ${String(d.error)}${probedLine}. `
          + 'The hosts listed are what it reached; an address it never probed says nothing about what is there.',
          'error', 12000,
        );
      } else if (!alreadySaid) {
        showEngineToast(
          `The sweep was stopped before it finished${probedLine}`
          + '. The hosts listed are what it reached; an address it never probed says nothing about what is there.',
          'warning', 9000,
        );
      }
    }
    stopIntrusion();
  });

  const unsubIntrusionError = onSweep('intrusion_error', (msg: EngineMessage) => {
    const data = msg.data as { message: string; fatal?: boolean };
    showEngineToast(`INTRUSION: ${data.message}`, 'error');
    // Some subnets refused while the rest are swept: said, but not the end.
    if (data.fatal !== false) useIntrusionStore.getState().stopIntrusion();
  });

  /**
   * What this machine could sweep, for the Sweep Configurator. Not part of a
   * sweep, so not filtered by session.
   */
  const unsubSweepTargets = engineIPC.on('sweep_targets', (msg: EngineMessage) => {
    const data = msg.data as { targets?: unknown; error?: unknown };
    const targets = Array.isArray(data.targets)
      ? (data.targets as SweepTarget[]).filter(t => t && typeof t.cidr === 'string')
      : [];
    useIntrusionStore.setState({
      sweepTargets: targets,
      sweepTargetsError: typeof data.error === 'string' ? data.error : null,
    });
  });

  return () => {
    unsubSweepTargets();
    unsubIntrusionProgress();
    unsubIntrusionSubnets();
    unsubIntrusionScope();
    unsubIntrusionDiff();
    unsubIntrusionHost();
    unsubVulnScanPersist();
    unsubSmbPersist();
    unsubWebExposureDone();
    unsubWeStart();
    unsubWeFinding();
    unsubWeError();
    unsubTls();
    unsubTlsError();
    unsubVlan();
    unsubTrace();
    unsubIntrusionComplete();
    unsubIntrusionError();
  };
}
