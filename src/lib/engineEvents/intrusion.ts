/**
 * The LAN audit: a sweep's progress, scope, hosts and diff, and the
 * inspections whose results are persisted as they finish.
 *
 * Registered by `registerEngineHandlers` in `src/lib/engineRouter.ts`, which
 * documents the contract every handler here keeps.
 */
import { engineIPC } from '../ipc';
import { createSession, saveHost, completeSession, updateSessionSubnet } from '../intrusionDB';
import { upsertFindings } from '../findingsDB';
import { assessHost, assessServiceObservations, smbObservations } from '../riskEngine';
import { useEngineStore } from '../../stores/engineStore';
import { useIntrusionStore } from '../../stores/intrusionStore';
import { useAuditResultsStore } from '../../stores/auditResultsStore';
import type { EngineMessage } from '../../types/engine';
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
    const { progress, scanned, total } = msg.data as any;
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
    const activeSsid = store.activeSsid;
    if (sessionId && primary) {
      const ssidContext = activeSsid ? ` [${activeSsid}]` : '';
      // Create the session if the page has not already done so, then record
      // the subnet it resolved to.
      createSession(sessionId, primary, store.currentScanMode,
                    useEngineStore.getState().config.emulateHardware)
        .catch(() => { /* already exists — the update below is what matters */ })
        .finally(() => {
          updateSessionSubnet(sessionId, primary + ssidContext).catch(console.error);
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
  const unsubIntrusionScope = onSweep('intrusion_scope', (msg) => {
    const d = msg.data as any;
    if (!d?.subnet) return;
    const inRange = Number(d.addresses_in_range) || 0;
    const probed = Number(d.addresses_probed) || 0;
    const neverSwept = Number(d.addresses_never_swept) || 0;
    useIntrusionStore.getState().recordSweepScope({
      subnet: String(d.subnet),
      addressesInRange: inRange,
      addressesProbed: probed,
      skippedByArpFilter: Number(d.skipped_by_arp_filter) || 0,
      addressesNeverSwept: neverSwept,
      arpReadError: d.arp_read_error ? String(d.arp_read_error) : null,
      scanMode: String(d.scan_mode ?? ''),
      discovery: String(d.discovery ?? ''),
      caveat: String(d.caveat ?? ''),
    });
    // Surface a materially narrow sweep at the moment it happens, not only in
    // the export. Probing nothing at all is the case that most needs saying:
    // it is what an ARP read failure looks like from here.
    // The ARP read failing is the most consequential thing that can go wrong
    // in a sweep and the least visible: the pre-filter decides what gets
    // probed, so a failed read silently narrows a /24 to two addresses and
    // the run still completes looking normal. It leads.
    if (d.arp_read_error) {
      showEngineToast(
        `${d.subnet}: the ARP table could not be read (${d.arp_read_error}). Only a fallback sample was probed — treat this subnet as unsurveyed, not quiet. DEEP mode ignores the pre-filter.`,
        'error', 12000
      );
    } else if (inRange > 0 && probed === 0) {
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
    } else if (inRange > 0 && probed < inRange / 4) {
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

  const unsubIntrusionComplete = onSweep('intrusion_complete', () => {
    const sessionId = useIntrusionStore.getState().currentSessionId;
    const hostCount = Object.keys(useIntrusionStore.getState().hosts).length;
    if (sessionId) {
      completeSession(sessionId, hostCount).catch(err => console.error('[DB] completeSession error:', err));
    }
    stopIntrusion();
  });

  const unsubIntrusionError = onSweep('intrusion_error', (msg: EngineMessage) => {
    const data = msg.data as { message: string; fatal?: boolean };
    showEngineToast(`INTRUSION: ${data.message}`, 'error');
    // Some subnets refused while the rest are swept: said, but not the end.
    if (data.fatal !== false) useIntrusionStore.getState().stopIntrusion();
  });

  return () => {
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
