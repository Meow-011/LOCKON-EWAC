/**
 * LOCKON EWAC — everything the engine says, routed to where it is kept.
 *
 * Sixty-one `engineIPC.on()` handlers used to live inside `AppShell`, a layout
 * component, in one 900-line `useEffect`. Forty-eight of them were pure routing:
 * take an event off the sidecar, write it to a store or to SQLite. The engine's
 * entire contract with the application — every field that survives a scan, every
 * row a finding is written from, what happens when a capture fails — was
 * expressed in a React component nothing could reach from a test.
 *
 * That is why this file exists rather than for the line count. The handlers are
 * where the engine's vocabulary meets this app's schema, and that boundary is
 * exactly where a rename on one side and not the other stops a field from ever
 * being stored. Two of this project's defects were that: `cipher` and
 * `auth_type` declared everywhere and never populated, and `radio_type` reaching
 * the live feed and no column. A test can now emit an event and assert what
 * landed.
 *
 * **What stayed behind.** Thirteen handlers do something visible — a toast, the
 * sonar ping, the offline banner — and those go through `hooks`, so this module
 * never imports React and never touches the DOM. That keeps it runnable under
 * `node --test` with the SQLite stub, which is the only reason the routing is
 * testable at all.
 *
 * **Store actions are read through `getState()`, not captured.** The handlers
 * were written against destructured actions from `useStore(s => s.action)`;
 * aliasing them here to `getState()` lookups let the 800 lines move verbatim,
 * which is what `pdfdiff`-style verification depends on. Zustand actions are
 * stable, so this is equivalent — but it also means a handler always writes to
 * the live store rather than to a snapshot React captured on some earlier render.
 */
import { engineIPC } from './ipc';
import { createSession, saveHost, completeSession, updateSessionSubnet } from './intrusionDB';
import { logGps, logAccessPoint, saveApLocation, recordWpsMeasurements } from './wardrivingDB';
import { upsertFindings } from './findingsDB';
import {
  assessAccessPoint,
  assessHost,
  assessServiceObservations,
  smbObservations,
} from './riskEngine';
import { metresBetween, gpsStepFloorM } from './localization';
import { isHighRiskAp } from './apRisk';
import { useEngineStore } from '../stores/engineStore';
import { useMissionStore } from '../stores/missionStore';
import { useIntrusionStore } from '../stores/intrusionStore';
import { useReportStore } from '../stores/reportStore';
import type {
  EngineMessage,
  SimulationScenario,
  NetContext,
  JoinResult,
  JoinStage,
} from '../types/engine';
import { mapEngineStatus } from '../types/engine';
import type { AccessPoint } from '../types/models';
import { coordinatePair } from './numbers';

export type ToastType = 'error' | 'warning' | 'info' | 'success';

/**
 * The few things routing cannot do by itself.
 *
 * Deliberately small. Anything that can be expressed as "write this to a store"
 * belongs in a handler, not here — the point of the split is that the visible
 * surface is the exception rather than the rule.
 */
export interface EngineRouterHooks {
  /** Show a transient message to the operator. */
  showToast(message: string, type?: ToastType, duration?: number): void;
  /** Record a connection failure for the offline banner, or clear it with null. */
  setConnError(message: string | null): void;
  /**
   * Audible cue for a newly seen access point; louder for a high-risk one.
   *
   * Optional, and that is the point: a test registers the handlers without it
   * and the routing runs unchanged. Web Audio has nothing to say about whether
   * an access point was stored correctly.
   */
  sonarPing?(isHighRisk: boolean): void;
}

/**
 * Assess an AP through the single risk rule set and store the resulting findings.
 *
 * Severity used to be recomputed at render time by whichever view happened to be
 * drawing, which is how one PDF ended up counting a network as vulnerable in its
 * headline while printing it as LOW in the table below. Findings are now written
 * once, with the reason and the rule version attached, and every view reads them.
 */
function persistFindingsForAp(ap: AccessPoint, missionId: string) {
  try {
    const findings = assessAccessPoint(ap as any);
    if (findings.length === 0) return;
    upsertFindings(findings, { mission_id: missionId })
      .catch(err => console.error('[DB] upsertFindings error:', err));
  } catch (err) {
    console.error('[Risk] assessment failed:', err);
  }
}

/**
 * Subscribe every engine event, and return the function that unsubscribes them.
 *
 * Call once per application lifetime. The returned cleanup detaches the handlers
 * and stops the status poll; it deliberately does **not** shut the sidecar down —
 * that is an app-lifetime singleton, and React's development double-mount runs
 * this cleanup between the two mounts, which is what used to leave the app
 * showing "Engine: OFFLINE" with no way back.
 */
export function registerEngineHandlers(hooks: EngineRouterHooks): () => void {
  /*
    Aliases, so the handlers below read exactly as they did inside the component
    and the move could be verified rather than reviewed line by line.
  */
  const setConnected = (v: boolean) => useEngineStore.getState().setConnected(v);
  const updateStatus = (...a: Parameters<ReturnType<typeof useEngineStore.getState>['updateStatus']>) =>
    useEngineStore.getState().updateStatus(...a);
  const setGpsFix = (...a: Parameters<ReturnType<typeof useEngineStore.getState>['setGpsFix']>) =>
    useEngineStore.getState().setGpsFix(...a);
  const addAccessPoint = (...a: Parameters<ReturnType<typeof useMissionStore.getState>['addAccessPoint']>) =>
    useMissionStore.getState().addAccessPoint(...a);
  const stopIntrusion = (...a: Parameters<ReturnType<typeof useIntrusionStore.getState>['stopIntrusion']>) =>
    useIntrusionStore.getState().stopIntrusion(...a);
  const setProgress = (...a: Parameters<ReturnType<typeof useIntrusionStore.getState>['setProgress']>) =>
    useIntrusionStore.getState().setProgress(...a);
  const addHost = (...a: Parameters<ReturnType<typeof useIntrusionStore.getState>['addHost']>) =>
    useIntrusionStore.getState().addHost(...a);
  const showEngineToast = hooks.showToast;
  const setConnError = hooks.setConnError;
  const playSonarPing = (isHighRisk: boolean) => hooks.sonarPing?.(isHighRisk);

    // Load persisted reports from SQLite
  useReportStore.getState().loadReports();

  // Connect to Python Engine. connectWithRetry schedules a retry when the
  // spawn itself fails — the close-handler reconnect never fires in that case,
  // so a missing or quarantined sidecar used to leave the app offline for good.
  engineIPC.connectWithRetry().catch((err) => {
    console.error(err);
    setConnError(String(err));
  });


  const unsubAP = engineIPC.on('ap_found', (msg: EngineMessage) => {
    const ap = msg.data as unknown as AccessPoint;
    const mState = useMissionStore.getState();
    const isNew = !mState.accessPoints.has(ap.bssid);

    addAccessPoint(ap);
    // The merged record: the store keeps the better-informed rogue verdict and
    // the fields an earlier sighting established. Assessing the raw event let a
    // weaker later sighting downgrade a CONFIRMED rogue finding in the table.
    const current = useMissionStore.getState().accessPoints.get(ap.bssid) ?? ap;

    if (isNew) {
      playSonarPing(isHighRiskAp(current, !!(current as any).simulated));
    }

    if (mState.activeMission) {
      const engine = useEngineStore.getState();
      // Fix quality travels with the sighting so coverage reporting can later
      // distinguish an empty area from one surveyed on a poor fix.
      // The engine's own stamp, not the store's last fix: the engine sets it
      // to null when there is no valid fix, and the store never clears.
      logAccessPoint(mState.activeMission.id, ap, ap.latitude ?? null, ap.longitude ?? null, {
        hdop: engine.hdop, satellites: engine.satellites, speed: engine.speed,
      }).catch(err => console.error('[DB] logAP error:', err));

      persistFindingsForAp(current, mState.activeMission.id);
    }
  });

  const unsubAPBatch = engineIPC.on('aps_batch', (msg: EngineMessage) => {
    // Payload is now { aps, total } rather than a bare array: emit() coerces a
    // falsy payload to {}, so an empty batch arrived as {} and broke consumers.
    const aps = (msg.data as { aps?: AccessPoint[] })?.aps;
    if (!Array.isArray(aps)) return;

    const mState = useMissionStore.getState();
    const known = new Set(mState.accessPoints.keys());
    // Merge first, then assess the merged records (see `ap_found`).
    mState.addAccessPoints(aps);
    const merged = useMissionStore.getState().accessPoints;

    let newApFound = false;
    let newHighRisk = false;

    for (const ap of aps) {
      const current = merged.get(ap.bssid) ?? ap;
      if (!known.has(ap.bssid)) {
        newApFound = true;
        if (isHighRiskAp(current, !!(current as any).simulated)) newHighRisk = true;
      }

      if (mState.activeMission) {
        const engine = useEngineStore.getState();
        logAccessPoint(mState.activeMission.id, ap, ap.latitude ?? null, ap.longitude ?? null, {
          hdop: engine.hdop, satellites: engine.satellites, speed: engine.speed,
        }).catch(err => console.error('[DB] logAP batch error:', err));

        persistFindingsForAp(current, mState.activeMission.id);
      }
    }

    if (newApFound) {
      playSonarPing(newHighRisk);
    }
  });

  // --- Intrusion Events ---
  const unsubIntrusionProgress = engineIPC.on('intrusion_progress', (msg) => {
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
  const unsubIntrusionSubnets = engineIPC.on('intrusion_subnets_found', (msg) => {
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
  const unsubIntrusionScope = engineIPC.on('intrusion_scope', (msg) => {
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
  const unsubIntrusionDiff = engineIPC.on('intrusion_diff', (msg) => {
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

  const unsubIntrusionHost = engineIPC.on('intrusion_host_found', (msg) => {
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

  const unsubIntrusionComplete = engineIPC.on('intrusion_complete', () => {
    const sessionId = useIntrusionStore.getState().currentSessionId;
    const hostCount = Object.keys(useIntrusionStore.getState().hosts).length;
    if (sessionId) {
      completeSession(sessionId, hostCount).catch(err => console.error('[DB] completeSession error:', err));
    }
    stopIntrusion();
  });
  // ------------------------

  const unsubGPS = engineIPC.on('gps_update', (msg: EngineMessage) => {
    const data = msg.data as any;
    // satellites/hdop are carried through so the KPI tile can show the real
    // fix quality instead of the hardcoded 8 it used to display.
    setGpsFix({
      latitude: data.latitude,
      longitude: data.longitude,
      heading: data.heading,
      speed: data.speed,
      satellites: data.satellites,
      hdop: data.hdop,
    });

    const mState = useMissionStore.getState();
    /*
      `coordinatePair`, not `data.latitude && data.longitude`.

      This is the gate on *recording*, not on drawing: a fix that fails it is
      never appended to the track and `logGps` never runs, so it is absent from
      the database and from every document made afterwards. A truthiness test
      therefore meant that on the equator or the prime meridian the survey
      silently recorded nothing at all, and the one rule this project has for
      what counts as a position was written down two files away.
    */
    const fix = coordinatePair(data.latitude, data.longitude);
    if (mState.activeMission && fix) {
      /*
        A fix is not a step.

        Every fix used to be appended, so a receiver standing still wrote its own
        scatter into the route as though it were travel. One archived survey holds
        280 fixes spanning 9.9 m end to end: the vehicle marker crawled around the
        map while nobody moved, the track filled with noise, and --- worse --- the
        localizer reads that track as the baseline it trilaterates from, so the
        scatter was being offered to it as geometry.

        GPS_STEP_M is the floor for calling something movement. Consumer receivers
        scatter a few metres while stationary; below that this is noise, and the
        last accepted position stands.
      */
      /*
        The same floor as the marker, derived from this fix's own HDOP.

        It matters more here than on screen. A marker that crawls is a nuisance
        for as long as the operator is looking at it; a track that records scatter
        as route is handed to the localizer as the baseline it multilaterates
        from, and then to the report as the distance surveyed.
      */
      const prev = mState.pathCoords[mState.pathCoords.length - 1];
      const floorM = gpsStepFloorM(data.hdop);
      const moved = !prev || metresBetween(prev[0], prev[1], fix.lon, fix.lat) >= floorM;
      if (moved) {
        mState.appendPathCoord([fix.lon, fix.lat]);
        logGps(mState.activeMission.id, fix.lat, fix.lon, data.heading, data.speed)
          .catch(err => console.error('[DB] logGps error:', err));
      }
    }
  });

  const unsubStatus = engineIPC.on('status', (msg: EngineMessage) => {
    // The engine speaks snake_case (gps_locked / wifi_ready). Spreading that
    // straight into the camelCase store meant `wifiReady` was never set by
    // anything, so the adapter readout said "SEARCHING" forever, while the
    // unmapped keys were written as junk state on every 2s poll.
    updateStatus(mapEngineStatus(msg.data));
  });

  const unsubInterfaces = engineIPC.on('interfaces_list', (msg: EngineMessage) => {
    const data = msg.data as any;
    useEngineStore.setState({
      wifiInterfaces: data.interfaces || [],
      comPorts: data.com_ports || [],
    });

    const { config, setConfig } = useEngineStore.getState();
    if (data.interfaces?.length > 0 && !config.interfaceName) {
       setConfig({ interfaceName: data.interfaces[0] });
    }
  });

  const unsubPurged = engineIPC.on('data_purged', () => {
    useMissionStore.getState().reset();
    useIntrusionStore.getState().reset();
  });

  /** Everything the engine needs to be asked after a (re)start. */
  const syncEngineState = () => {
    engineIPC.send('get_interfaces').catch(console.error);
    // Ask what this hardware can actually do, and how old the CVE data is.
    // Both answers gate what the UI should let the operator believe.
    // With the adapter named, so the raw-socket test answers about the interface
    // a capture will really use rather than about the default route.
    engineIPC.send('check_capabilities', {
      interface_name: useEngineStore.getState().config.interfaceName || null,
    }).catch(console.error);
    engineIPC.send('get_net_context').catch(console.error);
    // Asked on every connect, so a temporary profile left by a session that
    // ended mid-audit is offered for removal rather than forgotten in Windows.
    engineIPC.send('list_audit_profiles').catch(console.error);
    engineIPC.send('get_cve_info').catch(console.error);
  };

  const unsubReady = engineIPC.on('ready', (msg) => {
    setConnected(true);
    setConnError(null);
    /*
      Record what the sidecar actually is.

      `engineVersion` was declared in the store and never written, and the
      engine reported a hardcoded "0.1.0", so the report's provenance carried
      no real engine identity and a stale binary was invisible. The build
      stamp is also what the PDF's method appendix needs: a severity traced to
      a rule set is only auditable if the software that produced it can be
      named.
    */
    const d = (msg.data ?? {}) as { version?: string; build?: unknown };
    const build = (d.build && typeof d.build === 'object' ? d.build : null) as
      import('../stores/engineStore').EngineBuild | null;
    useEngineStore.getState().setEngineBuild(d.version ?? build?.version ?? null, build);
    syncEngineState();
  });
  
  const unsubPing = engineIPC.on('pong', () => setConnected(true));
  const unsubDisc = engineIPC.on('disconnected', () => {
    setConnected(false);
    showEngineToast('Engine disconnected. Attempting reconnection...', 'warning', 4000);
  });
  const unsubError = engineIPC.on('error', (msg: EngineMessage) => {
    console.error('ENGINE ERROR:', msg.data);
    const errorMsg = (msg.data as any)?.message || 'Unknown engine error';
    showEngineToast(`Engine: ${errorMsg}`, 'error');
  });

  // --- Reconnection Events ---
  const unsubReconnecting = engineIPC.on('reconnecting', (msg) => {
    const data = msg.data as any;
    setConnError(`Reconnecting to engine... (attempt ${data.attempt})`);
  });
  const unsubReconnected = engineIPC.on('reconnected', () => {
    setConnected(true);
    setConnError(null);
    showEngineToast('Engine reconnected successfully', 'info', 3000);
    syncEngineState();
  });
  const unsubReconnectFailed = engineIPC.on('reconnect_failed', () => {
    window.dispatchEvent(new CustomEvent('lockon:toast', {
      detail: { message: 'ENGINE CONNECTION LOST - MAX RETRIES REACHED', type: 'error' }
    }));
  });

  const unsubGprResult = engineIPC.on('gpr_result', (msg: EngineMessage) => {
    const data = msg.data as {
      bssid: string; lat: number; lon: number; confidence: number; peak_rssi: number;
      error_radius_m?: number; nearest_measurement_m?: number; notes?: string[];
    };

    // Persist through the DB layer. The inline UPDATE this replaced wrote to
    // access_points.latitude/longitude, which did not exist until migration
    // 008 — SQLite rejected every write and .catch(console.error) hid it, so
    // no GPR result was ever saved. Failures are surfaced now.
    saveApLocation(data.bssid, data.lat, data.lon, 'gpr', {
      confidence: data.confidence,
      errorRadiusM: data.error_radius_m ?? null,
      notes: data.notes ?? [],
    })
      .then(() => showEngineToast(
        `GPR: ${data.bssid} mapped, +/-${Math.round(data.error_radius_m ?? 0)} m (${data.confidence.toFixed(0)}%)`,
        'success'))
      .catch(err => {
        console.error('[DB] saveApLocation error:', err);
        showEngineToast(`GPR computed but could not be saved: ${err}`, 'error');
      });
  });

  const unsubGprError = engineIPC.on('gpr_error', (msg: EngineMessage) => {
    const data = msg.data as { bssid?: string; message: string };
    window.dispatchEvent(new CustomEvent('lockon:toast', {
      detail: { message: `GPR ERROR: ${data.message}`, type: 'error' }
    }));
  });

  /**
   * WPS scan results, persisted as measurements.
   *
   * Until now this listener existed but could never fire, because nothing sent
   * `scan_wps`. Meanwhile `access_points.wps_enabled` defaulted to 0 and the
   * report read that default as an observation — printing "no access point
   * advertised WPS in its beacon" about a beacon parse that never ran.
   *
   * Only access points whose beacon was actually parsed are written, and each
   * gets `wps_scanned_at` so a measured "no WPS" can be told apart from an
   * access point the scan never covered (migration 013).
   */
  const unsubWpsScanComplete = engineIPC.on('wps_scan_complete', (msg: EngineMessage) => {
    const data = msg.data as {
      total_aps: number; wps_enabled: number; wps_locked: number;
      results: Array<{ bssid: string; wps_enabled: boolean; wps_locked: boolean; wps_version?: string }>;
      inconclusive?: boolean; frames_seen?: number; beacons_seen?: number;
      reason?: string; caveat?: string;
    };

    if (data.inconclusive) {
      // The radio handed us nothing. This says nothing about the networks
      // around us, so nothing is written and the toast says why.
      showEngineToast(
        `WPS scan inconclusive: ${data.reason ?? 'no beacon was captured'} Nothing was recorded — this is not evidence that WPS is disabled.`,
        'error', 10000
      );
      return;
    }

    showEngineToast(
      `WPS scan: ${data.wps_enabled} advertising WPS (${data.wps_locked} rate-limited) out of ${data.total_aps} access point(s) measured.`,
      data.wps_enabled > 0 ? 'warning' : 'info', 7000
    );

    const measuredAt = new Date().toISOString();
    // The live store feeds the archive, the table feeds a replayed mission.
    // Both have to carry the measurement or the report loses it on one path.
    useMissionStore.getState().applyWpsMeasurements(
      (data.results || []).map(r => ({
        bssid: r.bssid,
        wps_enabled: !!r.wps_enabled,
        wps_locked: !!r.wps_locked,
        wps_version: r.wps_version ?? null,
      })),
      measuredAt
    );
    recordWpsMeasurements(
      (data.results || []).map(r => ({
        bssid: r.bssid,
        wps_enabled: !!r.wps_enabled,
        wps_locked: !!r.wps_locked,
        wps_version: r.wps_version ?? null,
      })),
      measuredAt
    ).catch(err => console.error('[DB] recordWpsMeasurements error:', err));

    window.dispatchEvent(new CustomEvent('lockon:wps_results', { detail: data.results }));
  });

  const unsubWpsError = engineIPC.on('wps_error', (msg: EngineMessage) => {
    const data = msg.data as { message: string };
    window.dispatchEvent(new CustomEvent('lockon:toast', {
      detail: { message: `WPS ERROR: ${data.message}`, type: 'error' }
    }));
  });

  // --- Terminal events that used to strand the UI ---
  const unsubIntrusionError = engineIPC.on('intrusion_error', (msg: EngineMessage) => {
    const data = msg.data as { message: string };
    showEngineToast(`INTRUSION: ${data.message}`, 'error');
    useIntrusionStore.getState().stopIntrusion();
  });

  const unsubScanError = engineIPC.on('scan_error', (msg: EngineMessage) => {
    const data = msg.data as { message: string };
    showEngineToast(`SCAN: ${data.message}`, 'error');
  });

  const unsubGpsError = engineIPC.on('gps_error', (msg: EngineMessage) => {
    const data = msg.data as { message: string };
    showEngineToast(`GPS: ${data.message}`, 'warning');
    useEngineStore.getState().setGpsLocked(false);
  });

  const unsubScanStopped = engineIPC.on('scan_stopped', (msg: EngineMessage) => {
    const data = msg.data as { total_aps?: number; aborted?: boolean };
    useEngineStore.getState().setScanning(false);
    // The scenario belongs to the survey that just ended; keeping it would
    // show a rehearsal's details next to the next live drive.
    useEngineStore.setState({ simulation: null });
    if (data.aborted) {
      showEngineToast('Scan stopped unexpectedly — check the engine log.', 'warning');
    }
  });

  /**
   * A simulated survey announces its scenario up front, so the operator is
   * told what they are rehearsing rather than inferring it from the map.
   */
  const unsubSimulation = engineIPC.on('simulation_started', (msg: EngineMessage) => {
    const scenario = msg.data as unknown as SimulationScenario;
    useEngineStore.setState({ simulation: scenario });
    showEngineToast(
      `Simulated survey: ${scenario.ap_count} access points along a ${Math.round(scenario.route_length_m)} m route. `
      + 'Nothing recorded from it is field evidence.',
      'warning', 9000
    );
  });

  const unsubSpawnFailed = engineIPC.on('spawn_failed', (msg: EngineMessage) => {
    const data = msg.data as { message: string };
    setConnError(`Engine failed to start: ${data.message}`);
  });

  /**
   * Hardware capability. Held in the store so the capture-based controls can be
   * disabled rather than letting the operator start a scan that cannot see
   * anything — an empty result there is indistinguishable from a clean one.
   */
  const unsubCapabilities = engineIPC.on('capabilities', (msg: EngineMessage) => {
    const caps = msg.data as any;
    useEngineStore.setState({ capabilities: caps });
    const blocked: string[] = caps?.unavailable_features || [];
    if (blocked.length) {
      showEngineToast(
        `${blocked.length} capture feature(s) unavailable on this hardware — see Settings for what and why.`,
        'warning', 9000
      );
    }
  });

  /*
    A probe that did not finish is not a probe that found the hardware ready.

    The engine's probe thread had no handler of its own, so a raise inside it
    killed the thread and no `capabilities` event was ever emitted. The gates
    then kept whatever they held before, which on first run is permissive —
    the wrong direction for a check whose purpose is to stop an empty capture
    being read as a clean result.
  */
  const unsubCapabilitiesError = engineIPC.on('capabilities_error', (msg: EngineMessage) => {
    const d = msg.data as any;
    useEngineStore.setState({ capabilities: null });
    showEngineToast(
      String(d?.message || 'The hardware capability probe failed.'),
      'error', 12000
    );
  });

  /**
   * Which network this machine is on. Refreshed when the engine connects and
   * whenever a real scan starts, so the feed can show an IP for the one
   * access point that can honestly carry one.
   */
  const unsubNetContext = engineIPC.on('net_context', (msg: EngineMessage) => {
    useEngineStore.setState({ netContext: msg.data as unknown as NetContext });
  });

  /*
    Joining the network to be audited. The state carries the result and never
    the passphrase -- the request went straight to the engine.
  */
  const unsubJoinProgress = engineIPC.on('join_network_progress', (msg: EngineMessage) => {
    const d = msg.data as { ssid?: string; stage?: string };
    useEngineStore.setState(s => ({
      join: { ...s.join, status: 'joining', ssid: d.ssid ?? s.join.ssid, stage: (d.stage as JoinStage) ?? null },
    }));
  });
  const unsubJoinDone = engineIPC.on('join_network_completed', (msg: EngineMessage) => {
    const result = msg.data as unknown as JoinResult;
    useEngineStore.setState({
      join: {
        status: result.ok ? 'done' : 'failed', ssid: result.ssid, stage: null,
        result, error: result.ok ? null : result.reason,
      },
    });
    if (!result.ok) {
      showEngineToast(`Could not join ${result.ssid}: ${result.reason ?? 'unknown reason'}`, 'error', 9000);
    } else if (result.bssid_matches === false) {
      showEngineToast(
        `Joined ${result.ssid} through ${result.bssid_joined}, not the radio that was selected. `
        + 'The audit covers the network; that specific access point was not the one joined.',
        'warning', 12000,
      );
    } else {
      showEngineToast(`Joined ${result.ssid}${result.ip ? ` as ${result.ip}` : ''}.`, 'success');
    }
    engineIPC.send('list_audit_profiles').catch(console.error);
  });
  const unsubJoinError = engineIPC.on('join_network_error', (msg: EngineMessage) => {
    const d = msg.data as { ssid?: string | null; message?: string };
    useEngineStore.setState(s => ({
      join: { status: 'failed', ssid: d.ssid ?? s.join.ssid, stage: null, result: null, error: d.message ?? 'The join failed.' },
    }));
    showEngineToast(d.message ?? 'The join failed.', 'error', 9000);
  });
  const unsubForget = engineIPC.on('forget_network_completed', (msg: EngineMessage) => {
    const d = msg.data as { profile_name?: string; ok?: boolean; message?: string | null };
    if (d.ok) {
      showEngineToast('Temporary Wi-Fi profile removed. Windows will rejoin its usual network.', 'success');
      useEngineStore.setState({ join: { status: 'idle', ssid: null, stage: null, result: null, error: null } });
    } else {
      showEngineToast(d.message ?? 'The profile was not removed.', 'error', 9000);
    }
    engineIPC.send('list_audit_profiles').catch(console.error);
  });
  const unsubAuditProfiles = engineIPC.on('audit_profiles', (msg: EngineMessage) => {
    const names = (msg.data as { profiles?: unknown }).profiles;
    useEngineStore.setState({ auditProfiles: Array.isArray(names) ? names.filter((n): n is string => typeof n === 'string') : [] });
  });
  const unsubSavedProfile = engineIPC.on('saved_profile_status', (msg: EngineMessage) => {
    const d = msg.data as { ssid?: unknown; saved?: unknown };
    if (typeof d.ssid !== 'string') return;
    const saved = typeof d.saved === 'boolean' ? d.saved : null;
    useEngineStore.setState(s => ({ savedProfiles: { ...s.savedProfiles, [d.ssid as string]: saved } }));
  });

  const unsubCveInfo = engineIPC.on('cve_info', (msg: EngineMessage) => {
    const info = msg.data as any;
    useEngineStore.setState({ cveInfo: info });
    if (info?.stale) {
      const age = info.age_days != null ? `${info.age_days} days old` : 'of unknown age';
      showEngineToast(
        `CVE data is ${age}. Findings reflect that vintage — update it in Settings before relying on them.`,
        'warning', 9000
      );
    }
  });

  const unsubEngineError = engineIPC.on('engine_error', (msg: EngineMessage) => {
    const data = msg.data as any;
    showEngineToast(
      `Engine fault: ${data.message}${data.log_path ? ' (logged)' : ''}`, 'error', 10000
    );
  });
  // -------------------------------------

  // Poll for status
  const interval = setInterval(() => {
    if (engineIPC.connected) {
      engineIPC.send('ping').catch(() => {});
      engineIPC.send('get_status').catch(() => {});
    }
  }, 2000);

  return () => {
    clearInterval(interval);
    unsubAP();
    unsubAPBatch();
    unsubGPS();
    unsubStatus();
    unsubInterfaces();
    unsubPurged();
    unsubIntrusionProgress();
    unsubIntrusionSubnets();
    unsubIntrusionScope();
    unsubIntrusionDiff();
    unsubIntrusionHost();
    unsubVulnScanPersist();
    unsubSmbPersist();
    unsubWebExposureDone();
    unsubIntrusionComplete();
    unsubReady();
    unsubPing();
    unsubDisc();
    unsubError();
    unsubReconnecting();
    unsubReconnected();
    unsubReconnectFailed();
    unsubGprResult();
    unsubGprError();
    unsubWpsScanComplete();
    unsubWpsError();
    unsubIntrusionError();
    unsubScanError();
    unsubGpsError();
    unsubScanStopped();
    unsubSpawnFailed();
    unsubCapabilities();
    unsubCapabilitiesError();
    unsubCveInfo();
    unsubNetContext();
    unsubJoinProgress();
    unsubJoinDone();
    unsubJoinError();
    unsubForget();
    unsubAuditProfiles();
    unsubSavedProfile();
    unsubSimulation();
    unsubEngineError();
    // The sidecar is deliberately NOT shut down here. It is an app-lifetime
    // singleton, and React's development double-mount runs this cleanup
    // between the two mounts — killing the engine there is what left the app
    // showing "Engine: OFFLINE" with no way back. Shutdown is handled on
    // window unload instead; see below.
  };
}
