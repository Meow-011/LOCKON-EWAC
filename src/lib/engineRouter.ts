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
 *
 * **Where the handlers are.** This file keeps the connection's own events --
 * ready, pong, disconnect, reconnect, status, capabilities, CVE data -- and the
 * status poll. The rest are registered from `src/lib/engineEvents/`, one file
 * per subject: `survey.ts`, `intrusion.ts`, `network.ts`, `passive.ts`.
 */
import { engineIPC } from './ipc';
import { ENGINE_LOG_PATH } from './constants';
import { withFullStop } from './sentence';
import { ipInCidr } from './cidr';
import { useEngineStore } from '../stores/engineStore';
import { useMissionStore } from '../stores/missionStore';
import { useIntrusionStore } from '../stores/intrusionStore';
import { useAuditResultsStore } from '../stores/auditResultsStore';
import { useReportStore } from '../stores/reportStore';
import { usePassiveSigintStore } from '../stores/passiveSigintStore';
import { completeSession } from './intrusionDB';
import { sweepEndOf } from './sweepCompare';
import { noteClock, recordMissionEvent } from './wardrivingDB';
import type { EngineMessage } from '../types/engine';
import { mapEngineStatus } from '../types/engine';
import { routerContext, type EngineRouterHooks } from './engineEvents/context';
import { registerSurveyEvents, noteEngineError } from './engineEvents/survey';
import { forgetWifiFaults } from './engineEvents/wifiFaults';
import { askStatus, engineAnswered, engineIsReady, engineLost, engineStopped, resumeIfPending, resumePending } from './surveyControl';
import { registerScanHealthEvents } from './engineEvents/scanHealth';
import { registerIntrusionEvents } from './engineEvents/intrusion';
import { registerNetworkEvents } from './engineEvents/network';
import { registerPassiveEvents } from './engineEvents/passive';

export type { ToastType, EngineRouterHooks } from './engineEvents/context';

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
  const ctx = routerContext(hooks);
  const { setConnected, updateStatus, showEngineToast, setConnError } = ctx;

    // Load persisted reports from SQLite
  useReportStore.getState().loadReports();

  // Connect to Python Engine. connectWithRetry schedules a retry when the
  // spawn itself fails — the close-handler reconnect never fires in that case,
  // so a missing or quarantined sidecar used to leave the app offline for good.
  engineIPC.connectWithRetry().catch((err) => {
    console.error(err);
    setConnError(String(err));
  });


  const unsubStatus = engineIPC.on('status', (msg: EngineMessage) => {
    // The engine speaks snake_case (gps_locked / wifi_ready). Spreading that
    // straight into the camelCase store meant `wifiReady` was never set by
    // anything, so the adapter readout said "SEARCHING" forever, while the
    // unmapped keys were written as junk state on every 2s poll.
    const status = mapEngineStatus(msg.data);
    // Asked before a start or stop the engine has still to take, it is about the run before.
    if (engineAnswered('status') !== null) delete status.scanning;
    updateStatus(status);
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
    useAuditResultsStore.getState().clear();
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
    engineIsReady(showEngineToast);
  });

  const unsubPing = engineIPC.on('pong', () => setConnected(true));

  const unsubDisc = engineIPC.on('disconnected', () => {
    setConnected(false);
    /*
      Whatever the engine was running ended with it.

      The replacement process knows nothing of the old one's sweep and never
      sends `intrusion_complete`, so the LAN AUDIT page stayed on HALT SCAN with
      its progress frozen, and the session row was never completed. The hosts
      found so far are kept and marked as an interrupted sweep, the same as
      after a reload; the passive capture is shown stopped.
    */
    const lan = useIntrusionStore.getState();
    const sweepCut = lan.isActive;
    if (sweepCut) {
      if (lan.currentSessionId) {
        completeSession(lan.currentSessionId, Object.keys(lan.hosts).length,
                        sweepEndOf(Object.values(lan.sweepScopes), true))
          .catch(err => console.error('[DB] completeSession error:', err));
      }
      useIntrusionStore.setState({ isActive: false, interrupted: true });
      // Cut short is stopped as far as coverage goes: what was probed before
      // the disconnect is all there is, and the archive has to say so.
      useIntrusionStore.getState().markSweepAborted();
      /*
        No restated scope and no completion will come, so every planned figure
        stays "not recorded" -- except the primary subnet's, which the last
        progress event counted. That count is what had been probed by then.
      */
      const primary = lan.targetSubnet;
      // Not below the hosts it found there: progress is sent in steps, so the
      // last count can trail the hosts already listed.
      const found = primary ? Object.values(lan.hosts).filter(h => ipInCidr(h.ip, primary)).length : 0;
      if (primary && lan.sweepScopes[primary] && lan.totalCount > 0 && lan.scannedCount > 0
          && lan.scannedCount >= found) {
        useIntrusionStore.getState().recordSweepScope({
          subnet: primary, addressesProbed: lan.scannedCount, aborted: true,
        });
      }
    }
    if (usePassiveSigintStore.getState().isActive) {
      usePassiveSigintStore.getState().setActive(false);
    }
    /*
      Every other run the old engine owned ends here too.

      Each was cleared only by its own completion event, which the replacement
      never sends, so CONNECT & AUDIT sat on CONNECTING… and a web exposure run
      on its spinner with no way back but a reload. Runs held by a page (the
      inspections, the CVE update) end themselves on the same event.
    */
    const cut: string[] = sweepCut ? ['the LAN sweep'] : [];
    /*
      A survey that was recording stops too: the replacement engine starts idle.
      It is written down as SCAN_ABORTED, so the report says why the stretch is
      empty, the route is not joined across it, and the top bar shows PAUSED
      with RESUME rather than SCANNING and the last fix. It is resumed once the
      replacement is ready (`surveyControl.ts`), and the toast says which.
    */
    const engine = useEngineStore.getState();
    const mission = useMissionStore.getState().activeMission;
    const surveyNext = engineStopped(engine.scanning);
    forgetWifiFaults();
    if (engine.scanning) {
      engine.setScanning(false);
      if (mission) {
        recordMissionEvent(mission.id, 'SCAN_ABORTED',
          'The engine stopped while the survey was recording; nothing was recorded until it was resumed.')
          .catch(err => console.error('[DB] recordMissionEvent error:', err));
        useMissionStore.getState().notePathPause();
        cut.push('the survey');
      }
    }
    engine.setGpsLocked(false);
    const join = useEngineStore.getState().join;
    if (join.status === 'joining') {
      useEngineStore.setState({ join: {
        ...join, status: 'failed', stage: null,
        error: 'The engine disconnected before the join finished. Windows may or may not have joined '
          + `${join.ssid ?? 'the network'}; check the Wi-Fi connection before auditing.`,
      } });
      cut.push(`the join to ${join.ssid ?? 'the network'}`);
    }
    const webCut = useAuditResultsStore.getState().interruptWebExposure(
      'The engine disconnected before this check finished; nothing was concluded. Run it again.');
    if (webCut > 0) cut.push(webCut === 1 ? 'a web exposure check' : `${webCut} web exposure checks`);
    const lost = cut.length
      ? `Engine disconnected; ${cut.join(', ')} ${cut.length === 1 ? 'was' : 'were'} interrupted. Attempting reconnection...`
      : 'Engine disconnected. Attempting reconnection...';
    showEngineToast(surveyNext ? `${lost} ${surveyNext}` : lost,
      'warning', surveyNext ? 15000 : cut.length ? 8000 : 4000);
  });

  const unsubError = engineIPC.on('error', (msg: EngineMessage) => {
    console.error('ENGINE ERROR:', msg.data);
    const errorMsg = (msg.data as any)?.message || 'Unknown engine error';
    showEngineToast(`Engine: ${errorMsg}`, 'error');
    // "No Wi-Fi interface found" stops a survey recording; the report says so.
    noteEngineError(String(errorMsg));
  });

  const unsubReconnecting = engineIPC.on('reconnecting', (msg) => {
    const data = msg.data as any;
    setConnError(`Reconnecting to engine... (attempt ${data.attempt})`);
  });

  const unsubReconnected = engineIPC.on('reconnected', () => {
    setConnected(true);
    setConnError(null);
    if (resumeIfPending(showEngineToast) || resumePending()) {
      showEngineToast('Engine reconnected; resuming the survey...', 'info', 8000);
    } else if (useMissionStore.getState().activeMission) {
      showEngineToast('Engine reconnected. The survey is PAUSED: press RESUME to carry on.', 'warning', 15000);
    } else {
      showEngineToast('Engine reconnected successfully', 'info', 3000);
    }
    syncEngineState();
  });

  /*
    The retries are spent. The banner used to stay on "Reconnecting... (attempt
    10)" for good, behind a six-second toast, and nothing said what to do next.
    It now says: restart, and where the log is if that fails too.
  */
  const unsubReconnectFailed = engineIPC.on('reconnect_failed', () => {
    const survey = engineLost();
    setConnError(`The engine could not be started. ${survey ? `${survey} If` : 'Restart LOCKON EWAC; if'} it fails again, its log is at ${ENGINE_LOG_PATH}`);
    window.dispatchEvent(new CustomEvent('lockon:toast', {
      detail: { message: `ENGINE CONNECTION LOST - MAX RETRIES REACHED${survey ? `. ${survey}` : ''}`, type: 'error' }
    }));
  });

  const unsubSpawnFailed = engineIPC.on('spawn_failed', (msg: EngineMessage) => {
    const data = msg.data as { message: string };
    setConnError(`Engine failed to start: ${withFullStop(data.message)} Restart LOCKON EWAC; log: ${ENGINE_LOG_PATH}`);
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

  // Settings listens too, but only while it is open: an update that ended on
  // another page left the older data's date on every sweep after it.
  const unsubCveUpdated = engineIPC.on('cve_update_complete', (msg: EngineMessage) => {
    useEngineStore.setState({ cveInfo: msg.data as any });
  });

  const unsubCveInfo = engineIPC.on('cve_info', (msg: EngineMessage) => {
    const info = msg.data as any;
    useEngineStore.setState({ cveInfo: info });
    // A sweep started before the engine had said which data it matches against.
    const sweep = useIntrusionStore.getState();
    if (sweep.isActive && !sweep.sweepCveData) useIntrusionStore.setState({ sweepCveData: info });
    /*
      Data an earlier version downloaded matches each range only in the version
      line it starts in. After an upgrade that was said only in grey under the
      CVE row, behind a green badge, so findings went missing with no warning
      until the data turned 30 days old. One toast, not two: UPDATE NOW fixes
      the age as well.
    */
    if (info?.compares_ranges === false) {
      showEngineToast(
        'CVE data was downloaded by an earlier version, so findings miss affected releases outside the version line each range starts in. Press UPDATE NOW once (Settings, Local Data, CVE intelligence).',
        'warning', 12000
      );
    } else if (info?.stale) {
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

  // The rest, one registrar per subject. Every event has one handler, so the
  // order they are attached in does not change what any event does.
  const detachSurvey = registerSurveyEvents(ctx);
  const detachScanHealth = registerScanHealthEvents(ctx);
  const detachIntrusion = registerIntrusionEvents(ctx);
  const detachNetwork = registerNetworkEvents(ctx);
  const detachPassive = registerPassiveEvents();

  // Poll for status
  const interval = setInterval(() => {
    if (engineIPC.connected) {
      engineIPC.send('ping').catch(() => {});
      askStatus().catch(() => {});
    }
    // A clock set back is dated to within a poll or so of when it was.
    const surveyed = useMissionStore.getState().activeMission;
    if (surveyed) void noteClock(surveyed.id);
  }, 2000);

  return () => {
    clearInterval(interval);
    unsubStatus();
    unsubInterfaces();
    unsubPurged();
    unsubReady();
    unsubPing();
    unsubDisc();
    unsubError();
    unsubReconnecting();
    unsubReconnected();
    unsubReconnectFailed();
    unsubSpawnFailed();
    unsubCapabilities();
    unsubCapabilitiesError();
    unsubCveUpdated();
    unsubCveInfo();
    unsubEngineError();
    detachSurvey();
    detachScanHealth();
    detachIntrusion();
    detachNetwork();
    detachPassive();
    // The sidecar is deliberately NOT shut down here. It is an app-lifetime
    // singleton, and React's development double-mount runs this cleanup
    // between the two mounts — killing the engine there is what left the app
    // showing "Engine: OFFLINE" with no way back. Shutdown is handled on
    // window unload instead; see below.
  };
}
