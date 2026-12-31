/**
 * IntrusionPage — the LAN audit.
 *
 * This file holds what the page as a whole decides: which subnet and filter are
 * shown, how a sweep is started, and what is archived. Everything it draws is a
 * component in `components/intrusion/`, and every deep check (web exposure,
 * vulnerability scan, SMB, TLS, traceroute, segmentation) lives in
 * `useInspections`.
 */
import { useEffect, useRef, useState } from 'react';
import { useIntrusionStore, type DiscoveredHost } from '../stores/intrusionStore';
import { useReportStore, type Report } from '../stores/reportStore';
import { useEngineStore } from '../stores/engineStore';
import { usePassiveSigintStore } from '../stores/passiveSigintStore';
import { engineIPC } from '../lib/ipc';
import { ipInCidr } from '../lib/cidr';
import { sweepEndOf } from '../lib/sweepCompare';
import { sweepReport, nodeReport, sameSweepArchive } from '../lib/report/sweepArchive';
import { getSessions, createSession, completeSession, updateSessionSubnet, updateSessionSubnets, type ScanSession } from '../lib/intrusionDB';
import { PassiveSigintView } from '../components/intrusion/PassiveSigintView';
import { AuditHeader, type ViewMode, type ArchiveState } from '../components/intrusion/AuditHeader';
import { HostFilters, FILTERS, filterOf, type FilterType, type SortType } from '../components/intrusion/HostListControls';
import { SEVERITY_ORDER } from '../lib/riskEngine';
import { SegmentationPanel, SegmentationStartButton } from '../components/intrusion/SegmentationPanel';
import { HostList } from '../components/intrusion/HostList';
import { GoneDevices } from '../components/intrusion/GoneDevices';
import { SweepConfigModal, type ScanMode } from '../components/intrusion/SweepConfigModal';
import { defaultSelection, orderedSelection, ssidsOf, addressOn } from '../components/intrusion/sweepTargets';
import { ArchiveNextSteps } from '../components/common/ArchiveNextSteps';
import { HostDrawer } from '../components/intrusion/drawer/HostDrawer';
import { ScanHistoryDrawer } from '../components/intrusion/ScanHistoryDrawer';
import { PageToast, usePageToast } from '../components/intrusion/PageToast';
import { useInspections } from '../components/intrusion/useInspections';
import { useHostAssessment } from '../components/intrusion/hostAssessment';

/** How long the configurator waits for the engine's list of this machine's networks. */
const TARGETS_TIMEOUT_MS = 8000;

export function IntrusionPage() {
  const isActive = useIntrusionStore(s => s.isActive);
  const hasScanned = useIntrusionStore(s => s.hasScanned);
  const progress = useIntrusionStore(s => s.progress);
  const scannedCount = useIntrusionStore(s => s.scannedCount);
  const totalCount = useIntrusionStore(s => s.totalCount);
  const allSubnetsProgress = useIntrusionStore(s => s.allSubnetsProgress);
  const targetSubnet = useIntrusionStore(s => s.targetSubnet);
  const activeSsid = useIntrusionStore(s => s.activeSsid);
  const subnetSsids = useIntrusionStore(s => s.subnetSsids);
  const subnets = useIntrusionStore(s => s.subnets);
  const newDevices = useIntrusionStore(s => s.newDevices);
  const disappearedDevices = useIntrusionStore(s => s.disappearedDevices);
  const hosts = useIntrusionStore(s => s.hosts);
  const sweepScopes = useIntrusionStore(s => s.sweepScopes);
  const sweepInterrupted = useIntrusionStore(s => s.interrupted);
  const sweepStopped = useIntrusionStore(s => s.sweepAborted);
  const startIntrusion = useIntrusionStore(s => s.startIntrusion);
  const stopIntrusion = useIntrusionStore(s => s.stopIntrusion);
  const addReport = useReportStore(s => s.addReport);
  const reports = useReportStore(s => s.reports);
  const passiveHosts = usePassiveSigintStore(s => s.passiveHosts);
  const passiveHostCount = passiveHosts.length;

  const { toast, showToast } = usePageToast();
  const insp = useInspections(showToast);
  const { hostFindings, hostSeverity, portSeverity, riskStyle } = useHostAssessment();

  const [viewMode, setViewMode] = useState<ViewMode>('ACTIVE');
  const [filterType, setFilterType] = useState<FilterType>('ALL');
  const [sortType, setSortType] = useState<SortType>('RISK');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeSubnet, setActiveSubnet] = useState<string | null>(null);
  /** Whether the operator clicked a subnet chip, rather than the page choosing the first. */
  const [subnetPicked, setSubnetPicked] = useState(false);
  const [selectedHostIp, setSelectedHostIp] = useState<string | null>(null);
  const selectedHost = selectedHostIp ? hosts[selectedHostIp] || null : null;

  const [showConfig, setShowConfig] = useState(false);
  /*
    What the sweep covers. The engine lists this machine's subnets
    (`list_sweep_targets`) and the operator ticks them; ranges can be typed in.
    A sweep used to cover every adapter's subnet without asking, which on a
    laptop with VMware or WSL swept the auditor's own virtual networks into the
    client's results. `chosen` is null until the operator changes anything, and
    then the default (`defaultSelection`) applies: every real network with a
    gateway, and the one CONNECT & AUDIT joined.

    A History RE-SCAN ticks the subnets it was asked for. That used to be a
    separate path whose subnet was only shown: the start message carried none,
    so the engine swept whatever was local and the page then filtered the
    result to the historical range and showed nothing.
  */
  const sweepTargets = useIntrusionStore(s => s.sweepTargets);
  const sweepTargetsError = useIntrusionStore(s => s.sweepTargetsError);
  const [chosen, setChosen] = useState<string[] | null>(null);
  const [typedRanges, setTypedRanges] = useState<string[]>([]);
  /*
    The address a CONNECT & AUDIT join was given. Its network is ticked next
    time, gateway or not: the join was made to audit it. The join itself may
    have left another subnet ticked by the operator, so it is added to their
    choice as well (below).
  */
  const joinedIp = useEngineStore(s => (s.join.status === 'done' ? s.join.result?.ip ?? null : null));
  const defaults = () => defaultSelection(useIntrusionStore.getState().sweepTargets ?? [], [joinedIp]);
  const selected = orderedSelection(sweepTargets ?? [], typedRanges,
                                    chosen ?? defaultSelection(sweepTargets ?? [], [joinedIp]));
  /*
    Once per join, when its subnet first shows up in the list. It ran on every
    re-read of the list, and the configurator reads it on every open: a RE-SCAN
    of another site's sweep swept the joined network too, and an operator who
    unticked it found it ticked again the next time the configurator opened.
  */
  const joinAdded = useRef<string | null>(null);
  useEffect(() => {
    if (!joinedIp) { joinAdded.current = null; return; }
    if (joinAdded.current === joinedIp) return;
    const joined = (sweepTargets ?? []).find(t => ipInCidr(joinedIp, t.cidr));
    if (!joined) return;
    joinAdded.current = joinedIp;
    setChosen(prev => (prev === null || prev.includes(joined.cidr) ? prev : [...prev, joined.cidr]));
  }, [joinedIp, sweepTargets]);

  /*
    Where PASSIVE listens. After CONNECT & AUDIT, on the network joined: with two
    radios the join is made on the one without the default route, and the first
    subnet, chosen for the operator, is the default route's -- the capture
    listened on the auditor's own network. A chip the operator clicks still wins,
    until the next join.
  */
  useEffect(() => { setSubnetPicked(false); }, [joinedIp]);
  /*
    Asks the engine for this machine's networks, and says so when it does not
    answer. An engine that predates the command never answers, and the picker
    read "Reading this machine's networks…" for as long as it stayed open.
  */
  const targetsTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => { if (targetsTimer.current) clearTimeout(targetsTimer.current); }, []);
  const requestSweepTargets = (fresh: boolean) => {
    // Opening the configurator keeps the last list on screen while it is read
    // again; AUTO DETECT clears it, so the read is visibly happening.
    useIntrusionStore.setState(fresh ? { sweepTargets: null, sweepTargetsError: null } : { sweepTargetsError: null });
    const fail = (why: string) => {
      const s = useIntrusionStore.getState();
      if (s.sweepTargets === null && s.sweepTargetsError === null) {
        useIntrusionStore.setState({ sweepTargetsError: why });
      }
    };
    if (targetsTimer.current) clearTimeout(targetsTimer.current);
    targetsTimer.current = setTimeout(() => fail(
      `The engine did not list this machine's networks within ${TARGETS_TIMEOUT_MS / 1000} s. `
      + 'If it was built before this version, restart the app.'), TARGETS_TIMEOUT_MS);
    engineIPC.send('list_sweep_targets').catch(err => fail(`The engine could not be asked for this machine's networks: ${err}.`));
  };
  const openConfigurator = () => {
    requestSweepTargets(false);
    // Which network each adapter is on, read again: the SSID per subnet and
    // the network CONNECT & AUDIT just joined come from it.
    if (engineIPC.connected) engineIPC.send('get_net_context').catch(console.error);
    setShowConfig(true);
  };
  /** AUTO DETECT: the networks read again, and the one in use ticked. */
  const autoDetect = () => {
    setChosen(null);
    requestSweepTargets(true);
  };
  const toggleTarget = (cidr: string) => setChosen(prev => {
    const current = prev ?? defaults();
    return current.includes(cidr) ? current.filter(c => c !== cidr) : [...current, cidr];
  });
  const addRange = (cidr: string) => {
    setTypedRanges(prev => (prev.includes(cidr) ? prev : [...prev, cidr]));
    setChosen(prev => {
      const current = prev ?? defaults();
      return current.includes(cidr) ? current : [...current, cidr];
    });
  };
  const removeRange = (cidr: string) => {
    setTypedRanges(prev => prev.filter(c => c !== cidr));
    setChosen(prev => (prev ?? defaults()).filter(c => c !== cidr));
  };
  const [scanMode, setScanMode] = useState<ScanMode>('QUICK');

  const [showHistory, setShowHistory] = useState(false);
  const [sessions, setSessions] = useState<ScanSession[]>([]);
  /*
    SAVE TO ARCHIVE's own state. It was a boolean set on click and cleared on a
    timer, and the button read ARCHIVED whenever it was true -- while the write
    was still in flight, and on the path where the write then failed. ARCHIVED
    is now said only after `addReport` resolved.

    And it stays said. It went back to SAVE INTEL after a second and a half,
    so nothing on the page told the operator this sweep was already in the
    archive, and pressing it again wrote a second copy. It now reads SAVED
    with the time for as long as the archive exists and nothing it holds has
    changed on the page: a new host, an inspection result or a passive row
    turns it back into SAVE TO ARCHIVE.
  */
  const [saving, setSaving] = useState(false);
  const [lastSaved, setLastSaved] = useState<{ id: string; at: number } | null>(null);
  useEffect(() => { setLastSaved(null); }, [
    hosts, passiveHosts, sweepScopes, sweepStopped, targetSubnet,
    insp.vuln.byTarget, insp.webExposure, insp.smb.findings, insp.tls.report,
    insp.vlan.report, insp.vlan.error, insp.trace.hops, insp.trace.analysis,
    insp.archive.smbByTarget, insp.archive.tlsByTarget, insp.archive.traceByTarget,
  ]);
  const savedNow = lastSaved && reports.some(r => r.id === lastSaved.id) ? lastSaved : null;
  const archiveState: ArchiveState = saving ? 'SAVING' : savedNow ? 'ARCHIVED' : 'IDLE';
  // The segmentation table, once opened, stays open for the session.
  const [vlanOpen, setVlanOpen] = useState(false);

  /*
    The associated SSID comes from the engine, not from a Rust command of our
    own.

    This used to poll a `get_wifi_ssid` Tauri command every five seconds. That
    command had three problems, all of which the engine's `netsh wlan` parser
    had already solved:

      * It spawned `netsh` without CREATE_NO_WINDOW. The app is a GUI-subsystem
        binary with no console, so Windows allocated one for each child — a
        black window blinked on screen **every five seconds** for as long as
        this page was open.
      * It matched the literal English field name `SSID`. On a Thai or German
        Windows, `netsh` emits localised labels, so it returned "Disconnected"
        forever while the adapter was in fact associated.
      * It was an `async fn` doing a blocking `Command::output()`, parking a
        Tauri runtime worker for the 100-800 ms `netsh` takes — a thread also
        serving every other IPC call.

    `engine/scanner/net_context.py` does this correctly, with
    CREATE_NO_WINDOW and without depending on a localised label, and its result
    is already in `engineStore.netContext`. Reading it here removes the
    duplicate implementation along with all three faults.
  */
  const netContext = useEngineStore(s => s.netContext);
  // The joined address only while this machine still holds it: a join stays
  // 'done' until it is forgotten, after the laptop may have left that network.
  const joinedHere = !!joinedIp && ((sweepTargets ?? []).some(t => t.address === joinedIp)
    || (netContext?.wireless_adapters ?? []).some(a => a.local_ip === joinedIp));
  const passiveAddress = joinedHere && !subnetPicked
    ? joinedIp
    : addressOn(activeSubnet ?? targetSubnet, sweepTargets, netContext);
  // Temporary profiles CONNECT & AUDIT left in Windows, as Windows reports them.
  const auditProfiles = useEngineStore(s => s.auditProfiles);
  /*
    Follows the engine both ways. It was only ever set, never cleared, so after
    the Wi-Fi dropped or the laptop moved to Ethernet the header went on naming
    a network this machine was no longer on.
  */
  useEffect(() => {
    if (!netContext) return;
    const ssid = netContext.connected ? netContext.ssid ?? null : null;
    if (ssid !== activeSsid) useIntrusionStore.setState({ activeSsid: ssid });
  }, [netContext, activeSsid]);
  /*
    While a sweep runs, its subnets' SSIDs are filled from the net context read
    when it started, which lands just after. A null never replaces a name: the
    sweep was of that network whatever the Wi-Fi did since.

    A name learned after the engine announced the subnets is written to the
    session row as well: only the page's copy was filled, so History and
    COMPARE showed the subnet with no SSID while the archive named it.
  */
  useEffect(() => {
    if (!isActive || !netContext) return;
    const current = useIntrusionStore.getState();
    const swept = current.subnets.length > 0 ? current.subnets : Object.keys(current.subnetSsids);
    const fresh = ssidsOf(swept, netContext, current.sweepTargets);
    const merged = { ...current.subnetSsids };
    let changed = false;
    for (const [cidr, ssid] of Object.entries(fresh)) {
      if (ssid && merged[cidr] !== ssid) { merged[cidr] = ssid; changed = true; }
    }
    if (!changed) return;
    useIntrusionStore.setState({ subnetSsids: merged });
    const sessionId = current.currentSessionId;
    if (sessionId && current.subnets.length > 0) {
      const primary = current.subnets[0];
      const ssid = merged[primary] ?? null;
      updateSessionSubnet(sessionId, ssid ? `${primary} [${ssid}]` : primary).catch(console.error);
      updateSessionSubnets(sessionId, current.subnets.map(cidr => ({ cidr, ssid: merged[cidr] ?? null })))
        .catch(console.error);
    }
  }, [netContext, isActive, subnets]);

  // Ask once on arrival, so the page is current if the operator changed network
  // since the engine last reported. The engine also sends this on connect and
  // when a scan starts, which covers the rest — a five-second poll of a command
  // that shells out to `netsh` was never worth it.
  useEffect(() => {
    if (engineIPC.connected) {
      engineIPC.send('get_net_context').catch(console.error);
    }
  }, []);

  /*
    The subnet shown follows the sweep.

    It was set only while still empty, so the first network swept held the
    filter for good: sweep network A, then B (CONNECT & AUDIT, or a new sweep
    after moving), and every one of B's hosts was filtered out under A's
    subnet -- NO TARGETS DETECTED, every count 0. It now moves whenever the
    subnet it names is no longer one the sweep reports, and is left alone
    while it still is, so a subnet the operator picked stays picked.
  */
  useEffect(() => {
    const available = subnets.length > 0 ? subnets : targetSubnet ? [targetSubnet] : [];
    if (available.length > 0 && (!activeSubnet || !available.includes(activeSubnet))) {
      setActiveSubnet(available[0]);
    }
  }, [subnets, targetSubnet]);

  // ── Which hosts are shown ───────────────────────────────────────────
  const subnetHosts = Object.values(hosts).filter(h => {
    /*
      Matched against the prefix, not against the first three octets.

      This compared `h.ip.startsWith(activeSubnet.split('.').slice(0,3).join('.'))`,
      which is right for a /24 and wrong for everything else in both directions:
      a /16 drops every host outside one arbitrary third octet, and a /25 accepts
      the half of the range that belongs to the other segment. It had not been
      noticed because the sweep's subnet list is almost always /24 -- and the
      segmentation map, which now counts hosts per range, is not.
    */
    if (activeSubnet) return ipInCidr(h.ip, activeSubnet);
    return true;
  });

  const hostList = subnetHosts
    .filter(h => {
      // Search filter
      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        const matchesIp = h.ip.includes(q);
        const matchesHostname = h.hostname?.toLowerCase().includes(q);
        const matchesMac = h.mac?.toLowerCase().includes(q);
        const matchesOs = h.os?.toLowerCase().includes(q);
        const matchesPort = h.open_ports.some(p => p.port.toString().includes(q) || p.service.toLowerCase().includes(q));
        if (!matchesIp && !matchesHostname && !matchesMac && !matchesOs && !matchesPort) return false;
      }
      // Severity filter: the host's worst finding, from the rule set the report uses.
      if (filterType === 'ALL') return true;
      return filterOf(hostSeverity(h)) === filterType;
    })
    /*
      Worst first by default. Ordered by address alone, a CRITICAL host at .200
      sat below a hundred quiet ones. Within a severity, the higher score first,
      then the address, so the order is stable as hosts arrive.
    */
    .sort((a, b) => {
      const byIp = a.ip.localeCompare(b.ip, undefined, { numeric: true });
      if (sortType === 'ADDRESS') return byIp;
      const rank = (h: DiscoveredHost) => {
        const sev = hostSeverity(h);
        return sev ? SEVERITY_ORDER[sev] * 1000 + Math.max(0, ...hostFindings(h).map(f => f.risk_score)) : -1;
      };
      return (rank(b) - rank(a)) || byIp;
    });

  const filterCounts = Object.fromEntries(FILTERS.map(f => [f, 0])) as Record<FilterType, number>;
  for (const h of subnetHosts) {
    filterCounts.ALL++;
    filterCounts[filterOf(hostSeverity(h))]++;
  }

  // Auto-refresh scan history when scan completes
  useEffect(() => {
    if (!isActive && hasScanned) {
      getSessions().then(setSessions).catch(console.error);
    }
  }, [isActive, hasScanned]);

  // ── Starting and stopping a sweep ──────────────────────────────────
  const handleToggle = () => {
    if (isActive) {
      engineIPC.send('stop_intrusion').catch(console.error);
      /*
        The session row is completed here, not only on the engine's completion.

        A DEEP host can hold a halted run for seconds, and a sweep started in
        that time makes the old run's `intrusion_complete` another session's
        event, which the router drops: the halted session was left with no
        completion time and no host count. The engine drops what the stopped
        run finds after HALT, but hosts it had already sent are saved after
        this count; the router counts the row again from the saved hosts when
        the halted run's completion arrives (`recountSessionHosts`).
      */
      const halted = useIntrusionStore.getState();
      if (halted.currentSessionId) {
        completeSession(halted.currentSessionId, Object.keys(halted.hosts).length,
                        sweepEndOf(Object.values(halted.sweepScopes), true))
          .catch(err => console.error('[DB] completeSession error:', err));
      }
      stopIntrusion();
      /*
        A halted sweep is a partial one, and is recorded as such: on the sweep
        and on every subnet record of it, which the archive carries. It ended
        exactly as a finished sweep did, so the page and the report described
        what it had reached as the sweep.
      */
      useIntrusionStore.getState().markSweepAborted();
      showToast('Sweep stopped before it finished: the hosts listed are what it had reached.', 'info');
    } else {
      openConfigurator();
    }
  };

  const executeSweep = async () => {
    // What the operator ticked, and nothing else: the engine sweeps every
    // adapter only when it is given no list, which this page never does now.
    const subnetsToSweep = selected;
    if (subnetsToSweep.length === 0) return;
    setShowConfig(false);
    insp.resetForNewSweep();
    // Each subnet's own SSID: one name was put on the whole sweep, the first
    // connected radio's, whichever network a subnet was on.
    const ssids = ssidsOf(subnetsToSweep, useEngineStore.getState().netContext,
                          useIntrusionStore.getState().sweepTargets);
    startIntrusion(subnetsToSweep[0], scanMode, ssids);
    // Read again as the sweep starts; the answer fills any SSID missing above.
    if (engineIPC.connected) engineIPC.send('get_net_context').catch(console.error);

    // Save new session to DB to satisfy foreign keys
    const currentSessionId = useIntrusionStore.getState().currentSessionId;
    if (currentSessionId) {
      try {
        const primarySsid = ssids[subnetsToSweep[0]];
        const ssidContext = primarySsid ? ` [${primarySsid}]` : '';
        await createSession(currentSessionId, `${subnetsToSweep[0]}${ssidContext}`, scanMode,
                            useEngineStore.getState().config.emulateHardware,
                            subnetsToSweep.map(cidr => ({ cidr, ssid: ssids[cidr] ?? null })));
      } catch (err) {
        console.error('[DB] createSession error:', err);
      }
    }

    engineIPC.send('start_intrusion', {
      scan_mode: scanMode,
      session_id: currentSessionId,
      subnets: subnetsToSweep,
    })
      .catch(err => {
        console.error('[Intrusion] start failed:', err);
        stopIntrusion();
        window.dispatchEvent(new CustomEvent('lockon:toast', {
          detail: { message: `Could not start sweep: ${err}`, type: 'error' }
        }));
      });
  };

  // ── Archiving ───────────────────────────────────────────────────────
  const [savedSweep, setSavedSweep] = useState<{ report: Report; already: boolean } | null>(null);
  const handleArchive = async () => {
    /*
      Gated on the sweep's hosts, which are what is archived -- not on
      `hostList`, which is what the subnet, filter and search leave on screen.
      A search matching nothing made the click do nothing at all.
    */
    // A passive capture alone is worth keeping too: it reached no archive before.
    const passiveState = usePassiveSigintStore.getState();
    if (Object.keys(hosts).length === 0 && passiveState.passiveHosts.length === 0) {
      showToast('Nothing to archive: this sweep has found no hosts.', 'info');
      return;
    }

    const swept = subnets.length > 0 ? subnets : targetSubnet ? [targetSubnet] : [];
    const report = sweepReport({
      hosts: Object.values(hosts),
      targetSubnet,
      subnets: swept.map(cidr => ({ cidr, ssid: useIntrusionStore.getState().subnetSsids[cidr] ?? null })),
      sessionId: useIntrusionStore.getState().currentSessionId ?? null,
      sweepScopes: Object.values(useIntrusionStore.getState().sweepScopes),
      aborted: useIntrusionStore.getState().sweepAborted,
      cveData: useIntrusionStore.getState().sweepCveData,
      inspections: {
        vulnByTarget: insp.vuln.byTarget,
        webExposure: insp.webExposure,
        smbFindings: insp.smb.findings,
        tlsReport: insp.tls.report,
        vlanReport: insp.vlan.report,
        vlanError: insp.vlan.error,
        trace: insp.trace,
        ...insp.archive,
      },
      passive: {
        hosts: passiveState.passiveHosts,
        startedAt: passiveState.startTime,
        // The adapter the engine said it listened on.
        interface: passiveState.listening?.interface ?? (useEngineStore.getState().config.interfaceName || null),
        dropped: passiveState.droppedHosts,
      },
    });

    // Already in the archive, unchanged: say so and where it is, write nothing.
    const already = useReportStore.getState().reports.find(r => sameSweepArchive(r, report));
    if (already) {
      setLastSaved({ id: already.id, at: Number(already.timestamp) });
      setSavedSweep({ report: already, already: true });
      return;
    }

    setSaving(true);

    /*
      Awaited, and a failure is reported.

      `addReport` deliberately rejects rather than swallowing — its own comment says
      a duplicate id "used to fail the INSERT and still show a success toast, so the
      operator believed a report had been stored when nothing had". Two of the four
      callers honour that; this was not one of them. There was no `await` and no
      `.catch`, and the button flipped to ARCHIVED on a timer regardless, so a
      rejection became an unhandled promise in the console and the sweep was gone:
      hosts, serviceObservations, smbEnum and sweepScopes.

      SQLITE_BUSY while the sweep is still inserting hosts is the likely one, and a
      full disk is the other.
    */
    try {
      await addReport(report);
    } catch (err) {
      setSaving(false);
      console.error('[Intrusion] archive failed:', err);
      showToast(
        `ARCHIVE FAILED: this sweep was NOT stored (${err instanceof Error ? err.message : String(err)}). `
        + 'Nothing has been written — re-run the archive before closing the application.',
        'error',
      );
      return;
    }

    setSaving(false);
    setLastSaved({ id: report.id, at: report.timestamp });
    // What it became and what can be done with it, as after a Wi-Fi survey.
    setSavedSweep({ report, already: false });
  };

  const exportNode = async (host: DiscoveredHost) => {
    // Awaited, for the same reason as the full archive above: a success toast
    // over a failed INSERT is the exact defect `addReport` was changed to
    // reject for, and a double-click is the easiest way to reach it.
    try {
      // Labelled with the host's own subnet, out of every one swept.
      await addReport(nodeReport(host, subnets.length > 0 ? subnets : targetSubnet, Date.now(), useIntrusionStore.getState().sweepCveData));
    } catch (err) {
      console.error('[Intrusion] node report failed:', err);
      showToast(
        `NODE REPORT NOT STORED (${err instanceof Error ? err.message : String(err)}).`,
        'error',
      );
      return;
    }
    showToast("Sweep saved to the ARCHIVE.", 'success');
  };

  /*
    Quick Stats, from the rule set.

    These were counted from a hardcoded port list — any of
    445/21/23/3389/5900/22 open made a host "vulnerable" — while the report
    counted the same hosts through `assessHost`. The two headline figures for one
    sweep did not have to agree, and for an SSH-only host they did not: the rule
    set has no rule for port 22.
  */

  return (
    <div className="h-full flex flex-col pt-2 pb-6 px-4 overflow-hidden select-none relative">
      <AuditHeader
        viewMode={viewMode}
        onViewMode={setViewMode}
        activeSsid={activeSsid}
        subnetSsids={subnetSsids}
        subnets={subnets}
        targetSubnet={targetSubnet}
        activeSubnet={activeSubnet}
        onSubnet={sub => { setActiveSubnet(sub); setSubnetPicked(true); }}
        sweepInterrupted={sweepInterrupted}
        sweepStopped={sweepStopped}
        auditProfiles={auditProfiles}
        isActive={isActive}
        progress={progress}
        scannedCount={scannedCount}
        totalCount={totalCount}
        allSubnetsProgress={allSubnetsProgress}
        hasHosts={Object.values(hosts).length > 0 || passiveHostCount > 0}
        archiveState={archiveState}
        savedAt={savedNow?.at ?? null}
        onHistory={async () => {
          try {
            setSessions(await getSessions());
            setShowHistory(true);
          } catch (e) {
            console.error("Failed to load sessions", e);
            showToast(`Could not read the scan history: ${e instanceof Error ? e.message : String(e)}`, 'error');
          }
        }}
        onArchive={handleArchive}
        onToggle={handleToggle}
      />

      {viewMode === 'PASSIVE' ? (
        <div className="flex-1 min-h-0 mt-2">
          <PassiveSigintView address={passiveAddress} />
        </div>
      ) : (
        <>
          {!isActive && (
            // Not one the sweep found anyway: the diff is the ARP table's, and a
            // host can answer a probe while missing from it.
            <GoneDevices ips={disappearedDevices.filter(ip => !hosts[ip] && (!activeSubnet || ipInCidr(ip, activeSubnet)))} />
          )}

          {subnetHosts.length > 0 && (
            <SegmentationPanel
              vlan={insp.vlan}
              open={vlanOpen}
              onToggleOpen={() => setVlanOpen(o => !o)}
              onDismiss={insp.dismissVlan}
              hosts={hosts}
              sweepScopes={sweepScopes}
            />
          )}

          <HostFilters
            show={subnetHosts.length > 0}
            filterType={filterType}
            onFilterType={setFilterType}
            counts={filterCounts}
            sortType={sortType}
            onSortType={setSortType}
            searchQuery={searchQuery}
            onSearchQuery={setSearchQuery}
            shownCount={hostList.length}
          >
            {insp.vlan.state === 'IDLE' && <SegmentationStartButton onStart={insp.startVlanDetect} />}
          </HostFilters>

          <HostList
            hostList={hostList}
            anyHostInSubnet={subnetHosts.length > 0}
            isActive={isActive}
            hasScanned={hasScanned}
            targetSubnet={targetSubnet}
            newDevices={newDevices}
            riskStyle={riskStyle}
            portSeverity={portSeverity}
            hostFindings={hostFindings}
            onAnalyze={setSelectedHostIp}
          />
        </>
      )}

      <ArchiveNextSteps saved={savedSweep?.report ?? null} already={savedSweep?.already} onClose={() => setSavedSweep(null)} />

      <SweepConfigModal
        open={showConfig}
        targets={sweepTargets}
        targetsError={sweepTargetsError}
        typedRanges={typedRanges}
        selected={selected}
        onToggleTarget={toggleTarget}
        onAddRange={addRange}
        onRemoveRange={removeRange}
        onAutoDetect={autoDetect}
        scanMode={scanMode}
        onScanMode={setScanMode}
        onClose={() => setShowConfig(false)}
        onStart={executeSweep}
      />

      <HostDrawer
        selectedHost={selectedHost}
        insp={insp}
        portSeverity={portSeverity}
        hostFindings={hostFindings}
        onClose={() => setSelectedHostIp(null)}
        onDismiss={() => { setSelectedHostIp(null); insp.clearTraceroute(); }}
        onExportNode={exportNode}
      />

      <ScanHistoryDrawer
        open={showHistory}
        sessions={sessions}
        onSessions={setSessions}
        onClose={() => setShowHistory(false)}
        onNewSweep={() => { setShowHistory(false); openConfigurator(); }}
        onRescan={(rescan, mode) => {
          if (rescan.length === 0) return;
          setActiveSubnet(rescan[0]);
          // Every subnet the sweep covered, not the first alone. Each is offered
          // as a typed range when it is not one of this machine's now;
          // `orderedSelection` shows it once either way.
          setTypedRanges(prev => [...prev, ...rescan.filter(c => !prev.includes(c))]);
          setChosen([...rescan]);
          setScanMode(mode);
          setShowHistory(false);
          openConfigurator();
        }}
      />

      <PageToast toast={toast} />
    </div>
  );
}
