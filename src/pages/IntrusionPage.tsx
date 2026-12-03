/** IntrusionPage — LAN audit */
import { useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { severityClasses } from '../lib/severityStyle';
import { assessHost, SEVERITY_ORDER } from '../lib/riskEngine';
import { toHostInput, worstOf } from '../lib/report/archive';
import { defaultCredsOf } from '../lib/apRisk';
import { useIntrusionStore, DiscoveredHost } from '../stores/intrusionStore';
import { useReportStore } from '../stores/reportStore';
import { useEngineStore } from '../stores/engineStore';
import { engineIPC } from '../lib/ipc';
import { ipInCidr } from '../lib/cidr';
import { forgetProfile } from '../lib/joinNetwork';
import { useAuditResultsStore, finishedWebExposure, type WebExposureRun, type VulnByTarget } from '../stores/auditResultsStore';
import { getSessions, getSessionHosts, createSession, deleteSession, deleteAllSessions,
         getDeviceHistory, getDeviceAddressChanges, type ScanSession, type DeviceHistoryEntry } from '../lib/intrusionDB';
import { ConfirmModal } from '../components/common/ConfirmModal';
type FilterType = 'ALL' | 'WINDOWS' | 'LINUX/UNIX' | 'VULNERABLE';
type ScanMode = 'QUICK' | 'DEEP' | 'STEALTH';

import { TlsCertificatePanel } from '../components/intrusion/TlsCertificatePanel';
import { PassiveSigintView } from '../components/intrusion/PassiveSigintView';

export function IntrusionPage() {
  const isActive = useIntrusionStore(s => s.isActive);
  const hasScanned = useIntrusionStore(s => s.hasScanned);
  const progress = useIntrusionStore(s => s.progress);
  const targetSubnet = useIntrusionStore(s => s.targetSubnet);
  const activeSsid = useIntrusionStore(s => s.activeSsid);
  const subnets = useIntrusionStore(s => s.subnets);
  const newDevices = useIntrusionStore(s => s.newDevices);
  const hosts = useIntrusionStore(s => s.hosts);
  const sweepScopes = useIntrusionStore(s => s.sweepScopes);
  const sweepInterrupted = useIntrusionStore(s => s.interrupted);
  const startIntrusion = useIntrusionStore(s => s.startIntrusion);
  const stopIntrusion = useIntrusionStore(s => s.stopIntrusion);
  const smbTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const addReport = useReportStore(s => s.addReport);

  const [saving, setSaving] = useState(false);
  const [filterType, setFilterType] = useState<FilterType>('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  // Modal & Drawer state
  const [showConfig, setShowConfig] = useState(false);
  const [scanMode, setScanMode] = useState<ScanMode>('QUICK');
  const [selectedHostIp, setSelectedHostIp] = useState<string | null>(null);
  const selectedHost = selectedHostIp ? hosts[selectedHostIp] || null : null;

  // Sighting history for the selected host, loaded on demand.
  const [deviceHistory, setDeviceHistory] = useState<DeviceHistoryEntry[]>([]);
  const [addressChanges, setAddressChanges] = useState<{ ip: string; first: string; last: string; sightings: number }[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  useEffect(() => {
    const mac = selectedHost?.mac;
    if (!mac) {
      setDeviceHistory([]);
      setAddressChanges([]);
      return;
    }
    let cancelled = false;
    setHistoryLoading(true);
    Promise.all([getDeviceHistory(mac), getDeviceAddressChanges(mac)])
      .then(([history, changes]) => {
        if (cancelled) return;
        setDeviceHistory(history);
        setAddressChanges(changes);
      })
      .catch(err => {
        if (!cancelled) console.error('[DB] device history error:', err);
      })
      .finally(() => { if (!cancelled) setHistoryLoading(false); });
    // Guards against a stale response landing after the operator picked another host.
    return () => { cancelled = true; };
  }, [selectedHost?.mac]);
  const [activeSubnet, setActiveSubnet] = useState<string | null>(null);

  // Toast notification state
  const [toast, setToast] = useState<{ show: boolean; message: string; type: 'success' | 'error' | 'info' }>({ show: false, message: '', type: 'info' });
  const showToast = (message: string, type: 'success' | 'error' | 'info' = 'success') => {
    setToast({ show: true, message, type });
    setTimeout(() => setToast(prev => ({ ...prev, show: false })), 3000);
  };

  const [showPurgeConfirm, setShowPurgeConfirm] = useState(false);
  /** DEEP only, off by default: try a short list of factory logins per host. */
  const [checkDefaultCreds, setCheckDefaultCreds] = useState(false);

  // Scan History state
  const [showHistory, setShowHistory] = useState(false);
  const [historySearch, setHistorySearch] = useState('');
  const [sessions, setSessions] = useState<ScanSession[]>([]);
  const [viewMode, setViewMode] = useState<'ACTIVE' | 'PASSIVE'>('ACTIVE');
  const [selectedSession, setSelectedSession] = useState<any>(null);
  const [sessionHosts, setSessionHosts] = useState<any[]>([]);
  /** The session whose hosts are being loaded; see the history click handler. */
  const openingSessionRef = useRef<string | null>(null);

  /*
    Web exposure check, per (host, port).

    Keyed so a result for one host is never shown under another's header, and so
    each run's completeness travels with its findings into the archive.
  */
  /*
    Every inspection result below starts from what was saved (see
    auditResultsStore): they were plain component state, so a reload -- or just
    switching to another page and back -- threw them all away.
  */
  const saved = useAuditResultsStore.getState();
  const [webExposure, setWebExposure] = useState<Record<string, WebExposureRun>>(
    () => finishedWebExposure(saved.webExposure));

  // SMB Enum State
  const [smbEnumState, setSmbEnumState] = useState<'IDLE' | 'SCANNING' | 'SUCCESS'>(() => saved.smb ? 'SUCCESS' : 'IDLE');
  const [smbEnumFindings, setSmbEnumFindings] = useState<any | null>(() => saved.smb?.findings ?? null);

  /*
    Network segmentation state.

    `start_vlan_detect` was implemented, policy-gated per CIDR and tested, and
    nothing sent it. It is network-level rather than per-host, so it needs no
    ownership gate -- there is one network and one result.

    `vlanProgress` holds the engine's own `vlan_scan_started` message, because
    the check pings a gateway per subnet and can run for a while; a spinner with
    no subject looks identical to one that has hung.
  */
  const [vlanState, setVlanState] = useState<'IDLE' | 'SCANNING' | 'DONE'>(() => saved.vlan ? 'DONE' : 'IDLE');
  const [vlanReport, setVlanReport] = useState<any | null>(() => saved.vlan?.report ?? null);
  const [vlanError, setVlanError] = useState<string | null>(() => saved.vlan?.error ?? null);
  const [vlanProgress, setVlanProgress] = useState<string | null>(null);
  /*
    Collapsed by default once a scan completes.

    The summary line carries the result an operator actually came for -- how many
    subnets, how many gateways answered, and whether anything routes between them
    -- in about 44px. The table is the evidence behind it, and it is worth
    roughly 200px of the host list, so it is opened on request rather than by
    default. Remembered for the session, so an operator who wants it open does
    not have to reopen it after every sweep.
  */
  const [vlanOpen, setVlanOpen] = useState(false);

  /*
    TLS inspection state.

    `start_deep_ssl_scan` was implemented, policy-gated and tested, and nothing in
    the application ever sent it -- no caller, and no listener for either of the
    two events it answers with. A check nobody can run is not a capability.

    The error is held separately rather than folded into the state machine,
    because `ssl_scan_error` carries the reason and the panel has to say it. A
    TLS scan that fails silently reads as a host with nothing wrong on 443.
  */
  const [sslScanState, setSslScanState] = useState<'IDLE' | 'SCANNING' | 'SUCCESS'>(() => saved.ssl ? 'SUCCESS' : 'IDLE');
  const [sslScanReport, setSslScanReport] = useState<any | null>(() => saved.ssl?.report ?? null);
  const [sslScanError, setSslScanError] = useState<string | null>(() => saved.ssl?.error ?? null);

  const [vulnScanState, setVulnScanState] = useState<'IDLE' | 'SCANNING' | 'SUCCESS'>(() => saved.vuln ? 'SUCCESS' : 'IDLE');
  const [vulnScanFindings, setVulnScanFindings] = useState<any[]>(() => saved.vuln?.findings ?? []);
  /**
   * Every service-inspection result this session, keyed by target.
   *
   * Two problems with holding only the latest. The panel showed results for
   * whichever host answered last regardless of which one was selected, because
   * `target` was never compared; and nothing was carried into the archive, so
   * the report raised nothing for a host the operator had just watched come back
   * CRITICAL on screen.
   */
  const [vulnScanByTarget, setVulnScanByTarget] = useState<Record<string, VulnByTarget>>(() => saved.vulnByTarget ?? {});

  // Traceroute State
  const [tracerouteState, setTracerouteState] = useState<'IDLE' | 'TRACING' | 'DONE'>(() => saved.traceroute ? 'DONE' : 'IDLE');
  const [tracerouteHops, setTracerouteHops] = useState<any[]>(() => saved.traceroute?.hops ?? []);
  /*
    Which host each on-screen deep-scan result came from.

    The completion listeners used to write their payload into flat state, so a
    result for host A was rendered under host B's header after the selection
    changed. The engine names its subject in every payload for exactly this
    reason; results are shown only under the host that owns them. (Web exposure
    results are keyed by host and port in their own map instead.)
  */
  const [resultOwner, setResultOwner] = useState<{
    smb?: string; vuln?: string; traceroute?: string; ssl?: string;
  }>(() => ({
    smb: saved.smb?.owner, vuln: saved.vuln?.owner,
    traceroute: saved.traceroute?.owner, ssl: saved.ssl?.owner,
  }));
  /** True when a deep-scan result on screen belongs to the host being shown. */
  const ownsResult = (kind: 'smb' | 'vuln' | 'traceroute' | 'ssl', ip?: string | null) => {
    const owner = resultOwner[kind];
    // No recorded owner means the result predates this change or the engine sent
    // none; showing it is the previous behaviour and withholding it would hide a
    // real result, so it is shown and the mismatch case is the one that is gated.
    if (!owner || !ip) return true;
    return owner === ip;
  };
  const [tracerouteAnalysis, setTracerouteAnalysis] = useState<any[]>(() => saved.traceroute?.analysis ?? []);
  // Taken from the engine's own payload, not from the selected host: the path
  // in the archive must be labelled with the address it was actually traced to.
  const [tracerouteTarget, setTracerouteTarget] = useState<string | null>(() => saved.traceroute?.target ?? null);

  /*
    Written back whenever a result changes. A panel is kept only while it shows
    a finished result: one still running, or one the operator dismissed, is
    kept as not run.
  */
  useEffect(() => {
    useAuditResultsStore.getState().save({
      webExposure: finishedWebExposure(webExposure),
      vulnByTarget: vulnScanByTarget,
      smb: smbEnumState === 'SUCCESS' && smbEnumFindings ? { findings: smbEnumFindings, owner: resultOwner.smb } : null,
      ssl: sslScanState === 'SUCCESS' && (sslScanReport || sslScanError)
        ? { report: sslScanReport, error: sslScanError, owner: resultOwner.ssl } : null,
      vuln: vulnScanState === 'SUCCESS' ? { findings: vulnScanFindings, owner: resultOwner.vuln } : null,
      traceroute: tracerouteState === 'DONE'
        ? { hops: tracerouteHops, analysis: tracerouteAnalysis, target: tracerouteTarget, owner: resultOwner.traceroute } : null,
      vlan: vlanState === 'DONE' && (vlanReport || vlanError) ? { report: vlanReport, error: vlanError } : null,
    });
  }, [webExposure, vulnScanByTarget, smbEnumState, smbEnumFindings, sslScanState, sslScanReport, sslScanError,
      vulnScanState, vulnScanFindings, tracerouteState, tracerouteHops, tracerouteAnalysis, tracerouteTarget,
      vlanState, vlanReport, vlanError, resultOwner]);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const [showActionPanel, setShowActionPanel] = useState(false);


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
  const netContextSsid = useEngineStore(s => s.netContext?.ssid ?? null);
  // Temporary profiles CONNECT & AUDIT left in Windows, as Windows reports them.
  const auditProfiles = useEngineStore(s => s.auditProfiles);
  useEffect(() => {
    if (netContextSsid && netContextSsid !== activeSsid) {
      useIntrusionStore.setState({ activeSsid: netContextSsid });
    }
  }, [netContextSsid, activeSsid]);

  // Ask once on arrival, so the page is current if the operator changed network
  // since the engine last reported. The engine also sends this on connect and
  // when a scan starts, which covers the rest — a five-second poll of a command
  // that shells out to `netsh` was never worth it.
  useEffect(() => {
    if (engineIPC.connected) {
      engineIPC.send('get_net_context').catch(console.error);
    }
  }, []);

  useEffect(() => {
    if (subnets.length > 0 && !activeSubnet) {
      setActiveSubnet(subnets[0]);
    } else if (targetSubnet && !activeSubnet) {
      setActiveSubnet(targetSubnet);
    }
  }, [subnets, targetSubnet]);

  // IPC listeners for the per-host inspections
  useEffect(() => {
    const key = (d: any) => `${d?.target}:${d?.port}`;
    const unsubWeStart = engineIPC.on('web_exposure_started', (msg) => {
      const d = msg.data as any;
      setWebExposure(prev => ({ ...prev, [key(d)]: {
        target: String(d.target), port: Number(d.port), state: 'SCANNING', findings: [],
      } }));
    });
    const unsubWeFinding = engineIPC.on('web_exposure_finding', (msg) => {
      const d = msg.data as any;
      setWebExposure(prev => {
        const cur = prev[key(d)];
        if (!cur) return prev;
        return { ...prev, [key(d)]: { ...cur, findings: [...cur.findings, d] } };
      });
    });
    const unsubWeDone = engineIPC.on('web_exposure_completed', (msg) => {
      const d = msg.data as any;
      setWebExposure(prev => ({ ...prev, [key(d)]: {
        target: String(d.target), port: Number(d.port), state: 'DONE',
        findings: Array.isArray(d.findings) ? d.findings : [],
        complete: d.complete === true, caveat: d.caveat ?? null, catch_all: !!d.catch_all,
        paths_attempted: d.paths_attempted, paths_answered: d.paths_answered,
      } }));
    });
    const unsubWeError = engineIPC.on('web_exposure_error', (msg) => {
      const d = msg.data as any;
      if (!d?.target || !d?.port) { showToast(String(d?.message ?? 'Web exposure check failed.'), 'error'); return; }
      setWebExposure(prev => ({ ...prev, [key(d)]: {
        target: String(d.target), port: Number(d.port), state: 'ERROR', findings: [],
        message: String(d?.message ?? 'The check could not complete.'),
      } }));
    });

    const unsubVlanStart = engineIPC.on('vlan_scan_started', (msg) => {
      const d = msg.data as any;
      setVlanProgress(typeof d?.message === 'string' ? d.message : null);
    });
    const unsubVlanDone = engineIPC.on('vlan_scan_completed', (msg) => {
      setVlanProgress(null);
      setVlanError(null);
      setVlanReport(msg.data as any);
      setVlanState('DONE');
    });

    /*
      TLS inspection. Both events carry `target`, so the owner is taken from the
      payload rather than from whatever host is selected when it lands -- a deep
      scan is slow enough that the operator has usually moved on.

      There is no `started` event for this one, so SCANNING is entered at the
      click. That makes the click the thing that must not lie: it is only entered
      if `send` resolved.
    */
    const unsubSslDone = engineIPC.on('deep_ssl_scan_completed', (msg) => {
      const d = msg.data as any;
      const owner = typeof d?.target === 'string' ? d.target : undefined;
      if (owner) setResultOwner(prev => ({ ...prev, ssl: owner }));
      setSslScanError(null);
      setSslScanReport(d);
      setSslScanState('SUCCESS');
    });
    const unsubSslError = engineIPC.on('ssl_scan_error', (msg) => {
      const d = msg.data as any;
      const owner = typeof d?.target === 'string' ? d.target : undefined;
      if (owner) setResultOwner(prev => ({ ...prev, ssl: owner }));
      // SUCCESS, deliberately: the panel opens and says what went wrong. Going
      // back to IDLE would restore the button and leave no trace that a scan was
      // attempted and failed, which reads as a host that was never examined.
      setSslScanReport(null);
      setSslScanError(typeof d?.message === 'string' ? d.message : 'The TLS inspection could not complete.');
      setSslScanState('SUCCESS');
    });

    const unsubSmbStart = engineIPC.on('smb_enum_started', () => {
      setSmbEnumState('SCANNING');
      // Held in a ref, not on `window`: a second concurrent enum used to clobber
      // the global and the timer was never cleared on unmount. The enum now runs
      // off the IPC thread and can legitimately take ~60s, so the watchdog is
      // generous — it only exists for an engine that dies without answering.
      if (smbTimeoutRef.current) clearTimeout(smbTimeoutRef.current);
      smbTimeoutRef.current = setTimeout(() => {
        smbTimeoutRef.current = null;
        setSmbEnumState(prev => prev === 'SCANNING' ? 'IDLE' : prev);
      }, 90000);
    });
    const clearSmbTimeout = () => {
      if (smbTimeoutRef.current) {
        clearTimeout(smbTimeoutRef.current);
        smbTimeoutRef.current = null;
      }
    };
    const unsubSmbError = engineIPC.on('smb_enum_error', () => {
      clearSmbTimeout();
      setSmbEnumState('IDLE');
    });
    const unsubSmbCompleted = engineIPC.on('smb_enum_completed', (msg) => {
      clearSmbTimeout();
      const d = msg.data as any;
      // The subject the engine named, so the drawer cannot show this under a
      // different host. See `resultOwner`.
      const owner = String(d?.target ?? '').trim();
      if (owner) setResultOwner(prev => ({ ...prev, smb: owner }));
      setSmbEnumFindings(d);
      setSmbEnumState('SUCCESS');
    });

    const unsubVulnStart = engineIPC.on('vuln_scan_started', () => setVulnScanState('SCANNING'));
    const unsubVulnComplete = engineIPC.on('vuln_scan_completed', (msg) => {
      const d = msg.data as any;
      const target = String(d?.target ?? '').trim();
      const findings = (d?.findings as any[]) || [];
      if (target) setResultOwner(prev => ({ ...prev, vuln: target }));
      // Keep the whole payload, not just `findings`. The engine also sends which
      // ports it actually had a check for and the caveat that an empty result is
      // not a clean bill of health; all of that used to be dropped here, which
      // is how a refused scan came to render as a clean one.
      if (target) {
        setVulnScanByTarget(prev => ({
          ...prev,
          [target]: {
            findings,
            ports_examined: Array.isArray(d?.ports_examined) ? d.ports_examined : undefined,
            ports_without_a_check: Array.isArray(d?.ports_without_a_check) ? d.ports_without_a_check : undefined,
            caveat: d?.caveat ? String(d.caveat) : undefined,
            error: d?.error ? String(d.error) : undefined,
            at: Date.now(),
          },
        }));
      }
      setVulnScanFindings(findings);
      // An error means the scan did not run. It must not land in the same state
      // as a completed one, which is what rendered a green "all checks passed".
      setVulnScanState(d?.error ? 'IDLE' : 'SUCCESS');
      if (d?.error) {
        showToast(`Vulnerability scan did not run: ${d.error}`, 'error');
      }
    });

    // Traceroute listeners
    const unsubTraceHop = engineIPC.on('traceroute_hop', (msg) => {
      setTracerouteHops(prev => [...prev, msg.data]);
    });
    const unsubTraceComplete = engineIPC.on('traceroute_completed', (msg) => {
      const d = msg.data as any;
      setTracerouteAnalysis(d.analysis || []);
      setTracerouteTarget(d?.target ? String(d.target) : null);
      if (d?.target) setResultOwner(prev => ({ ...prev, traceroute: String(d.target) }));
      /*
        `ok === false` means the trace itself did not run — tracert missing,
        killed on timeout, a spawn failure. The engine used to emit this event
        unconditionally after the error event, and because this handler set DONE
        it won: a tool failure looked exactly like a host that is firewalled.
        DONE is now reserved for a trace that reached a conclusion.
      */
      if (d?.ok === false) {
        setTracerouteState('IDLE');
        if (d?.error) showToast(`Traceroute did not run: ${d.error}`, 'error');
      } else {
        setTracerouteState('DONE');
      }
    });
    const unsubTraceError = engineIPC.on('traceroute_error', () => {
      setTracerouteState('IDLE');
    });

    return () => {
      unsubWeStart();
      unsubWeFinding();
      unsubWeDone();
      unsubWeError();
      unsubVlanStart();
      unsubVlanDone();
      unsubSslDone();
      unsubSslError();
      unsubSmbStart();
      unsubSmbError();
      unsubSmbCompleted();
      unsubVulnStart();
      unsubVulnComplete();
      unsubTraceHop();
      unsubTraceComplete();
      unsubTraceError();
    };
  }, []);

  // Filter and sort host list
  /*
    One rule set, one answer per host — literally the same call the report makes.

    `getRiskLevel` used to run its own ladder: severities from the table above,
    then a fallback that scored by port number alone, where any of
    445/21/23/3389/5900/**22** open made a host HIGH. `riskEngine` has no rule for
    port 22 at all, so a host whose only open port was SSH was HIGH on this
    screen and absent from the report. MEDIUM was also drawn in purple
    (`neon-400`), outside the risk palette entirely.

    A factory login the sweep demonstrated is on the host record as
    `default_creds`, which `toHostInput` reads.
  */
  // Assessed once per host object, not once per call site per render: a card,
  // its port badges, the filter and the two headline counts all ask, and the
  // page re-renders on every host event during a sweep. Host records are
  // replaced, never mutated, so object identity is a safe cache key.
  const assessmentCache = useRef(new WeakMap<DiscoveredHost, ReturnType<typeof assessHost>>());
  const hostFindings = (host: DiscoveredHost) => {
    let findings = assessmentCache.current.get(host);
    if (!findings) {
      findings = assessHost(toHostInput(host, false));
      assessmentCache.current.set(host, findings);
    }
    return findings;
  };

  /** The rule set's worst severity for a host, or null when it raises nothing. */
  const hostSeverity = (host: DiscoveredHost) => {
    const findings = hostFindings(host);
    return findings.length ? worstOf(findings).severity : null;
  };

  /**
   * Worst severity the rule set raises about one port of one host, or null when
   * it raises nothing.
   *
   * Findings name their port in the title, which is the only link back from a
   * finding to the row that produced it. Null is distinct from INFO: INFO would
   * claim the port was assessed and found unremarkable, and a port with no rule
   * was not assessed at all.
   */
  const portSeverity = (host: DiscoveredHost, port: number) => {
    const mine = hostFindings(host).filter(f => f.title.includes(`port ${port}`));
    return mine.length ? worstOf(mine).severity : null;
  };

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
      // Type filter
      if (filterType === 'ALL') return true;
      if (filterType === 'WINDOWS') return h.os.includes('Windows');
      if (filterType === 'LINUX/UNIX') return h.os.includes('Linux') || h.os.includes('Unix');
      // "Vulnerable" means the rule set raised something, which is what the
      // VULNERABLE tile counts and what the report lists. It used to mean "has one
      // of six ports open", so the filter and the number beside it could disagree.
      if (filterType === 'VULNERABLE') return hostFindings(h).length > 0;
      return true;
    })
    .sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));

  // Auto-refresh scan history when scan completes
  useEffect(() => {
    if (!isActive && hasScanned) {
      getSessions().then(setSessions).catch(console.error);
    }
  }, [isActive, hasScanned]);



  const handleToggle = () => {
    if (isActive) {
      engineIPC.send('stop_intrusion').catch(console.error);
      stopIntrusion();
    } else {
      setShowConfig(true);
    }
  };

  const executeSweep = async () => {
    setShowConfig(false);
    /*
      Per-host inspection results belong to the sweep they were run in. They
      were left in place, so a new sweep's archive carried the previous sweep's
      SMB, TLS, VLAN, web exposure, traceroute and vulnerability results.
    */
    setSmbEnumState('IDLE');
    setSmbEnumFindings(null);
    setSslScanReport(null);
    setVlanReport(null);
    setVulnScanFindings([]);
    setVulnScanByTarget({});
    setWebExposure({});
    setTracerouteHops([]);
    setTracerouteAnalysis([]);
    setTracerouteTarget(null);
    setResultOwner({});
    startIntrusion(undefined, scanMode);

    // Save new session to DB to satisfy foreign keys
    const currentSessionId = useIntrusionStore.getState().currentSessionId;
    if (currentSessionId) {
      try {
        const ssidContext = activeSsid ? ` [${activeSsid}]` : '';
        const initialSubnet = (activeSubnet || targetSubnet) ? `${activeSubnet || targetSubnet}${ssidContext}` : `Auto-detecting...${ssidContext}`;
        await createSession(currentSessionId, initialSubnet, scanMode,
                            useEngineStore.getState().config.emulateHardware);
      } catch (err) {
        console.error('[DB] createSession error:', err);
      }
    }

    engineIPC.send('start_intrusion', {
      scan_mode: scanMode,
      session_id: currentSessionId,
      check_default_credentials: scanMode === 'DEEP' && checkDefaultCreds,
    })
      .catch(err => {
        console.error('[Intrusion] start failed:', err);
        stopIntrusion();
        window.dispatchEvent(new CustomEvent('lockon:toast', {
          detail: { message: `Could not start sweep: ${err}`, type: 'error' }
        }));
      });
  };

  const handleArchive = async () => {
    if (hostList.length === 0) return;

    setSaving(true);

    const report = {
      id: `INT-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      type: 'INTRUSION' as const,
      targetName: targetSubnet || 'UNKNOWN SUBNET',
      timestamp: Date.now(),
      summary: {
        totalNodes: Object.values(hosts).length,
        /*
          Counted through the rule set, not from a port list. This figure is
          persisted to `intel_reports.critical_nodes` and shown in the archive
          index, so a port-number heuristic here put a number in the database
          that the report's own findings table would not reproduce.
        */
        criticalNodes: Object.values(hosts)
          .filter(h => worstOf(assessHost(toHostInput(h, false))).severity === 'CRITICAL').length
      },
      rawData: {
        subnet: targetSubnet,
        // So a retest baseline taken from this archive is scoped to this sweep.
        sessionId: useIntrusionStore.getState().currentSessionId ?? null,
        hosts: Object.values(hosts),
        // Service-inspection results, frozen into the archive so the report can
        // raise them: the PDF derives every finding from this blob. Web exposure
        // results travel the same way, one entry per (host, port) checked, with
        // their completeness.
        serviceObservations: [
          ...Object.entries(vulnScanByTarget).map(([target, v]) => ({ target, ...v })),
          ...Object.values(webExposure)
            .filter(w => w.state === 'DONE')
            .map(w => ({
              target: w.target, source: 'web_exposure', port: w.port, findings: w.findings,
              complete: w.complete, caveat: w.caveat ?? null,
            })),
        ],
        /*
          The other deep-inspection results, frozen into the archive.

          The PDF derives every finding from this blob rather than from the
          `findings` table, so persisting to the database is only half the
          journey — without these the report still raises nothing for an SMBv1
          host the operator watched appear on screen.

          Traceroute is carried as context rather than as observations: "NAT
          boundary detected at hop 4" and "possible firewall" describe the path,
          not a weakness in it, and routing them through the risk rule set would
          pad the findings table with rows that are not findings.
        */
        smbEnum: smbEnumFindings,
        // The TLS inspection, frozen in alongside the rest. Without this the
        // operator can watch an expired certificate appear on screen and then
        // export a report that raises nothing for it, which is the exact failure
        // the SMB and vulnerability results were already fixed for.
        //
        // The error case is deliberately not archived. `sslScanError` means no
        // measurement was taken, and an archive is a record of measurements; a
        // report that listed a failed attempt among its results would invite it
        // to be read as one.
        tlsInspection: sslScanReport,
        // Segmentation, frozen in as context. Not routed through the risk
        // rule set: everything here except gateway reachability is inferred
        // from address ranges, and a findings count is a figure management acts
        // on. The error case is not archived, for the same reason the TLS one
        // is not.
        segmentation: vlanError ? null : vlanReport,
        traceroutePath: tracerouteAnalysis.length
          ? { target: tracerouteTarget, hops: tracerouteHops, analysis: tracerouteAnalysis }
          : null,
        // How much of each subnet was actually probed, frozen into the archive.
        // Without it the report can say "6 hosts found" but not "6 hosts found
        // out of 253 addresses, 247 of which were never contacted", and those
        // are very different statements to put in front of a manager.
        sweepScopes: Object.values(useIntrusionStore.getState().sweepScopes),
      }
    };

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

    setTimeout(() => {
      setSaving(false);
    }, 1500);
  };


  const getPhaseText = () => {
    if (progress < 30) return "PHASE 1: HOST DISCOVERY (ICMP/ARP PROBING)";
    if (progress < 85) return "PHASE 2: SERVICE ENUMERATION (PORT SCANNING)";
    return "PHASE 3: VULNERABILITY ASSESSMENT";
  };

  /*
    Hardening advice per port — deliberately no severity and no colour.

    This replaced `getPortIntel`, which was a second CVE knowledge base living in
    this component: eight ports, six CVE ids, its own severity per outcome and
    its own colours. Four of those outcomes carried a colour that contradicted
    their own severity label in the same object literal (`severity: 'MEDIUM',
    color: 'text-risk-high'`), it had no data vintage, and it appeared nowhere in
    the method appendix that the report insists is what makes a severity
    auditable.

    Worse, two of its advisories could never reach the report at all. EternalBlue
    and BlueKeep are inferred from the operating system string, while the engine's
    matcher works from banner versions — so an operator saw "CVE-2019-0708
    BlueKeep CRITICAL" on this screen and the exported document said nothing
    about it. That knowledge now lives in `engine/scanner/cve_db.py`
    (`OS_INFERRED_CVES`), arrives on the port like any other advisory, is flagged
    `inferred`, and the rule set reports it at SUSPECTED with its basis stated.

    What is left here is the part that was never a judgment: plain guidance a
    reader can act on. It cannot disagree with the rule set because it no longer
    says anything the rule set also says.
  */
  const PORT_GUIDANCE: Record<number, string> = {
    21: 'FTP is cleartext, including its credentials. Prefer SFTP or FTPS, and check whether anonymous login is permitted.',
    22: 'SSH remote access. Verify key-based authentication is enforced and password login is disabled.',
    23: 'Telnet is cleartext and has no modern justification. Replace with SSH and close the port.',
    80: 'HTTP web service. Check for default credentials and exposed admin panels, and redirect to HTTPS.',
    443: 'HTTPS web service. The certificate and protocol findings for this host are listed separately below.',
    445: 'SMB file sharing. Confirm SMBv1 is disabled and that the share list and permissions are intentional.',
    3389: 'RDP exposed. Enable Network Level Authentication and restrict the port to the networks that need it.',
    5900: 'VNC exposed. Many deployments have no password or a shared one; confirm authentication and tunnel it.',
    8080: 'Alternate HTTP port, often an admin or management interface. Check authentication and whether it should be reachable at all.',
  };


  const getRiskLevel = (host: DiscoveredHost) => {
    const findings = hostFindings(host);
    if (findings.length === 0) {
      // Nothing the rule set raises. A host with no open ports is a different
      // statement from one whose ports raised nothing, so they read differently.
      return host.open_ports.length === 0
        ? { border: 'border-space-500/20', iconText: 'text-gray-500', bg: 'bg-transparent' }
        : { border: 'border-space-500/30', iconText: 'text-gray-400', bg: 'bg-transparent' };
    }
    const c = severityClasses(worstOf(findings).severity);
    return { border: c.border, iconText: c.text, bg: c.bg };
  };

  /*
    Quick Stats, from the rule set.

    These were counted from a hardcoded port list — any of
    445/21/23/3389/5900/22 open made a host "vulnerable" — while the report
    counted the same hosts through `assessHost`. The two headline figures for one
    sweep did not have to agree, and for an SSH-only host they did not: the rule
    set has no rule for port 22.
  */
  const totalHosts = subnetHosts.length;
  const vulnerableHosts = subnetHosts.filter(h => hostFindings(h).length > 0).length;
  const criticalHosts = subnetHosts.filter(h => hostSeverity(h) === 'CRITICAL').length;
  const totalPorts = subnetHosts.reduce((sum, h) => sum + h.open_ports.length, 0);



  return (
    <div className="h-full flex flex-col pt-2 pb-6 px-4 overflow-hidden select-none relative">
      <div className="flex justify-between items-end mb-4">
        <div>
          <h2 className="text-2xl font-bold text-white text-tactical tracking-wider flex items-center gap-3">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-6 h-6 text-neon-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
            </svg>
            LAN AUDIT
          </h2>
          <div className="flex gap-2 mt-2">
            <button
              onClick={() => setViewMode('ACTIVE')}
              className={`px-3 py-1 rounded text-xs font-tactical tracking-wider transition-colors border ${viewMode === 'ACTIVE' ? 'bg-neon-500/20 text-neon-400 border-neon-500/50' : 'bg-transparent text-gray-500 border-space-500/30 hover:text-gray-300'}`}
            >
              ACTIVE RECON
            </button>
            <button
              onClick={() => setViewMode('PASSIVE')}
              className={`px-3 py-1 rounded text-xs font-tactical tracking-wider transition-colors border ${viewMode === 'PASSIVE' ? 'bg-neon-500/20 text-neon-400 border-neon-500/50' : 'bg-transparent text-gray-500 border-space-500/30 hover:text-gray-300'}`}
            >
              PASSIVE SIGINT
            </button>
          </div>
          {viewMode === 'ACTIVE' && <p className="text-sm text-gray-500 font-mono mt-2">Deep scanning local subnet layers for active vulnerable nodes.</p>}

          {/* Subnet Selector */}
          {(subnets.length > 0 || targetSubnet || activeSsid) && (
            <div className="flex flex-wrap items-center gap-2 mt-3">
              {activeSsid && (
                <div className="px-3 py-1 bg-neon-500/10 border border-neon-500/30 text-neon-400 rounded text-[10px] font-tactical flex items-center gap-2">
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M5 12.55a11 11 0 0 1 14.08 0"></path><path d="M1.42 9a16 16 0 0 1 21.16 0"></path><path d="M8.53 16.11a6 6 0 0 1 6.95 0"></path><circle cx="12" cy="20" r="1"></circle></svg>
                  {activeSsid}
                </div>
              )}
              {activeSsid && (subnets.length > 0 || targetSubnet) && (
                <div className="w-px h-4 bg-space-500/50 mx-1"></div>
              )}
              {(subnets.length > 0 ? subnets : targetSubnet ? [targetSubnet] : []).map(sub => (
                <button
                  key={sub}
                  onClick={() => setActiveSubnet(sub)}
                  className={`px-3 py-1 rounded text-[10px] font-mono tracking-wider transition-colors border ${activeSubnet === sub
                    ? 'bg-neon-500/20 text-neon-400 border-neon-500/50'
                    : 'bg-space-800 text-gray-400 border-space-500/30 hover:bg-space-700 hover:text-gray-200'
                    }`}
                >
                  {sub}
                </button>
              ))}
            </div>
          )}

          {/* A reload restarts the engine, which stops a running sweep. What it
              had found is kept, and said to be partial. */}
          {sweepInterrupted && !isActive && (
            <p data-testid="sweep-interrupted" className="mt-2 text-[10px] font-mono text-risk-high leading-relaxed max-w-xl">
              The last sweep was cut short by a reload: the hosts below are what it had found by then.
              Start the sweep again for a complete result.
            </p>
          )}

          {/* The profile CONNECT & AUDIT added stays in Windows until removed
              here, set to connect manually. Removing it is the "afterwards"
              the join promised; Windows then rejoins its usual network. Not
              during a sweep: it would drop the network being swept. */}
          {auditProfiles && auditProfiles.length > 0 && (
            <div data-testid="audit-profiles" className="flex flex-wrap items-center gap-2 mt-2 text-[10px] font-mono">
              <span className="text-gray-500">TEMPORARY WI-FI PROFILE{auditProfiles.length > 1 ? 'S' : ''}:</span>
              {auditProfiles.map(name => (
                <span key={name} className="flex items-center gap-1 px-2 py-0.5 rounded border border-risk-high/40 bg-risk-high/10 text-risk-high">
                  {name}
                  <button
                    onClick={() => forgetProfile(name).catch(console.error)}
                    disabled={isActive}
                    title={isActive ? 'Stop the sweep first: removing the profile leaves the network.' : 'Remove this profile. Windows then rejoins its usual network.'}
                    className="ml-1 font-tactical tracking-wider underline hover:text-white disabled:opacity-40 disabled:no-underline"
                  >
                    FORGET
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>

        <div className="flex gap-4 items-center">
          {isActive ? (
            <div className="text-right mr-4">
              <div className="text-[10px] font-mono text-neon-400 mb-1.5 flex items-center justify-end gap-2">
                <span className="animate-pulse">{getPhaseText()}</span>
                <span className="text-white">[{progress.toFixed(0)}%]</span>
              </div>
              <div className="w-64 h-1.5 bg-space-800 rounded overflow-hidden relative border border-space-500/30">
                <motion.div
                  className="absolute top-0 bottom-0 left-0 bg-neon-500"
                  initial={{ width: 0 }}
                  animate={{ width: `${progress}%` }}
                />
              </div>
            </div>
          ) : (
            <div className="flex gap-3">
              <button
                onClick={async () => {
                  try {
                    const data = await getSessions();
                    setSessions(data);
                    setShowHistory(true);
                  } catch (e) {
                    console.error("Failed to load sessions", e);
                  }
                }}
                className="px-4 py-2 rounded text-sm font-tactical uppercase tracking-wider transition-colors border flex items-center gap-2 bg-space-800 text-gray-300 border-space-500/30 hover:bg-space-700 hover:text-white"
              >
                <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
                SCAN HISTORY
              </button>

              {Object.values(hosts).length > 0 && (
                <button
                  onClick={handleArchive}
                  disabled={saving}
                  className={`px-4 py-2 rounded text-sm font-tactical uppercase tracking-wider transition-colors border flex items-center gap-2 ${saving
                    ? 'bg-risk-info/20 border-risk-info/50 text-risk-info cursor-default'
                    : 'bg-space-800 border-space-500/30 text-gray-300 hover:bg-space-700 hover:text-white'
                    }`}
                >
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    {saving ? (
                      <polyline points="20 6 9 17 4 12" />
                    ) : (
                      <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"></path>
                    )}
                  </svg>
                  {saving ? 'ARCHIVED' : 'SAVE INTEL'}
                </button>
              )}
            </div>
          )}

          <button
            onClick={handleToggle}
            className={`px-6 py-2 rounded text-sm font-tactical uppercase tracking-wider transition-all shadow-lg ${isActive
              ? 'bg-space-800 border border-neon-500 text-neon-400 hover:bg-space-700'
              : 'bg-neon-600 border border-neon-400 text-white hover:bg-neon-500'
              }`}
          >
            {isActive ? 'HALT SCAN' : 'INITIATE SWEEP'}
          </button>
        </div>
      </div>

      {viewMode === 'PASSIVE' ? (
        <div className="flex-1 min-h-0 mt-2">
          <PassiveSigintView />
        </div>
      ) : (
        <>
          {/* Quick Stats Strip */}
          {subnetHosts.length > 0 && (
            <div className="flex items-center gap-1 mb-3 py-2 px-3 bg-space-900/60 rounded border border-space-500/15">
              <span className="text-[9px] font-tactical text-gray-500 tracking-wider mr-2">RECON SUMMARY</span>
              <div className="w-px h-4 bg-space-500/30" />
              <div className="flex items-center gap-1.5 px-3">
                <span className="text-sm font-mono font-bold text-white">{totalHosts}</span>
                <span className="text-[9px] font-tactical text-gray-500">HOSTS</span>
              </div>
              <div className="w-px h-4 bg-space-500/30" />
              <div className="flex items-center gap-1.5 px-3">
                <span className={`text-sm font-mono font-bold ${vulnerableHosts > 0 ? 'text-risk-high' : 'text-gray-500'}`}>{vulnerableHosts}</span>
                <span className="text-[9px] font-tactical text-gray-500">VULN</span>
              </div>
              <div className="w-px h-4 bg-space-500/30" />
              <div className="flex items-center gap-1.5 px-3">
                <span className={`text-sm font-mono font-bold ${criticalHosts > 0 ? 'text-risk-critical animate-pulse' : 'text-gray-500'}`}>{criticalHosts}</span>
                <span className="text-[9px] font-tactical text-gray-500">CRITICAL</span>
              </div>
              <div className="w-px h-4 bg-space-500/30" />
              <div className="flex items-center gap-1.5 px-3">
                <span className="text-sm font-mono font-bold text-amber-400">{totalPorts}</span>
                <span className="text-[9px] font-tactical text-gray-500">PORTS</span>
              </div>
            </div>
          )}

          {/* ───────────────────────── SEGMENTATION ─────────────────────────
              `start_vlan_detect` had no caller either, and unlike the TLS scan
              it belongs to the network rather than to a host: it reads every
              subnet the sweep found, so it sits beside the recon summary and not
              in the host drawer.

              Most of what it returns is inferred rather than measured, and the
              panel is built around saying which is which. A VLAN id read off the
              third octet renders as a guess with its basis attached; a gateway
              assumed to be the first usable address says it is assumed; and only
              `gateway_alive` — one ping, one answer — is shown as a measurement.
              The engine now ships the basis strings alongside the values so this
              cannot drift apart from what the numbers actually are. */}
          {subnetHosts.length > 0 && (
            <div className="mb-3">
              {vlanState === 'IDLE' && (
                <button
                  onClick={async () => {
                    setVlanReport(null);
                    setVlanError(null);
                    try {
                      // No subnets passed: the engine reads them from the LAN
                      // scanner, which knows what was actually swept. Sending the
                      // frontend's idea of the subnets would re-derive it from
                      // host addresses and quietly disagree.
                      await engineIPC.send('start_vlan_detect', {});
                      setVlanState('SCANNING');
                    } catch (e) {
                      setVlanError(`The segmentation check could not be started — ${e instanceof Error ? e.message : String(e)}. Nothing was analysed.`);
                      setVlanState('DONE');
                    }
                  }}
                  className="w-full py-2 bg-space-900/60 hover:bg-space-800 border border-space-500/20 hover:border-indigo-500/40 text-gray-400 hover:text-indigo-300 text-[10px] font-tactical tracking-wider rounded transition-all flex items-center justify-center gap-2"
                >
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="2" y="2" width="8" height="8" rx="1" /><rect x="14" y="2" width="8" height="8" rx="1" /><rect x="2" y="14" width="8" height="8" rx="1" /><rect x="14" y="14" width="8" height="8" rx="1" /></svg>
                  ANALYSE NETWORK SEGMENTATION
                </button>
              )}

              {vlanState === 'SCANNING' && (
                <div className="w-full flex items-center justify-center gap-2 py-2 bg-space-900/60 border border-indigo-500/40 rounded">
                  <svg className="w-3.5 h-3.5 text-indigo-400 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" /></svg>
                  <span className="text-indigo-300 font-mono text-[10px]">{vlanProgress || 'PROBING SEGMENT BOUNDARIES…'}</span>
                </div>
              )}

              {vlanState === 'DONE' && (() => {
                /*
                  Collapsed to one line by default, and a table when opened.

                  The first version of this put every subnet on two lines with
                  "(basis not stated)" written out eight times, and ran to about
                  470px. It did not overlap the host cards — it is an ordinary
                  block and they sit in a `flex-1 overflow-y-auto` sibling — but
                  every pixel it took came out of their viewport, so with four
                  subnets the operator saw the bottom edge of two cards and
                  nothing else. Squeezing looks exactly like covering.

                  The qualification is said once, in a column header and a
                  footnote, instead of once per value. That was the single
                  largest thing on screen and it was repetition, not information.
                */
                const rows = Array.isArray(vlanReport?.vlan_map) ? vlanReport.vlan_map : [];
                const findings = Array.isArray(vlanReport?.findings) ? vlanReport.findings : [];
                const answered = rows.filter((v: any) => v?.gateway_alive === true).length;
                const routed = findings.find((f: any) => f?.type === 'inter_vlan');
                const worst = findings.find((f: any) => f?.severity === 'HIGH');

                // The engine's own words for why a value is what it is. Collected
                // rather than assumed, so a future basis reaches the footnote
                // instead of being quietly replaced by this file's idea of it.
                const bases = (key: string) => [...new Set(
                  rows.map((v: any) => v?.[key]).filter((b: unknown): b is string => typeof b === 'string' && !!b)
                )];
                /*
                  How many machines are in each range, and whether anyone looked.

                  The trap this avoids is printing `0`. A sweep covers one subnet
                  at a time, so the segmentation map routinely lists three ranges
                  nothing has ever probed -- and `0 found` for those would read as
                  "we looked and the VLAN is empty", which is the exact shape of
                  claim this project exists not to make. A range with no sweep
                  scope says so instead.

                  The coverage figure comes from the sweep's own record rather
                  than from the host count, because "2 found" means very different
                  things out of 254 addresses probed and out of 6.
                */
                const statsFor = (cidr: string) => {
                  const scope = sweepScopes[cidr];
                  if (!scope) return null;
                  return {
                    found: Object.values(hosts).filter(h => ipInCidr(h.ip, cidr)).length,
                    probed: scope.addressesProbed,
                    inRange: scope.addressesInRange,
                  };
                };

                const vlanBasis = bases('vlan_id_basis');
                const gwBasis = bases('gateway_basis');

                return (
                  <div className="w-full bg-space-950 border border-indigo-500/30 rounded">
                    {/* The summary line, which is the whole result for most runs. */}
                    <div className="flex items-center gap-2 px-3 py-2">
                      <button
                        onClick={() => setVlanOpen(o => !o)}
                        className="flex items-center gap-2 flex-1 min-w-0 text-left group"
                        aria-expanded={vlanOpen}
                      >
                        <svg xmlns="http://www.w3.org/2000/svg"
                          className={`w-3 h-3 shrink-0 text-gray-500 group-hover:text-indigo-300 transition-transform ${vlanOpen ? 'rotate-90' : ''}`}
                          viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                          <polyline points="9 18 15 12 9 6" />
                        </svg>
                        <span className="text-indigo-300 font-tactical tracking-widest text-[10px] shrink-0">SEGMENTATION</span>
                        {vlanError ? (
                          <span className="text-[10px] font-mono text-risk-high truncate">could not be analysed</span>
                        ) : (
                          <span className="text-[10px] font-mono text-gray-400 truncate">
                            {rows.length} subnet(s) · {answered} gateway(s) answered
                            {routed && <span className="text-risk-medium"> · inter-VLAN routing</span>}
                            {worst && <span className="text-risk-high"> · {String(worst.message ?? 'HIGH finding').slice(0, 48)}</span>}
                          </span>
                        )}
                      </button>
                      <button
                        onClick={() => setVlanState('IDLE')}
                        title="Dismiss"
                        className="p-1 text-gray-500 hover:text-white transition-colors rounded hover:bg-space-800 shrink-0"
                      >
                        <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
                      </button>
                    </div>

                    {vlanOpen && (
                      <div className="border-t border-space-500/20 px-3 py-2">
                        {vlanError ? (
                          <div className="text-[10px] font-mono text-risk-high leading-relaxed">
                            {vlanError}
                            <div className="text-gray-400 mt-1">
                              Nothing here says this network is segmented or flat — only that it was not analysed.
                            </div>
                          </div>
                        ) : (
                          <>
                            {/* The findings first: they are the result, the table is the evidence. */}
                            {findings.length > 0 && (
                              <div className="space-y-1 mb-2">
                                {findings.map((f: any, i: number) => (
                                  <div key={i} className={`text-[10px] font-mono leading-relaxed rounded px-2 py-1 border ${
                                    f.severity === 'HIGH' ? 'bg-risk-high/10 border-risk-high/40 text-risk-high'
                                      : 'bg-space-900/60 border-space-500/20 text-gray-400'
                                  }`}>
                                    <span className="font-bold">{String(f?.severity ?? 'INFO')}</span> — {String(f?.message ?? 'no message')}
                                  </div>
                                ))}
                              </div>
                            )}

                            {rows.length > 0 && (
                              // Capped and scrolled: a sweep of a dozen subnets must
                              // not take the host list's viewport with it, which is
                              // the fault this whole rewrite is for.
                              <div className="max-h-48 overflow-y-auto no-scrollbar">
                                <table className="w-full text-[10px] font-mono border-collapse">
                                  <thead className="sticky top-0 bg-space-950">
                                    <tr className="text-gray-600 text-left">
                                      <th className="font-normal pb-1 pr-3">SUBNET</th>
                                      <th className="font-normal pb-1 pr-3">VLAN<span className="text-gray-700">*</span></th>
                                      <th className="font-normal pb-1 pr-3">GATEWAY<span className="text-gray-700">*</span></th>
                                      <th className="font-normal pb-1 pr-3">CLASS</th>
                                      <th className="font-normal pb-1 pr-3">HOSTS</th>
                                      <th className="font-normal pb-1 text-right">GATEWAY</th>
                                    </tr>
                                  </thead>
                                  <tbody>
                                    {rows.map((v: any, i: number) => (
                                      <tr key={i} className="border-t border-space-500/10">
                                        <td className="py-1 pr-3 text-gray-200 whitespace-nowrap">{String(v?.subnet ?? '?')}</td>
                                        {v?.error ? (
                                          <td colSpan={5} className="py-1 text-risk-high">could not be read: {String(v.error)}</td>
                                        ) : (
                                          <>
                                            <td className="py-1 pr-3 text-gray-400">{v?.vlan_id != null ? String(v.vlan_id) : '—'}</td>
                                            <td className="py-1 pr-3 text-gray-400 whitespace-nowrap">{v?.gateway ? String(v.gateway) : '—'}</td>
                                            <td className="py-1 pr-3 text-gray-500 whitespace-nowrap">{String(v?.network_class ?? '—')}</td>
                                            {(() => {
                                              const stats = statsFor(String(v?.subnet ?? ''));
                                              return (
                                                <td
                                                  className={`py-1 pr-3 whitespace-nowrap ${stats ? 'text-gray-300' : 'text-gray-600'}`}
                                                  title={stats
                                                    ? `${stats.found} host(s) answered out of ${stats.probed} address(es) probed in a range of ${stats.inRange}`
                                                    : 'no sweep has covered this range, so nothing is known about what is in it'}
                                                >
                                                  {stats
                                                    ? <>{stats.found} found <span className="text-gray-600">/ {stats.probed} probed</span></>
                                                    : 'not swept'}
                                                </td>
                                              );
                                            })()}
                                            {/*
                                              Three states, and the third is not "no".
                                              A /31 has no first usable host, so nothing
                                              was pinged — printing "no" for it would
                                              report a gateway that failed to answer.
                                            */}
                                            <td className={`py-1 text-right whitespace-nowrap ${
                                              v?.gateway_alive === true ? 'text-signal-strong'
                                                : v?.gateway_alive === false ? 'text-gray-500'
                                                : 'text-gray-600'
                                            }`}>
                                              {v?.gateway_alive === true ? 'answered'
                                                : v?.gateway_alive === false ? 'no reply'
                                                : 'not probed'}
                                            </td>
                                          </>
                                        )}
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            )}

                            {/*
                              The qualification, once.

                              Built from the basis strings the engine sent rather
                              than written here, so a column whose derivation
                              changes cannot keep a footnote that describes the
                              old one.
                            */}
                            <div className="text-gray-600 text-[10px] font-mono leading-relaxed mt-2 pt-2 border-t border-space-500/20">
                              {`* ${vlanBasis.length === 1 ? `VLAN ${vlanBasis[0]}` : 'VLAN id inferred'}; ${gwBasis.length === 1 ? `gateway ${gwBasis[0]}` : 'gateway assumed'}. Read from the address ranges, not read from any switch — only the gateway reachability column was measured. Confirm against the switch configuration before recording this as the network’s segmentation. HOSTS counts what this sweep found in each range and how much of it was probed; a range no sweep has covered says so rather than showing zero.`}
                            </div>
                          </>
                        )}
                      </div>
                    )}
                  </div>
                );
              })()}
            </div>
          )}

          {/* Quick Filters + Search */}
          {subnetHosts.length > 0 && (
            <div className="flex items-center gap-2 mb-4 border-b border-space-500/20 pb-3">
              {(['ALL', 'WINDOWS', 'LINUX/UNIX', 'VULNERABLE'] as FilterType[]).map((f) => (
                <button
                  key={f}
                  onClick={() => setFilterType(f)}
                  className={`px-4 py-1.5 rounded-sm text-[10px] font-tactical tracking-wider border transition-colors whitespace-nowrap ${filterType === f
                    ? 'bg-space-700 text-white border-space-400'
                    : 'bg-transparent text-gray-500 border-space-500/30 hover:bg-space-800 hover:text-gray-300'
                    }`}
                >
                  {f}
                </button>
              ))}

              {/* Search — fills remaining space */}
              <div className="relative flex-1 ml-1">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-gray-500 absolute left-2.5 top-1/2 -translate-y-1/2" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" /></svg>
                <input
                  type="text"
                  placeholder="Search IP, hostname, port, service..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full bg-space-900 border border-space-500/30 rounded pl-8 pr-8 py-1.5 text-xs font-mono text-gray-300 placeholder-gray-600 focus:border-neon-500/50 focus:outline-none transition-colors"
                />
                {searchQuery && (
                  <button onClick={() => setSearchQuery('')} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-gray-500 hover:text-gray-300">
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" /></svg>
                  </button>
                )}
              </div>
              <span className="text-[10px] text-gray-500 font-mono whitespace-nowrap">{hostList.length} Nodes</span>
            </div>
          )}

          <div className="flex-1 overflow-y-auto no-scrollbar pb-10">
            {!isActive && subnetHosts.length === 0 && (
              hasScanned ? (
                <div className="h-full flex flex-col items-center justify-center border-2 border-dashed border-space-500/20 rounded-xl p-6 bg-space-900/30">
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-16 h-16 text-risk-high mb-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line>
                  </svg>
                  <h3 className="text-xl font-tactical text-gray-300 tracking-wider mb-4">NO TARGETS DETECTED</h3>

                  <div className="bg-space-950/60 border border-space-500/30 rounded-lg p-5 max-w-2xl w-full text-left">
                    <h4 className="text-xs font-tactical text-risk-high mb-3 flex items-center gap-2">
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polygon points="10.29 3.86 1.82 18 2 21 22 21 22.18 18 13.71 3.86 10.29 3.86"></polygon><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
                      TACTICAL ADVISORY: ZERO NODE RESPONSE
                    </h4>
                    <ul className="space-y-3 text-sm font-mono text-gray-400">
                      <li className="flex gap-2">
                        <span className="text-neon-500 mt-0.5">»</span>
                        <div><strong className="text-gray-300">AP Isolation Active:</strong> Public Wi-Fi networks (hotels, cafes, hospitals) typically block client-to-client communication. This is a network restriction, not a scanner fault.</div>
                      </li>
                      <li className="flex gap-2">
                        <span className="text-neon-500 mt-0.5">»</span>
                        <div><strong className="text-gray-300">Firewall / Stealth Mode:</strong> Targets may be dropping ICMP (Ping) and ARP probes entirely. Try running a <span className="text-neon-400">DEEP SCAN</span> to bypass basic filters.</div>
                      </li>
                      <li className="flex gap-2">
                        <span className="text-neon-500 mt-0.5">»</span>
                        <div><strong className="text-gray-300">Subnet Mismatch:</strong> Ensure the target subnet ({targetSubnet}) aligns with the physical network architecture.</div>
                      </li>
                    </ul>
                  </div>
                </div>
              ) : (
                <div className="h-full flex flex-col items-center justify-center border-2 border-dashed border-space-500/20 rounded-xl p-10 bg-space-900/30 relative overflow-hidden group">
                  {/* Tactical Radar Background */}
                  <div className="absolute inset-0 flex items-center justify-center opacity-[0.03] group-hover:opacity-10 transition-opacity duration-1000">
                    <div className="w-[500px] h-[500px] rounded-full border-2 border-space-400 animate-[spin_10s_linear_infinite] border-t-transparent border-l-transparent"></div>
                    <div className="absolute w-[350px] h-[350px] rounded-full border border-space-400 border-dashed animate-[spin_15s_linear_infinite_reverse]"></div>
                    <div className="absolute w-[200px] h-[200px] rounded-full border border-space-400"></div>
                    <div className="absolute w-full h-[1px] bg-space-400"></div>
                    <div className="absolute h-full w-[1px] bg-space-400"></div>
                  </div>

                  <div className="relative z-10 flex flex-col items-center">
                    <img src="/illustrations/awaiting.svg" alt="Awaiting Orders" className="w-36 h-36 opacity-50 mb-4" />
                    <h3 className="text-lg font-tactical text-gray-400 tracking-wider mb-2">AWAITING ORDERS</h3>
                    <p className="text-sm font-mono text-gray-600 max-w-md text-center">
                      Initiate subnet sweep to map out connected devices, identify open service ports, and evaluate potential intrusion vectors within the Local Area Network.
                    </p>
                  </div>
                </div>
              )
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              <AnimatePresence>
                {hostList.map((host) => {
                  const risk = getRiskLevel(host);
                  return (
                    <motion.div
                      key={host.ip}
                      initial={{ opacity: 0, scale: 0.95 }}
                      animate={{ opacity: 1, scale: 1 }}
                      exit={{ opacity: 0, scale: 0.95 }}
                      transition={{ duration: 0.2 }}
                      className={`glass-card p-5 relative overflow-hidden group border ${risk.border} ${risk.bg} transition-all duration-300`}
                    >
                      {host.isGateway && (
                        <div className="absolute top-0 right-0 bg-neon-500/10 px-3 py-1 text-[10px] font-tactical text-neon-400 border-b border-l border-neon-500/30 rounded-bl-lg">
                          NETWORK GATEWAY
                        </div>
                      )}
                      {newDevices.includes(host.ip) && !host.isGateway && (
                        <div className="absolute top-0 right-0 bg-neon-500/20 px-3 py-1 text-[10px] font-tactical text-neon-400 border-b border-l border-neon-500/50 rounded-bl-lg animate-pulse">
                          NEW TARGET
                        </div>
                      )}

                      <div className="flex items-start gap-4 mb-4 mt-2">
                        <div className="flex items-center justify-center w-14 h-14 shrink-0">
                          {(() => {
                            const os = host.os || '';
                            const iconClass = "w-14 h-14 object-contain";
                            // Priority-ordered icon matching
                            const iconMap: [RegExp, string][] = [
                              [/Apple|macOS|iOS/i, 'Apple'],
                              [/Android/i, 'Android'],
                              [/Console|Nintendo|Xbox|PlayStation/i, 'Console'],
                              [/TV|Media|Chromecast/i, 'TV'],
                              [/Camera|NVR|DVR/i, 'Camera'],
                              [/Printer/i, 'Printer'],
                              [/Windows Server/i, 'Windows'],
                              [/Database|MSSQL|Memcached|Cache/i, 'Database'],
                              [/Virtual Machine|Hyper-V|VirtualBox|VMware/i, 'VM'],
                              [/Docker|Container|Kubernetes/i, 'Docker'],
                              [/Hypervisor|ESXi|Proxmox/i, 'Server'],
                              [/IPMI|iLO|iDRAC|Server Management/i, 'Server'],
                              [/Firewall|pfSense|FortiGate/i, 'Firewall'],
                              [/IoT Device|IoT Smart/i, 'IoT'],
                              [/Router|Cisco|MikroTik/i, 'Router'],
                              [/Smart Speaker|Sonos|Alexa/i, 'Speaker'],
                              [/IoT|Smart Device/i, 'IoT'],
                              [/Storage|NAS|Synology|QNAP/i, 'NAS'],
                              [/Mobile Phone|Random MAC/i, 'Android'],
                              [/Windows/i, 'Windows'],
                              [/Linux|Unix|Raspberry/i, 'Linux'],
                              [/Server/i, 'Server'],
                            ];
                            const match = iconMap.find(([re]) => re.test(os));
                            const icon = match ? match[1] : 'Unknown';
                            return icon === 'Unknown'
                              ? <img src={`/icons/devices/Unknown.svg`} alt="Unknown" className={`${iconClass} opacity-70`} />
                              : <img src={`/icons/devices/${icon}.svg`} alt={icon} className={iconClass} />;
                          })()}
                        </div>
                        <div>
                          <h3 className={`text-xl font-mono font-bold ${risk.iconText.replace('text-', 'text-').replace('-500', '-300')}`}>{host.ip}</h3>
                          <p className="text-xs font-mono text-gray-400 mt-1">{host.hostname}</p>
                          <p className="text-[10px] font-tactical text-gray-500 uppercase mt-1">{host.os}</p>
                        </div>
                      </div>

                      <div className="bg-space-950/60 rounded border border-space-500/20 p-3">
                        <div className="text-[10px] font-mono text-gray-500 mb-2">IDENTIFIED SERVICES</div>
                        {host.open_ports.length > 0 ? (
                          <div className="flex flex-wrap gap-2">
                            {host.open_ports.map((p, i) => {
                              /*
                                Coloured by what the rule set says about this
                                port, not by the port number. The old branch
                                painted anything in a hardcoded list HIGH,
                                including port 22 — which the rule set does not
                                consider a finding at all.
                              */
                              const sev = portSeverity(host, p.port);
                              const badgeStyle = sev
                                ? `${severityClasses(sev).bg} ${severityClasses(sev).border} ${severityClasses(sev).text}`
                                : 'bg-space-800 border-space-500/50 text-gray-300';
                              const dotStyle = sev
                                ? `${severityClasses(sev).dot}${sev === 'CRITICAL' || sev === 'HIGH' ? ' animate-pulse' : ''}`
                                : 'bg-gray-400';

                              return (
                                <span key={`${p.port}-${i}`} className={`text-xs font-mono border px-2 py-0.5 rounded flex items-center gap-1.5 transition-colors cursor-default ${badgeStyle}`}>
                                  <span className={`w-1.5 h-1.5 rounded-full ${dotStyle}`} />
                                  {p.port} {p.service}
                                </span>
                              );
                            })}
                          </div>
                        ) : (
                          <span className="text-xs font-mono text-gray-600 block">No open target ports detected.</span>
                        )}
                      </div>

                      <button
                        onClick={() => setSelectedHostIp(host.ip)}
                        className={`w-full mt-4 py-2 border ${risk.border} text-xs font-tactical uppercase tracking-widest rounded transition-all duration-300 bg-space-900/50 hover:bg-neon-500 hover:text-space-950 hover:border-neon-500 ${risk.iconText.replace('text-', 'text-')} hover:text-space-950`}
                      >
                        Analyze Node
                      </button>
                    </motion.div>
                  );
                })}
              </AnimatePresence>
            </div>
          </div>
        </>
      )}

      {/* Sweep Configurator Modal */}
      <AnimatePresence>
        {showConfig && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="absolute inset-0 z-50 flex items-center justify-center bg-space-950/80 backdrop-blur-sm p-4"
          >
            <motion.div
              initial={{ scale: 0.95, y: 20 }}
              animate={{ scale: 1, y: 0 }}
              exit={{ scale: 0.95, y: 20 }}
              className="bg-space-900 border border-neon-500/30 rounded-xl shadow-2xl max-w-lg w-full overflow-hidden"
            >
              <div className="bg-space-950/50 px-6 py-4 border-b border-space-500/20 flex justify-between items-center">
                <div className="flex items-center gap-3">
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-neon-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <circle cx="12" cy="12" r="3"></circle>
                    <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
                  </svg>
                  <h3 className="text-white font-tactical tracking-wider">SWEEP CONFIGURATOR</h3>
                </div>
                <button onClick={() => setShowConfig(false)} className="text-gray-500 hover:text-white transition-colors">
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
                </button>
              </div>

              <div className="p-6">
                <div className="mb-6 bg-space-950/30 p-4 rounded-lg border border-space-500/20">
                  <div className="text-[10px] font-mono text-gray-500 mb-1">TARGET NETWORK</div>
                  <div className="text-neon-400 font-mono flex items-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-risk-low animate-pulse"></span>
                    {subnets.length > 1
                      ? `Auto-scanning ${subnets.length} subnets...`
                      : activeSubnet || targetSubnet || "Auto-detecting local subnet..."
                    }
                  </div>
                  {subnets.length > 1 && (
                    <div className="flex flex-wrap gap-1.5 mt-2">
                      {subnets.map(s => (
                        <span key={s} className="text-[9px] font-mono text-gray-400 bg-space-800/80 border border-space-500/20 px-1.5 py-0.5 rounded">{s}</span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider">Sweep Mode</div>
                <div className="space-y-3">
                  <button
                    onClick={() => setScanMode('QUICK')}
                    className={`w-full flex items-center gap-4 p-4 rounded-lg border transition-all text-left ${scanMode === 'QUICK' ? 'bg-space-800 border-neon-500' : 'bg-space-950/30 border-space-500/20 hover:border-space-500/50 hover:bg-space-800/50'}`}
                  >
                    <div className={`p-2 rounded ${scanMode === 'QUICK' ? 'bg-neon-500/20 text-neon-400' : 'bg-space-800 text-gray-400'}`}>
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon></svg>
                    </div>
                    <div className="flex-1">
                      <div className="flex items-center justify-between">
                        <div className={`font-tactical tracking-wider ${scanMode === 'QUICK' ? 'text-white' : 'text-gray-300'}`}>QUICK SWEEP</div>
                        <span className="text-[9px] font-mono text-gray-600 bg-space-950/50 px-1.5 py-0.5 rounded">9 PORTS</span>
                      </div>
                      <div className="text-xs font-mono text-gray-500 mt-1">Scans top 9 common ports (FTP, SSH, Telnet, HTTP, HTTPS, SMB, NetBIOS, RDP, HTTP-Alt).</div>
                    </div>
                  </button>

                  {/*
                    Port counts are stated to the operator and end up in the
                    report as the scope of the sweep, so they have to match
                    TARGET_PORTS and the DEEP block in engine/scanner/lan.py.
                    They drifted once already: seventeen ports were added for
                    extended VA coverage and this card still said 30 TCP.
                  */}
                  <button
                    onClick={() => setScanMode('DEEP')}
                    className={`w-full flex items-center gap-4 p-4 rounded-lg border transition-all text-left ${scanMode === 'DEEP' ? 'bg-space-800 border-risk-high' : 'bg-space-950/30 border-space-500/20 hover:border-space-500/50 hover:bg-space-800/50'}`}
                  >
                    <div className={`p-2 rounded ${scanMode === 'DEEP' ? 'bg-risk-high/20 text-risk-high' : 'bg-space-800 text-gray-400'}`}>
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><circle cx="12" cy="12" r="6"></circle><circle cx="12" cy="12" r="2"></circle></svg>
                    </div>
                    <div className="flex-1">
                      <div className="flex items-center justify-between">
                        <div className={`font-tactical tracking-wider ${scanMode === 'DEEP' ? 'text-white' : 'text-gray-300'}`}>DEEP SCAN</div>
                        <span className="text-[9px] font-mono text-gray-600 bg-space-950/50 px-1.5 py-0.5 rounded">43 PORTS</span>
                      </div>
                      <div className="text-xs font-mono text-gray-500 mt-1">36 TCP + 7 UDP ports. Includes databases, APIs, AD/Kerberos, SNMP and SSL analysis. Default-credential check is optional, below.</div>
                    </div>
                  </button>

                  <button
                    onClick={() => setScanMode('STEALTH')}
                    className={`w-full flex items-center gap-4 p-4 rounded-lg border transition-all text-left ${scanMode === 'STEALTH' ? 'bg-space-800 border-gray-400' : 'bg-space-950/30 border-space-500/20 hover:border-space-500/50 hover:bg-space-800/50'}`}
                  >
                    <div className={`p-2 rounded ${scanMode === 'STEALTH' ? 'bg-gray-700 text-gray-300' : 'bg-space-800 text-gray-400'}`}>
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M2 12h3l3 -9l5 18l3 -9h5"></path></svg>
                    </div>
                    <div className="flex-1">
                      <div className="flex items-center justify-between">
                        <div className={`font-tactical tracking-wider ${scanMode === 'STEALTH' ? 'text-white' : 'text-gray-300'}`}>STEALTH MODE</div>
                        <span className="text-[9px] font-mono text-gray-600 bg-space-950/50 px-1.5 py-0.5 rounded">9 PORTS</span>
                      </div>
                      <div className="text-xs font-mono text-gray-500 mt-1">Ports shuffled and probed one at a time, with randomized gaps between ports and hosts. Quieter and far less bursty than a normal sweep — but a full-subnet scan is still a pattern an IDS correlates, so read this as lower-noise, not invisible.</div>
                      {scanMode === 'STEALTH' && (
                        <div className="mt-2 space-y-1.5">
                          <div className="flex items-start gap-1.5 text-[10px] font-mono text-amber-400/80 bg-amber-500/5 border border-amber-500/15 rounded px-2 py-1.5">
                            <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                            <span>10× slower than Quick Sweep. Ports are probed one at a time with random gaps, so it tests whether your IDS/IPS notices a slow, spread-out sweep.</span>
                          </div>
                          <div className="flex items-start gap-1.5 text-[10px] font-mono text-gray-500 bg-space-950/50 border border-space-500/15 rounded px-2 py-1.5">
                            <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
                            <span>May find fewer hosts than QUICK/DEEP. Use it to check your own monitoring; compare what your IDS logged against this run.</span>
                          </div>
                        </div>
                      )}
                    </div>
                  </button>
                </div>

                {scanMode === 'DEEP' && (
                  <label className="mt-4 flex items-start gap-3 p-3 rounded-lg bg-space-950/40 border border-space-500/15 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={checkDefaultCreds}
                      onChange={e => setCheckDefaultCreds(e.target.checked)}
                      className="mt-0.5 accent-amber-500"
                      data-testid="default-creds-toggle"
                    />
                    <span>
                      <span className="block text-[11px] font-tactical tracking-wider text-gray-200">CHECK DEFAULT CREDENTIALS</span>
                      <span className="block text-[10px] font-mono text-gray-500 mt-0.5 leading-relaxed">
                        Tries a short list of factory logins (admin/admin, root/root …) on SSH, FTP and
                        HTTP Basic auth. These are real login attempts: they appear in device logs and
                        can trip a lockout policy. Off by default.
                      </span>
                    </span>
                  </label>
                )}

                {/* Estimated Time Indicator */}
                <div className="mt-4 p-3 rounded-lg bg-space-950/40 border border-space-500/15 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-gray-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
                    <span className="text-[10px] font-mono text-gray-500">ESTIMATED TIME {subnets.length > 1 ? `(${subnets.length} SUBNETS)` : ''}</span>
                  </div>
                  <span className={`text-[10px] font-tactical tracking-wider ${scanMode === 'QUICK' ? 'text-neon-400' : scanMode === 'DEEP' ? 'text-risk-high' : 'text-gray-400'}`}>
                    {scanMode === 'QUICK'
                      ? subnets.length > 2 ? '~1 — 2 MIN' : '~30 SEC — 1 MIN'
                      : scanMode === 'DEEP'
                        ? subnets.length > 2 ? '~5 — 10 MIN' : '~3 — 5 MIN'
                        : subnets.length > 2 ? '~10 — 30 MIN' : '~5 — 15 MIN'
                    }
                  </span>
                </div>
              </div>

              <div className="p-4 bg-space-950/80 border-t border-space-500/20 flex justify-end gap-3">
                <button
                  onClick={() => setShowConfig(false)}
                  className="px-4 py-2 text-xs font-tactical text-gray-400 hover:text-white transition-colors"
                >
                  CANCEL
                </button>
                <button
                  onClick={executeSweep}
                  className="px-6 py-2 bg-neon-600 hover:bg-neon-500 text-white text-xs font-tactical tracking-wider rounded transition-colors"
                >
                  START SWEEP
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Node Intelligence Drawer */}
      <AnimatePresence>
        {selectedHost && (
          <>
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => { setSelectedHostIp(null); setTracerouteState('IDLE'); setTracerouteHops([]); setTracerouteAnalysis([]); setTracerouteTarget(null); }}
              className="fixed inset-0 z-[100] bg-space-950/60 backdrop-blur-sm"
            />
            <motion.div
              initial={{ x: '100%' }}
              animate={{ x: 0 }}
              exit={{ x: '100%' }}
              transition={{ type: 'spring', damping: 25, stiffness: 200 }}
              className="fixed top-0 right-0 bottom-0 w-full max-w-md bg-space-900 border-l border-space-500/30 z-[110] shadow-[-20px_0_50px_rgba(0,0,0,0.5)] flex flex-col"
            >
              <div className="p-6 border-b border-space-500/20 bg-space-950/50 flex justify-between items-start">
                <div>
                  <div className="text-[10px] font-mono text-neon-500 mb-1">HOST DETAIL</div>
                  <h2 className="text-2xl font-mono font-bold text-white tracking-wider">{selectedHost.ip}</h2>
                  <p className="text-sm font-tactical text-gray-400 mt-1">{selectedHost.hostname}</p>
                </div>
                <button onClick={() => { setSelectedHostIp(null); }} className="p-2 text-gray-500 hover:text-white bg-space-800 border border-space-500/20 hover:border-space-500/50 rounded transition-colors">
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
                </button>
              </div>

              <div className="flex-1 overflow-y-auto p-6 space-y-6">
                {/* OS Fingerprint */}
                <div className="bg-space-950/30 rounded-lg border border-space-500/20 p-4">
                  <h3 className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider">Fingerprint Data</h3>
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <div className="text-[10px] font-tactical text-gray-600 mb-1">OPERATING SYSTEM</div>
                      <div className="text-sm font-mono text-gray-300">{selectedHost.os}</div>

                      <div className="text-[10px] font-tactical text-gray-600 mt-3 mb-1">HARDWARE VENDOR</div>
                      <div className="text-sm font-mono text-gray-300">{selectedHost.vendor || 'Unknown / Unassigned'}</div>
                    </div>
                    <div>
                      <div className="text-[10px] font-tactical text-gray-600 mb-1">MAC ADDRESS</div>
                      <div className="text-sm font-mono text-gray-300">{selectedHost.mac ? selectedHost.mac.toUpperCase() : 'XX:XX:XX:XX:XX:XX'}</div>
                    </div>
                  </div>
                </div>

                {/* Sighting history. The query behind this existed but nothing
                    ever called it, so "have we seen this device before?" — the
                    first question about an unexpected host — was unanswerable. */}
                {selectedHost.mac && (
                  <div>
                    <h3 className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider flex items-center justify-between">
                      <span>Sighting History</span>
                      <span className="text-gray-600 border border-gray-600/30 px-1.5 py-0.5 rounded text-[8px]">
                        {deviceHistory.length} RECORD{deviceHistory.length === 1 ? '' : 'S'}
                      </span>
                    </h3>
                    {historyLoading ? (
                      <div className="text-xs font-mono text-gray-600">Loading history…</div>
                    ) : deviceHistory.length === 0 ? (
                      <div className="text-xs font-mono text-gray-600">
                        First time this MAC has been recorded. Nothing to compare against yet.
                      </div>
                    ) : (
                      <div className="space-y-2">
                        {addressChanges.length > 1 && (
                          <div className="text-[10px] font-tactical text-risk-high bg-risk-high/10 border border-risk-high/30 rounded px-2 py-1.5">
                            This MAC has held {addressChanges.length} different IP addresses
                            ({addressChanges.map(a => a.ip).join(', ')}) — the device is roaming or
                            being re-addressed.
                          </div>
                        )}
                        <div className="max-h-40 overflow-y-auto space-y-1">
                          {deviceHistory.slice(0, 20).map((h, i) => (
                            <div key={`${h.session_id}-${i}`} className="flex items-center justify-between text-[10px] font-mono bg-space-900 border border-space-500/20 rounded px-2 py-1">
                              <span className="text-gray-300">{h.ip}</span>
                              <span className="text-gray-600 truncate max-w-[120px]">{h.subnet || '—'}</span>
                              <span className="text-gray-500">{new Date(h.discovered_at).toLocaleString()}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Vulnerability Matrix */}
                <div>
                  <h3 className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider flex items-center justify-between">
                    <span>Vulnerability Matrix</span>
                    <span className="text-gray-600 border border-gray-600/30 px-1.5 py-0.5 rounded text-[8px]">CVE DATABASE</span>
                  </h3>
                  {selectedHost.open_ports.length > 0 ? (
                    <div className="space-y-3">
                      {(selectedHost.open_ports || []).map((p: any, i: number) => {
                        /*
                          The severity on this card is the rule set's, and the
                          guidance underneath is advice rather than a verdict.
                          They used to be one object from `getPortIntel`, which is
                          how a card could show `MEDIUM` in HIGH's colour.
                        */
                        const sev = portSeverity(selectedHost, p.port);
                        const guidance = PORT_GUIDANCE[p.port];
                        return (
                          <div key={`${p.port}-${i}`} className={`p-4 rounded-lg border ${sev ? `${severityClasses(sev).border} bg-space-800/50` : 'border-space-500/20 bg-space-950/30'}`}>
                            <div className="flex justify-between items-start mb-2">
                              <div className="flex items-center gap-2">
                                <span className={`text-[10px] font-mono px-2 py-0.5 rounded bg-space-900 border ${sev ? severityClasses(sev).border : 'border-space-500/50'} text-gray-300`}>
                                  {p.protocol || 'TCP'} {p.port}
                                </span>
                                <span className="text-sm font-tactical text-gray-400">{p.service}</span>
                              </div>
                              {sev && (
                                <span className={`text-[10px] font-tactical px-2 py-0.5 rounded border ${severityClasses(sev).border} ${severityClasses(sev).text}`}>
                                  {sev}
                                </span>
                              )}
                            </div>

                            {!(p.cves && p.cves.length > 0) && guidance ? (
                              <div className="mt-3 text-xs font-mono text-gray-500">{guidance}</div>
                            ) : p.cves && p.cves.length > 0 ? (
                              <div className="mt-3 space-y-2">
                                {p.cves.map((c: any, ci: number) => (
                                  <div key={ci}>
                                    <div className="text-xs font-mono text-gray-400">
                                      <span className={severityClasses(c.severity).text}>{c.cve}</span> — {c.description}
                                    </div>
                                    {/* Exploit Suggestion Panel */}
                                    {c.exploit && (
                                      <div className="mt-2 ml-2 p-2.5 rounded border border-amber-500/20 bg-amber-500/5 space-y-2">
                                        <div className="text-[9px] font-tactical text-amber-400 tracking-wider flex items-center gap-1.5">
                                          <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>
                                          EXPLOIT SUGGESTION
                                        </div>
                                        {c.exploit.metasploit && (
                                          <div className="flex items-center gap-2">
                                            <span className="text-[9px] font-tactical text-gray-500 shrink-0 w-14">MSF:</span>
                                            <code className="text-[10px] font-mono text-red-400 bg-space-900 px-1.5 py-0.5 rounded border border-space-500/20 flex-1 truncate">{c.exploit.metasploit}</code>
                                            <button onClick={() => { navigator.clipboard.writeText(`use ${c.exploit.metasploit}`); setCopiedCmd(c.exploit.metasploit); setTimeout(() => setCopiedCmd(null), 2000); }} className="text-[8px] font-mono text-gray-500 hover:text-white px-1.5 py-0.5 border border-space-500/30 rounded hover:border-amber-500/50 transition-colors shrink-0">
                                              {copiedCmd === c.exploit.metasploit ? '✓' : 'COPY'}
                                            </button>
                                          </div>
                                        )}
                                        {c.exploit.manual && (
                                          <div className="flex items-center gap-2">
                                            <span className="text-[9px] font-tactical text-gray-500 shrink-0 w-14">CMD:</span>
                                            <code className="text-[10px] font-mono text-amber-300 bg-space-900 px-1.5 py-0.5 rounded border border-space-500/20 flex-1 truncate">{c.exploit.manual.replace('TARGET', selectedHost?.ip || 'TARGET')}</code>
                                            <button onClick={() => { const cmd = c.exploit.manual.replace('TARGET', selectedHost?.ip || 'TARGET'); navigator.clipboard.writeText(cmd); setCopiedCmd(c.exploit.manual); setTimeout(() => setCopiedCmd(null), 2000); }} className="text-[8px] font-mono text-gray-500 hover:text-white px-1.5 py-0.5 border border-space-500/30 rounded hover:border-amber-500/50 transition-colors shrink-0">
                                              {copiedCmd === c.exploit.manual ? '✓' : 'COPY'}
                                            </button>
                                          </div>
                                        )}
                                        <div className="text-[9px] font-mono text-gray-500">
                                          <span className="text-gray-600">Risk:</span> <span className="text-amber-400/80">{c.exploit.risk}</span>
                                        </div>
                                      </div>
                                    )}
                                  </div>
                                ))}
                              </div>
                            ) : (
                              <div className="mt-2 text-[10px] font-mono text-gray-600">No known critical vulnerabilities mapped to this port signature.</div>
                            )}

                            {(p.service_name || p.server_header || p.banner) && (
                              <div className="mt-2 pt-2 border-t border-space-500/10">
                                {p.service_name && <div className="text-[10px] text-gray-400 font-mono">Service: <span className="text-gray-200">{p.service_name} {p.service_version || ''}</span></div>}
                                {p.server_header && <div className="text-[10px] text-gray-400 font-mono mt-1">Header: <span className="text-gray-200">{p.server_header}</span></div>}
                                {p.banner && !p.server_header && !p.service_name && <div className="text-[10px] text-gray-500 font-mono mt-1 truncate">{p.banner}</div>}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="p-4 rounded-lg border border-space-500/20 bg-space-950/30 text-center">
                      <span className="text-sm font-mono text-gray-500">No open ports detected. Node appears secure.</span>
                    </div>
                  )}
                </div>

                {/* Traceroute Results */}
                {tracerouteState !== 'IDLE' && ownsResult('traceroute', selectedHost.ip) && (
                  <div className="bg-space-950/30 rounded-lg border border-space-500/20 p-4">
                    <h3 className="text-[10px] font-mono text-gray-500 mb-3 uppercase tracking-wider flex items-center justify-between">
                      <span className="flex items-center gap-2">
                        <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 text-neon-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                        ROUTE TRACE
                      </span>
                      {tracerouteState === 'TRACING' && <span className="text-neon-400 text-[9px] animate-pulse">TRACING...</span>}
                      {tracerouteState === 'DONE' && <span className="text-gray-600 text-[9px]">{tracerouteHops.length} HOPS</span>}
                    </h3>

                    {/* Hop List */}
                    <div className="space-y-1">
                      {tracerouteHops.map((hop: any, idx: number) => (
                        <div key={idx} className="flex items-center gap-2 group">
                          <span className="text-[10px] font-mono text-gray-600 w-5 text-right shrink-0">{hop.hop}</span>
                          <div className={`flex-1 flex items-center gap-2 px-2 py-1 rounded border transition-colors ${
                            hop.timeout ? 'border-space-500/10 bg-space-900/30' :
                            hop.is_target ? 'border-neon-500/30 bg-neon-500/5' :
                            'border-space-500/15 bg-space-950/40 hover:border-space-500/30'
                          }`}>
                            {hop.ip ? (
                              <>
                                <span className={`text-[10px] font-mono ${hop.is_target ? 'text-neon-400 font-bold' : 'text-gray-300'}`}>{hop.ip}</span>
                                {hop.hostname && <span className="text-[9px] text-gray-500 truncate">({hop.hostname})</span>}
                              </>
                            ) : (
                              <span className="text-[10px] font-mono text-gray-600">* * *</span>
                            )}
                            {hop.avg_rtt != null ? (
                              <span className={`text-[9px] font-mono ml-auto shrink-0 ${
                                hop.avg_rtt > 100 ? 'text-risk-critical' :
                                hop.avg_rtt > 50 ? 'text-amber-400' :
                                'text-gray-500'
                              }`}>{hop.avg_rtt}ms</span>
                            ) : hop.rtt_below_1ms ? (
                              /* The tool gave an upper bound, not a figure. Shown as the
                                 bound it is — this used to read "0.5ms", a number nothing
                                 measured. */
                              <span className="text-[9px] font-mono ml-auto shrink-0 text-gray-500">&lt;1ms</span>
                            ) : null}
                          </div>
                          {/* Connector line */}
                          {idx < tracerouteHops.length - 1 && (
                            <div className="absolute left-[22px] mt-5 w-[1px] h-1 bg-space-500/20" />
                          )}
                        </div>
                      ))}
                    </div>

                    {/* Analysis findings */}
                    {tracerouteAnalysis.length > 0 && (
                      <div className="mt-3 pt-3 border-t border-space-500/10 space-y-1.5">
                        {tracerouteAnalysis.map((finding: any, idx: number) => (
                          <div key={idx} className={`text-[10px] font-mono flex items-start gap-1.5 ${
                            finding.type === 'firewall' ? 'text-risk-critical' :
                            finding.type === 'nat' ? 'text-amber-400' :
                            finding.type === 'latency' ? 'text-amber-500' :
                            finding.type === 'warning' ? 'text-risk-high' :
                            'text-gray-400'
                          }`}>
                            <span className="shrink-0 mt-0.5">
                              {finding.type === 'firewall' ? '🛡️' :
                               finding.type === 'nat' ? '🔀' :
                               finding.type === 'latency' ? '⚡' :
                               finding.type === 'warning' ? '⚠️' : 'ℹ️'}
                            </span>
                            {finding.message}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* Advanced Intel Blocks */}
                {(defaultCredsOf(selectedHost).length > 0 || selectedHost.ssl_cert || selectedHost.snmp_communities) && (
                  <div className="space-y-4">
                    {defaultCredsOf(selectedHost).length > 0 && (
                      <div className="bg-risk-critical/10 border border-risk-critical/30 rounded-lg p-4" data-testid="default-creds">
                        <h4 className="text-[10px] font-tactical text-risk-critical tracking-wider mb-2 flex items-center gap-2">
                          <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"></path></svg>
                          FACTORY DEFAULT LOGIN ACCEPTED
                        </h4>
                        <div className="space-y-1">
                          {defaultCredsOf(selectedHost).map((c, i) => (
                            <div key={i} className="text-sm font-mono text-white">
                              {c.service ?? 'service'}{c.port ? ` :${c.port}` : ''} — {c.username}:{c.password || '(empty)'}
                            </div>
                          ))}
                        </div>
                        <div className="text-[10px] font-mono text-gray-400 mt-2">
                          Change the default password (or disable the account) on this device.
                        </div>
                      </div>
                    )}

                    {selectedHost.ssl_cert && <TlsCertificatePanel cert={selectedHost.ssl_cert} />}

                    {selectedHost.snmp_communities && (
                      <div className="bg-space-950/30 border border-space-500/20 rounded-lg p-4">
                        <h4 className="text-[10px] font-tactical text-gray-400 tracking-wider mb-2">SNMP COMMUNITIES</h4>
                        <div className="space-y-2">
                          {selectedHost.snmp_communities.map((c: any, idx: number) => (
                            <div key={idx} className="text-xs font-mono">
                              <span className="text-amber-400">{c.community}</span>
                              <div className="text-[10px] text-gray-500 mt-0.5 truncate" title={c.sys_descr}>{c.sys_descr}</div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Vuln Scan Results */}
                {vulnScanState === 'SUCCESS' && ownsResult('vuln', selectedHost.ip) && vulnScanFindings.length > 0 && (
                  <div className="space-y-4 mt-4">
                    <h4 className="text-[10px] font-tactical text-gray-500 tracking-wider flex items-center justify-between">
                      <span>VULNERABILITY SCAN FINDINGS</span>
                      <span className="text-gray-600 border border-gray-600/30 px-1.5 py-0.5 rounded text-[8px]">{vulnScanFindings.length} FOUND</span>
                    </h4>
                    {vulnScanFindings.map((f, i) => (
                      <div key={i} className={`bg-space-950/30 border rounded-lg p-4 ${severityClasses(f.severity).border} ${severityClasses(f.severity).text}`}>
                        <div className="flex items-start justify-between gap-2">
                          <h4 className="text-[10px] font-tactical tracking-wider mb-2">{f.vuln}</h4>
                          <span className={`text-[9px] font-tactical px-1.5 py-0.5 rounded border shrink-0 ${
                            severityClasses(f.severity).border + ' ' + severityClasses(f.severity).bg
                          }`}>{f.severity}</span>
                        </div>
                        <div className="text-xs font-mono text-gray-300">{f.description}</div>
                        <div className="text-[10px] font-mono text-gray-500 mt-2">PORT: {f.port} {f.cve !== 'N/A' && `| ${f.cve}`}</div>
                      </div>
                    ))}
                  </div>
                )}
                {vulnScanState === 'SUCCESS' && ownsResult('vuln', selectedHost.ip) && vulnScanFindings.length === 0 && (() => {
                  /*
                    This used to be a green tick reading "NO VULNERABILITIES
                    DETECTED — All active checks passed. No exposed secrets, weak
                    services, or misconfigurations found on this target."
                    `vuln_engine.py` sends the opposite alongside those findings:
                    only a listed set of ports has a check behind it, a check
                    that could not reach its service is indistinguishable from
                    one that found nothing, and "an empty result is not a clean
                    bill of health". All of it was discarded at this boundary.
                  */
                  const scan = selectedHost ? vulnScanByTarget[selectedHost.ip] : undefined;
                  const examined = scan?.ports_examined ?? [];
                  const unchecked = scan?.ports_without_a_check ?? [];
                  return (
                    <div className="mt-4 p-4 rounded-lg border border-amber-400/30 bg-amber-400/5">
                      <div className="flex items-start gap-3">
                        <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-amber-300 shrink-0 mt-0.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
                        <div className="min-w-0">
                          <div className="text-xs font-tactical text-amber-300 tracking-wider">NO FINDING FROM THE CHECKS THAT RAN</div>
                          <div className="text-[10px] font-mono text-gray-400 mt-1 leading-relaxed">
                            {examined.length > 0
                              ? <>Checked port{examined.length === 1 ? '' : 's'} <span className="text-gray-200">{examined.join(', ')}</span>. </>
                              : <>No port on this host has a check behind it. </>}
                            {unchecked.length > 0 && (
                              <>Port{unchecked.length === 1 ? '' : 's'} <span className="text-amber-200">{unchecked.join(', ')}</span> {unchecked.length === 1 ? 'was' : 'were'} open but not examined. </>
                            )}
                            {scan?.caveat ?? 'A check that could not reach its service looks the same here as one that found nothing. This is not a clean bill of health.'}
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })()}

              </div>

              <div className="border-t border-space-500/20 bg-space-950/80">
                <button
                  onClick={() => setShowActionPanel(!showActionPanel)}
                  className="w-full p-4 flex items-center justify-between text-xs font-tactical tracking-wider text-gray-400 hover:text-white hover:bg-space-800/30 transition-colors focus:outline-none"
                >
                  <span className="flex items-center gap-2">
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4 text-neon-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"></polygon><polyline points="2 17 12 22 22 17"></polyline><polyline points="2 12 12 17 22 12"></polyline></svg>
                    INSPECTION & ACTIONS
                  </span>
                  <svg xmlns="http://www.w3.org/2000/svg" className={`w-4 h-4 transition-transform duration-300 ${showActionPanel ? 'rotate-180 text-neon-400' : ''}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>
                </button>
                <AnimatePresence initial={false}>
                  {showActionPanel && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: 'auto', opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      transition={{ duration: 0.3, ease: 'easeInOut' }}
                      className="overflow-hidden"
                    >
                      <div className="p-4 pt-0 space-y-2">
                {/* VULN SCAN BUTTON */}
                <button
                  onClick={() => {
                    if (vulnScanState !== 'SCANNING') {
                      // Claimed at the start, like the trace: the gate must not hide a
                      // scan that is running on the host being shown.
                      setResultOwner(prev => ({ ...prev, vuln: selectedHost.ip }));
                      engineIPC.send('start_vuln_scan', { target_ip: selectedHost.ip, open_ports: selectedHost.open_ports.map(p => p.port) }).catch(console.error);
                    }
                  }}
                  disabled={vulnScanState === 'SCANNING'}
                  className={`w-full py-3 text-xs font-tactical tracking-widest rounded transition-all border flex items-center justify-center gap-2 ${vulnScanState === 'SCANNING'
                    ? 'bg-neon-500/20 text-neon-400 border-neon-500/50 animate-pulse'
                    : vulnScanState === 'SUCCESS' ? 'bg-risk-info/20 text-risk-info border-risk-info/50' : 'bg-space-800 hover:bg-space-700 text-gray-300 border-space-500/30'
                    }`}
                >
                  {vulnScanState === 'SCANNING' ? (
                    <>
                      <svg className="w-4 h-4 animate-spin" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path></svg>
                      SCANNING VULNERABILITIES...
                    </>
                  ) : vulnScanState === 'SUCCESS' ? (
                    <>
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>
                      SCAN COMPLETED
                    </>
                  ) : (
                    <>
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                      ANALYZE VULNERABILITIES
                    </>
                  )}
                </button>

                {/* TRACEROUTE BUTTON — doubles as STOP while a trace is running.
                    A trace is one blocking subprocess whose timeout is derived
                    from its own parameters, so without this the only way out
                    was to wait it out. */}
                <button
                  onClick={() => {
                    if (tracerouteState === 'TRACING') {
                      engineIPC.send('stop_traceroute').catch(console.error);
                      // The engine's terminal event clears the state; this is
                      // only so the button stops inviting another click.
                      setTracerouteState('IDLE');
                      return;
                    }
                    setTracerouteHops([]);
                    setTracerouteAnalysis([]);
                    setTracerouteTarget(null);
                    setTracerouteState('TRACING');
                    /*
                      The owner is claimed at the start, not at completion.

                      `resultOwner.traceroute` was written only by
                      `traceroute_completed`, and the panel is gated on it — so tracing
                      A, then selecting B and tracing it, hid the whole ROUTE TRACE
                      panel for the entire run: the spinner, the streaming hops, all of
                      it, because the owner was still A. The gate is meant to stop a
                      result being shown under the wrong host, not to hide a live one.
                    */
                    setResultOwner(prev => ({ ...prev, traceroute: selectedHost.ip }));
                    engineIPC.send('start_traceroute', { target_ip: selectedHost.ip }).catch(console.error);
                  }}
                  className={`w-full py-3 text-xs font-tactical tracking-widest rounded transition-all border flex items-center justify-center gap-2 ${
                    tracerouteState === 'TRACING'
                      ? 'bg-neon-500/20 text-neon-400 border-neon-500/50 animate-pulse'
                      : tracerouteState === 'DONE' ? 'bg-risk-info/20 text-risk-info border-risk-info/50' : 'bg-space-800 hover:bg-space-700 text-gray-300 border-space-500/30'
                  }`}
                >
                  {tracerouteState === 'TRACING' ? (
                    <>
                      <svg className="w-4 h-4 animate-spin" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path></svg>
                      TRACING ROUTE... (CLICK TO STOP)
                    </>
                  ) : tracerouteState === 'DONE' ? (
                    <>
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                      TRACE AGAIN ({tracerouteHops.length} HOPS)
                    </>
                  ) : (
                    <>
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                      TRACE ROUTE
                    </>
                  )}
                </button>

                {/* WEB EXPOSURE CHECK — one button per web port, results beneath. */}
                {selectedHost.open_ports
                  .filter(p => [80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9090, 9443].includes(p.port))
                  .map(p => {
                    const run = webExposure[`${selectedHost.ip}:${p.port}`];
                    return (
                      <div key={`we-${p.port}`} className="space-y-2" data-testid={`web-exposure-${p.port}`}>
                        {run?.state === 'SCANNING' ? (
                          <button
                            onClick={() => engineIPC.send('stop_web_exposure', { target_ip: selectedHost.ip }).catch(console.error)}
                            className="w-full py-3 bg-neon-500/10 text-neon-400 text-xs font-tactical tracking-widest rounded border border-neon-500/50 flex items-center justify-center gap-2"
                          >
                            <svg className="w-4 h-4 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" /></svg>
                            CHECKING PORT {p.port}… (CLICK TO STOP)
                          </button>
                        ) : (
                          <button
                            onClick={() => {
                              engineIPC.send('start_web_exposure', { target_ip: selectedHost.ip, port: p.port })
                                .catch(err => showToast(`Could not start the web exposure check: ${err}`, 'error'));
                            }}
                            className="w-full py-3 bg-neon-500/10 hover:bg-neon-500 text-neon-400 hover:text-space-950 text-xs font-tactical tracking-widest rounded transition-all border border-neon-500/50 flex items-center justify-center gap-2"
                          >
                            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><circle cx="11.5" cy="14.5" r="2.5"/><path d="M13.3 16.3 15 18"/></svg>
                            {run?.state === 'DONE' ? 'RE-CHECK' : 'CHECK'} WEB EXPOSURE — PORT {p.port}
                          </button>
                        )}
                        {run?.state === 'ERROR' && (
                          <div className="text-[10px] font-mono text-risk-high">{run.message}</div>
                        )}
                        {run?.state === 'DONE' && (
                          <div className="w-full flex flex-col gap-2 bg-space-950 border border-neon-500/30 p-3 rounded text-sm">
                            <div className="flex justify-between items-center border-b border-space-500/20 pb-2">
                              <span className="text-neon-400 font-tactical tracking-widest text-[10px]">
                                {run.findings.length ? `${run.findings.length} EXPOSED FILE(S)` : 'NOTHING EXPOSED'}
                              </span>
                              <span className="text-gray-500 font-mono text-[10px]">
                                {run.paths_answered ?? 0}/{run.paths_attempted ?? 0} PATHS ANSWERED
                              </span>
                            </div>
                            {run.findings.map((f: any, i: number) => (
                              <div key={i} className="text-[10px] font-mono leading-relaxed">
                                <div className="flex justify-between gap-2">
                                  <span className="text-gray-200 break-all">{f.path}</span>
                                  <span className={severityClasses(f.severity).text}>{f.severity}</span>
                                </div>
                                <div className="text-gray-500">{f.evidence}</div>
                                <div className="text-gray-600">{f.remediation}</div>
                              </div>
                            ))}
                            {!run.complete && (
                              <div className="text-[10px] font-mono text-amber-400/90">
                                Incomplete: absence of a finding here does not mean the files are not there.
                              </div>
                            )}
                            {run.caveat && (
                              <div className="text-[10px] font-mono text-gray-500">{run.caveat}</div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}

                {/* ───────────────────────── TLS INSPECTION ─────────────────────────
                    `start_deep_ssl_scan` reached nothing before this. The engine
                    handler, the policy gate and `deep_ssl_scan` were all written
                    and tested; no code path sent the command, and no listener read
                    either of the two events it answers with.

                    The port list is the common implicit-TLS set rather than 443
                    alone, because a mail or LDAP service with an expired
                    certificate is the same finding and the port scan already
                    reports those. 80 is deliberately absent: STARTTLS is a
                    different negotiation and this scanner does not speak it, so
                    offering the button there would produce a failure that reads
                    like a result. */}
                {selectedHost.open_ports.some(p => [443, 465, 636, 993, 995, 8443].includes(p.port)) && (
                  <>
                    {sslScanState === 'IDLE' && (
                      <button
                        onClick={async () => {
                          // The port actually seen open decides what is scanned.
                          // Defaulting to 443 would scan a closed port on a host
                          // whose TLS service is on 8443, and then report that
                          // failure as the host's posture.
                          const tlsPort = selectedHost.open_ports
                            .map(p => p.port)
                            .filter(n => [443, 8443, 465, 636, 993, 995].includes(n))
                            .sort((a, b) => a - b)[0] ?? 443;
                          setSslScanReport(null);
                          setSslScanError(null);
                          setResultOwner(prev => ({ ...prev, ssl: selectedHost.ip }));
                          try {
                            await engineIPC.send('start_deep_ssl_scan', { target_ip: selectedHost.ip, port: tlsPort });
                            // Only after the engine took it. The passive-SIGINT
                            // panel shipped the other way round and showed a
                            // capture running against a sidecar that was not
                            // attached.
                            setSslScanState('SCANNING');
                          } catch (e) {
                            setSslScanError(`The scan could not be started — ${e instanceof Error ? e.message : String(e)}. Nothing was inspected.`);
                            setSslScanState('SUCCESS');
                          }
                        }}
                        className="w-full py-3 bg-emerald-500/10 hover:bg-emerald-600 text-emerald-400 hover:text-white text-xs font-tactical tracking-widest rounded transition-all border border-emerald-500/50 flex items-center justify-center gap-2"
                      >
                        <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="3" y="11" width="18" height="11" rx="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" /></svg>
                        TLS / CERTIFICATE INSPECTION
                      </button>
                    )}

                    {sslScanState === 'SCANNING' && (
                      <div className="w-full flex items-center justify-center gap-2 bg-space-900 border border-emerald-500/50 p-3 rounded text-sm relative">
                        <svg className="w-4 h-4 text-emerald-500 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" /></svg>
                        <span className="text-emerald-400 font-mono text-xs">NEGOTIATING TLS, READING CERTIFICATE…</span>
                      </div>
                    )}

                    {sslScanState === 'SUCCESS' && ownsResult('ssl', selectedHost.ip) && (
                      <div className="w-full flex flex-col gap-2 bg-space-950 border border-emerald-500/30 p-3 rounded text-sm relative">
                        <button onClick={() => setSslScanState('IDLE')} className="absolute top-2 right-2 p-1 text-gray-500 hover:text-white transition-colors rounded hover:bg-space-800">
                          <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
                        </button>
                        <span className="text-emerald-400 font-tactical tracking-widest text-[10px] border-b border-space-500/20 pb-2">
                          TLS INSPECTION{sslScanReport?.port ? ` — PORT ${sslScanReport.port}` : ''}
                        </span>

                        {sslScanError ? (
                          <div className="text-[10px] font-mono text-risk-high bg-risk-high/10 border border-risk-high/30 rounded px-3 py-2 leading-relaxed">
                            {sslScanError}
                            <div className="text-gray-400 mt-1">
                              Nothing here says this host's TLS is sound — only that it could not be examined.
                            </div>
                          </div>
                        ) : (
                          <div className="space-y-2 mt-1 text-[10px] font-mono">
                            {/* Certificate identity first: it is what an operator
                                writes down, and it is also how they tell whether
                                they scanned what they meant to. */}
                            <div className="grid grid-cols-2 gap-2">
                              <div><span className="text-gray-600">SUBJECT</span><div className="text-gray-300 break-all">{sslScanReport?.cn || 'not reported'}</div></div>
                              <div><span className="text-gray-600">ISSUER</span><div className="text-gray-300 break-all">{sslScanReport?.issuer || 'not reported'}</div></div>
                              <div><span className="text-gray-600">EXPIRES</span><div className={sslScanReport?.expired ? 'text-risk-critical font-bold' : 'text-gray-300'}>{sslScanReport?.expires || 'not reported'}{sslScanReport?.expired ? ' (EXPIRED)' : ''}</div></div>
                              <div><span className="text-gray-600">PROTOCOL</span><div className="text-gray-300">{sslScanReport?.protocol || 'not reported'}{sslScanReport?.cipher_name ? ` · ${sslScanReport.cipher_name}` : ''}</div></div>
                            </div>

                            {Array.isArray(sslScanReport?.findings) && sslScanReport.findings.length > 0 && (
                              <div className="space-y-1 pt-1">
                                {sslScanReport.findings.map((f: any, i: number) => (
                                  <div key={i} className={`rounded px-2 py-1.5 border leading-relaxed ${
                                    f.severity === 'HIGH' ? 'bg-risk-high/10 border-risk-high/40 text-risk-high'
                                      : f.severity === 'MEDIUM' ? 'bg-risk-medium/10 border-risk-medium/40 text-risk-medium'
                                      : 'bg-space-800 border-space-500/30 text-gray-300'
                                  }`}>
                                    <span className="font-bold">{f.severity}</span> — {f.finding}
                                    {f.detail && <div className="text-gray-400 mt-0.5">{f.detail}</div>}
                                  </div>
                                ))}
                              </div>
                            )}

                            {/*
                              The inconclusive list is rendered with the same
                              weight as the findings, which is the whole reason
                              `deep_ssl_scan` builds one: "a check that did not run
                              produces an entry in `inconclusive`, never a
                              finding". Hiding it here would undo that in the one
                              place the operator actually reads.
                            */}
                            {Array.isArray(sslScanReport?.inconclusive) && sslScanReport.inconclusive.length > 0 && (
                              <div className="pt-1">
                                <div className="text-gray-500 mb-1">NOT ESTABLISHED ({sslScanReport.inconclusive.length})</div>
                                <div className="space-y-1">
                                  {sslScanReport.inconclusive.map((c: any, i: number) => (
                                    <div key={i} className="bg-space-800 border border-space-500/30 rounded px-2 py-1 text-gray-400 leading-relaxed">
                                      <span className="text-gray-300">{c.check}</span> — {c.reason}
                                    </div>
                                  ))}
                                </div>
                                <div className="text-gray-600 mt-1 leading-relaxed">
                                  These checks did not run. Their absence from the findings above is not a pass.
                                </div>
                              </div>
                            )}

                            {(!sslScanReport?.findings || sslScanReport.findings.length === 0)
                              && (!sslScanReport?.inconclusive || sslScanReport.inconclusive.length === 0) && (
                              <div className="text-signal-strong bg-signal-strong/10 border border-signal-strong/30 rounded px-2 py-1.5 leading-relaxed">
                                Every check ran, and none of them raised anything on this port.
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </>
                )}

                {/* SMB / AD ENUM BUTTON */}
                {selectedHost.open_ports.some(p => [139, 445].includes(p.port)) && (
                  <>
                    {smbEnumState === 'IDLE' && (
                      <button
                        onClick={() => {
                          setSmbEnumState('SCANNING');
                          setSmbEnumFindings(null);
                          setResultOwner(prev => ({ ...prev, smb: selectedHost.ip }));
                          engineIPC.send('start_smb_enum', { target_ip: selectedHost.ip }).catch(console.error);
                        }}
                        className="w-full py-3 bg-blue-500/10 hover:bg-blue-600 text-blue-400 hover:text-white text-xs font-tactical tracking-widest rounded transition-all border border-blue-500/50 flex items-center justify-center gap-2"
                      >
                        <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M4 22h14a2 2 0 0 0 2-2V7.5L14.5 2H6a2 2 0 0 0-2 2v4" /><polyline points="14 2 14 8 20 8" /><path d="M2 15h10" /><path d="m9 18 3-3-3-3" /></svg>
                        SMB DEEP ENUMERATION
                      </button>
                    )}

                    {smbEnumState === 'SCANNING' && (
                      <div className="w-full flex items-center justify-center gap-2 bg-space-900 border border-blue-500/50 p-3 rounded text-sm relative">
                        <svg className="w-4 h-4 text-blue-500 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83" /></svg>
                        <span className="text-blue-400 font-mono text-xs">PROBING NTLM CHALLENGE & SMBv1...</span>
                      </div>
                    )}

                    {smbEnumState === 'SUCCESS' && ownsResult('smb', selectedHost.ip) && smbEnumFindings && (
                      <div className="w-full flex flex-col gap-2 bg-space-950 border border-blue-500/30 p-3 rounded text-sm relative">
                        <button onClick={() => setSmbEnumState('IDLE')} className="absolute top-2 right-2 p-1 text-gray-500 hover:text-white transition-colors rounded hover:bg-space-800">
                          <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
                        </button>
                        <span className="text-blue-400 font-tactical tracking-widest text-[10px] border-b border-space-500/20 pb-2">SMB ENUMERATION REPORT</span>

                        <div className="space-y-2 mt-1">
                          <div className="flex justify-between items-center text-[10px] font-mono">
                            <span className="text-gray-500">SMBv1 SUPPORT:</span>
                            {/*
                              Three states, not two. The check returns null when
                              it could not reach the host at all, and rendering
                              that as DISABLED reported a clean security posture
                              for a machine that was merely firewalled.
                            */}
                            <span className={
                              smbEnumFindings.smbv1_enabled === true ? 'text-risk-critical animate-pulse font-bold'
                              : smbEnumFindings.smbv1_enabled === false ? 'text-signal-strong'
                              : 'text-gray-500'
                            }>
                              {smbEnumFindings.smbv1_enabled === true ? 'ENABLED (VULNERABLE)'
                               : smbEnumFindings.smbv1_enabled === false ? 'DISABLED'
                               : 'COULD NOT DETERMINE'}
                            </span>
                          </div>
                          {/*
                            The evidence behind the verdict.

                            DISABLED and COULD NOT DETERMINE were the same value until
                            now — the probe was malformed, so every host got the second
                            one — and the two are opposite claims. A reset from a host
                            that answers SMB2 is a refusal; a reset from a host that
                            answers nothing is silence. The engine says which, and the
                            note also carries the limit of the inference, since a
                            middlebox can reset a connection too.
                          */}
                          {smbEnumFindings.smbv1_note && (
                            <div className="text-[9px] font-mono text-gray-500 leading-snug -mt-1 mb-1">
                              {String(smbEnumFindings.smbv1_note)}
                            </div>
                          )}

                          <div className="flex justify-between items-center text-[10px] font-mono">
                            <span className="text-gray-500">SMB SIGNING:</span>
                            <span className={
                              smbEnumFindings.signing_required === true ? 'text-signal-strong' :
                              smbEnumFindings.signing_required === false ? 'text-amber-400 font-bold' :
                              'text-gray-500'
                            }>
                              {smbEnumFindings.signing_required === true ? 'REQUIRED' :
                               smbEnumFindings.signing_required === false ? 'NOT REQUIRED (RELAY RISK)' :
                               'UNKNOWN'}
                            </span>
                          </div>

                          <div className="flex justify-between items-center text-[10px] font-mono">
                            <span className="text-gray-500">OS VERSION:</span>
                            <span className="text-gray-300">{smbEnumFindings.os_version || 'Unknown'}</span>
                          </div>

                          <div className="flex justify-between items-center text-[10px] font-mono">
                            <span className="text-gray-500">DOMAIN/WORKGROUP:</span>
                            <span className="text-white bg-space-800 px-1 rounded">{smbEnumFindings.domain_name || 'Unknown'}</span>
                          </div>

                          <div className="flex justify-between items-center text-[10px] font-mono">
                            <span className="text-gray-500">COMPUTER NAME:</span>
                            <span className="text-gray-300">{smbEnumFindings.computer_name || 'Unknown'}</span>
                          </div>

                          {(smbEnumFindings.dns_domain_name || smbEnumFindings.dns_computer_name) && (
                            <div className="pt-2 border-t border-space-500/10 mt-2">
                              {smbEnumFindings.dns_domain_name && (
                                <div className="flex justify-between items-center text-[9px] font-mono">
                                  <span className="text-gray-600">DNS DOMAIN:</span>
                                  <span className="text-gray-400">{smbEnumFindings.dns_domain_name}</span>
                                </div>
                              )}
                              {smbEnumFindings.dns_computer_name && (
                                <div className="flex justify-between items-center text-[9px] font-mono">
                                  <span className="text-gray-600">DNS HOST:</span>
                                  <span className="text-gray-400">{smbEnumFindings.dns_computer_name}</span>
                                </div>
                              )}
                            </div>
                          )}

                          {/* Share Enumeration Results */}
                          {smbEnumFindings.shares && smbEnumFindings.shares.length > 0 && (
                            <div className="pt-2 border-t border-space-500/10 mt-2">
                              <div className="text-[9px] font-mono text-gray-500 mb-1.5">ACCESSIBLE SHARES:</div>
                              <div className="space-y-1">
                                {smbEnumFindings.shares.map((share: any, i: number) => (
                                  <div key={i} className="flex items-center justify-between text-[10px] font-mono bg-space-900/50 px-2 py-1 rounded">
                                    <span className="text-gray-300 flex items-center gap-1.5">
                                      <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3 text-blue-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
                                      \\{share.name}
                                    </span>
                                    <span className={share.access === 'FULL' ? 'text-risk-critical font-bold' : 'text-gray-500'}>
                                      {share.access === 'FULL' ? 'OPEN ACCESS' : 'ACCESS DENIED'}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                          {smbEnumFindings.shares && smbEnumFindings.shares.length === 0 && (
                            <div className="pt-2 border-t border-space-500/10 mt-2">
                              <div className="text-[9px] font-mono text-gray-600">NO SHARES ACCESSIBLE VIA NULL SESSION</div>
                              {/*
                                Why, in the engine's own words. An empty list has two
                                causes that read identically without it: a session was
                                established and nothing was reachable, or the server
                                refused the anonymous session outright. Both are
                                results; they are not the same result.
                              */}
                              {smbEnumFindings.shares_note && (
                                <div className="text-[9px] font-mono text-gray-500 mt-1 leading-snug">
                                  {String(smbEnumFindings.shares_note)}
                                </div>
                              )}
                            </div>
                          )}
                          {/*
                            `shares: null` means the enumeration never got an answer
                            it could read, which is not the same claim as "no shares
                            are accessible". The engine reports it in `inconclusive`;
                            this is the screen's half of saying so, because the
                            branch above renders a clean result and an operator
                            cannot tell the two apart from an absent section.
                          */}
                          {smbEnumFindings.shares === null && (
                            <div className="pt-2 border-t border-space-500/10 mt-2">
                              <div className="text-[9px] font-mono text-amber-400">
                                SHARE ENUMERATION INCONCLUSIVE — This is NOT evidence that no
                                shares are exposed.
                              </div>
                              {smbEnumFindings.shares_note && (
                                <div className="text-[9px] font-mono text-amber-400/70 mt-1 leading-snug">
                                  {String(smbEnumFindings.shares_note)}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    )}
                  </>
                )}

                <button
                  onClick={async () => {
                    const nodeReport = {
                      id: `NODE-${selectedHost.ip.replace(/\./g, '-')}-${Date.now()}`,
                      type: 'INTRUSION' as const,
                      targetName: `NODE: ${selectedHost.ip}`,
                      timestamp: Date.now(),
                      summary: {
                        totalNodes: 1,
                        /*
                          Asked of the rule set, not inferred from a port count.

                          This was `open_ports.length > 0 ? 1 : 0`, so a host whose
                          only open port is 22 was persisted to
                          `intel_reports.critical_nodes` as 1 CRITICAL while the
                          report's own findings table listed none — the drift the
                          comment on the full archive says was fixed there.
                        */
                        criticalNodes: (() => {
                          const findings = assessHost(
                            toHostInput(selectedHost, false));
                          const worst = worstOf(findings);
                          return SEVERITY_ORDER[worst.severity] >= SEVERITY_ORDER.CRITICAL ? 1 : 0;
                        })()
                      },
                      rawData: {
                        subnet: targetSubnet,
                        hosts: [selectedHost],
                      }
                    };
                    // Awaited, for the same reason as the full archive above: a
                    // success toast over a failed INSERT is the exact defect
                    // `addReport` was changed to reject for. `NODE-<ip>-<Date.now()>`
                    // also collides on a double-click, which is the easiest way to
                    // reach it.
                    try {
                      await addReport(nodeReport);
                    } catch (err) {
                      console.error('[Intrusion] node report failed:', err);
                      showToast(
                        `NODE REPORT NOT STORED (${err instanceof Error ? err.message : String(err)}).`,
                        'error',
                      );
                      return;
                    }
                    showToast("Node Report exported to Archives!", 'success');
                  }}
                  className="w-full py-3 bg-space-800 hover:bg-space-700 text-gray-300 text-xs font-tactical tracking-widest rounded transition-colors border border-space-500/30 flex items-center justify-center gap-2"
                >
                  <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line><polyline points="10 9 9 9 8 9"></polyline></svg>
                  EXPORT NODE REPORT
                </button>
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            </motion.div>
          </>
        )}
      </AnimatePresence>

      {/* SCAN HISTORY Panel */}
      <AnimatePresence>
        {showHistory && (
          <>
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => { setShowHistory(false); setSelectedSession(null); }}
              className="fixed inset-0 z-[100] bg-space-950/60 backdrop-blur-sm"
            />
            <motion.div
              initial={{ x: '-100%' }}
              animate={{ x: 0 }}
              exit={{ x: '-100%' }}
              transition={{ type: 'spring', damping: 25, stiffness: 200 }}
              className="fixed top-0 left-0 bottom-0 w-full max-w-md bg-space-900 border-r border-space-500/30 z-[110] shadow-[20px_0_50px_rgba(0,0,0,0.5)] flex flex-col"
            >
              <div className="p-6 border-b border-space-500/20 bg-space-950/50 flex flex-col gap-4">
                <div className="flex justify-between items-start">
                  <div>
                    <div className="text-[10px] font-mono text-neon-500 mb-1">INTELLIGENCE ARCHIVE</div>
                    <h2 className="text-xl font-mono font-bold text-white tracking-wider flex items-center gap-2">
                      SCAN HISTORY
                      {sessions.length > 0 && (
                        <button
                          onClick={() => setShowPurgeConfirm(true)}
                          className="text-[9px] font-tactical px-1.5 py-0.5 rounded border border-risk-critical/30 text-risk-critical hover:bg-risk-critical/10 transition-colors ml-2"
                        >
                          PURGE
                        </button>
                      )}
                    </h2>
                    <p className="text-xs font-tactical text-gray-500 mt-1">{sessions.length} sessions recorded</p>
                  </div>
                  <button onClick={() => { setShowHistory(false); setSelectedSession(null); }} className="p-2 text-gray-500 hover:text-white bg-space-800 border border-space-500/20 hover:border-space-500/50 rounded transition-colors">
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
                  </button>
                </div>

                {sessions.length > 0 && (
                  <div className="relative">
                    <input 
                      type="text" 
                      value={historySearch}
                      onChange={(e) => setHistorySearch(e.target.value)}
                      placeholder="Filter by subnet, SSID, or mode..." 
                      className="w-full bg-space-900/50 border border-space-500/20 rounded pl-8 pr-3 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-neon-500/50 placeholder:text-gray-600"
                    />
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 text-gray-500 absolute left-2.5 top-1/2 -translate-y-1/2" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
                  </div>
                )}
              </div>

              <div className="flex-1 overflow-y-auto p-4 space-y-2 [&::-webkit-scrollbar]:w-1.5 [&::-webkit-scrollbar-track]:bg-transparent [&::-webkit-scrollbar-thumb]:bg-space-600 [&::-webkit-scrollbar-thumb]:rounded-full">
                {sessions.length === 0 ? (
                  <div className="flex flex-col items-center justify-center h-full text-center p-6 opacity-50 hover:opacity-100 transition-opacity">
                    <img src="/illustrations/cat-archive-empty.svg" alt="Archive Empty" className="w-24 h-24 mb-4 opacity-80" />
                    <div className="text-gray-400 font-mono text-sm mb-2 uppercase tracking-widest">Archive Empty</div>
                    <div className="text-gray-500 font-mono text-[10px] mb-6 max-w-[200px] leading-relaxed">
                      No intrusion data available. Initiate a new network sweep to begin intelligence gathering.
                    </div>
                    <button
                      onClick={() => { setShowHistory(false); setShowConfig(true); }}
                      className="px-4 py-2 bg-neon-500/10 text-neon-400 border border-neon-500/30 hover:bg-neon-500/20 rounded text-xs font-tactical tracking-widest transition-colors"
                    >
                      INITIATE SWEEP
                    </button>
                  </div>
                ) : sessions
                    .filter(s => s.subnet.toLowerCase().includes(historySearch.toLowerCase()) || s.scan_mode.toLowerCase().includes(historySearch.toLowerCase()))
                    .map(session => (
                  <div key={session.id} className="flex flex-col gap-1">
                    <div
                      className={`w-full text-left p-4 rounded-lg border transition-all ${session.host_count === 0 ? 'opacity-50 grayscale' : ''} ${selectedSession?.id === session.id
                        ? 'bg-space-800 border-neon-500/50'
                        : 'bg-space-950/30 border-space-500/20 hover:border-space-500/50 hover:bg-space-800/50'
                        }`}
                    >
                      <div className="flex justify-between items-start mb-2 gap-3">
                        <div className="flex-1 cursor-pointer pr-2" onClick={async () => {
                          if (selectedSession?.id === session.id) {
                            setSelectedSession(null);
                          } else {
                            setSelectedSession(session);
                            setSessionHosts([]);
                            openingSessionRef.current = session.id;
                            try {
                              const hosts = await getSessionHosts(session.id);
                              // A slower answer for a session clicked earlier must
                              // not land under this one's header.
                              if (openingSessionRef.current === session.id) setSessionHosts(hosts);
                            } catch (e) { console.error(e); }
                          }
                        }}>
                          <span className="text-xs font-mono text-neon-400 line-clamp-2 break-all">{session.subnet}</span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="text-[10px] font-tactical text-gray-500 px-2 py-0.5 rounded bg-space-800 border border-space-500/20">
                            {session.scan_mode}
                          </span>
                          <button
                            onClick={async (e) => {
                              e.stopPropagation();
                              await deleteSession(session.id);
                              const updated = await getSessions();
                              setSessions(updated);
                              if (selectedSession?.id === session.id) setSelectedSession(null);
                            }}
                            className="text-gray-500 hover:text-risk-high transition-colors p-1"
                            title="Delete Session"
                          >
                            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 6h18"></path><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
                          </button>
                        </div>
                      </div>
                      <div className="flex justify-between items-end">
                        <div className="cursor-pointer" onClick={async () => {
                          if (selectedSession?.id === session.id) {
                            setSelectedSession(null);
                          } else {
                            setSelectedSession(session);
                            setSessionHosts([]);
                            openingSessionRef.current = session.id;
                            try {
                              const hosts = await getSessionHosts(session.id);
                              // A slower answer for a session clicked earlier must
                              // not land under this one's header.
                              if (openingSessionRef.current === session.id) setSessionHosts(hosts);
                            } catch (e) { console.error(e); }
                          }
                        }}>
                          <div className="text-sm font-mono text-white">{session.host_count} nodes</div>
                          <div className="text-[10px] font-mono text-gray-600 mt-1">
                            {new Date(session.started_at).toLocaleString()}
                          </div>
                        </div>
                        <div className="flex flex-col items-end gap-1">
                          {session.completed_at && (
                            <span className="text-[10px] font-tactical text-green-500/70">COMPLETE</span>
                          )}
                          <button 
                            onClick={(e) => {
                              e.stopPropagation();
                              const cleanSubnet = session.subnet.split(' [')[0];
                              setActiveSubnet(cleanSubnet);
                              setScanMode(session.scan_mode as ScanMode);
                              setShowHistory(false);
                              setShowConfig(true);
                            }}
                            className="text-[9px] font-tactical tracking-wider flex items-center gap-1.5 text-neon-400 border border-neon-500/30 px-2 py-1 rounded hover:bg-neon-500/10 transition-colors mt-1"
                          >
                            <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"></path><path d="M3 3v5h5"></path></svg>
                            RE-SCAN
                          </button>
                        </div>
                      </div>
                    </div>
                    
                    {/* Inline Expanded session detail (Accordion) */}
                    <AnimatePresence>
                      {selectedSession?.id === session.id && sessionHosts.length > 0 && (
                        <motion.div 
                          initial={{ height: 0, opacity: 0 }}
                          animate={{ height: 'auto', opacity: 1 }}
                          exit={{ height: 0, opacity: 0 }}
                          className="overflow-hidden"
                        >
                          <div className="mt-1 p-3 rounded bg-space-950/50 border border-space-500/10 border-l-2 border-l-neon-500/50 shadow-inner">
                            <div className="text-[9px] font-mono text-gray-500 mb-2 uppercase tracking-wider flex items-center gap-2">
                              <svg xmlns="http://www.w3.org/2000/svg" className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>
                              Discovered Nodes
                            </div>
                            <div className="space-y-1.5">
                              {sessionHosts.map(host => (
                                <div key={host.id} className="p-2 rounded bg-space-900/50 border border-space-500/5">
                                  <div className="flex justify-between items-center mb-0.5">
                                    <span className="text-xs font-mono text-white">{host.ip}</span>
                                    {host.os && <span className="text-[9px] font-tactical text-gray-400">{host.os}</span>}
                                  </div>
                                  {host.hostname && <div className="text-[10px] font-mono text-gray-500 truncate">{host.hostname}</div>}
                                  {host.mac && <div className="text-[9px] font-mono text-gray-600 mt-1">{host.mac.toUpperCase()} — {host.vendor || 'Unknown'}</div>}
                                  {host.ports.length > 0 && (
                                    <div className="flex flex-wrap gap-1 mt-1.5">
                                      {host.ports.map((p: any, i: number) => (
                                        <span key={`${p.port}-${i}`} className="text-[9px] font-mono px-1 py-0.5 rounded bg-space-800 border border-space-500/20 text-gray-400">
                                          {p.port} {p.service}
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        </motion.div>
                      )}
                    </AnimatePresence>
                  </div>
                ))}
              </div>
            </motion.div>
          </>
        )}
      </AnimatePresence>


      {/* Toast Notification */}
      <AnimatePresence>
        {toast.show && (
          <motion.div
            initial={{ opacity: 0, y: 50 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 50 }}
            className={`fixed bottom-6 right-6 z-[200] px-5 py-3 rounded-lg border backdrop-blur-md shadow-2xl text-xs font-tactical tracking-wider flex items-center gap-2 ${
              toast.type === 'success' ? 'bg-signal-strong/20 border-signal-strong/40 text-signal-strong' :
              toast.type === 'error' ? 'bg-risk-critical/20 border-risk-critical/40 text-risk-critical' :
              'bg-neon-500/20 border-neon-500/40 text-neon-400'
            }`}
          >
            {toast.type === 'success' ? '✓' : toast.type === 'error' ? '✗' : 'ℹ'} {toast.message}
          </motion.div>
        )}
      </AnimatePresence>

      <ConfirmModal
        isOpen={showPurgeConfirm}
        title="PURGE SCAN HISTORY"
        message="Are you sure you want to delete ALL scan history? This action cannot be undone."
        confirmLabel="PURGE ALL"
        variant="danger"
        onConfirm={async () => {
          await deleteAllSessions();
          setSessions([]);
          setSelectedSession(null);
        }}
        onCancel={() => setShowPurgeConfirm(false)}
      />

    </div>
  );
}
