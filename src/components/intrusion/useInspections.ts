/**
 * Every per-host and per-network inspection of the LAN audit: its state, the
 * engine events that fill it, the commands that start it, and what is saved.
 *
 * Web exposure, the vulnerability scan, SMB enumeration, TLS, traceroute and the
 * segmentation check were forty `useState`s and sixteen listeners inside
 * IntrusionPage, interleaved with the JSX that drew them. They are one subject --
 * "what the deep checks have found, and for which host" -- so they live here, and
 * the components that draw them only read and call.
 */
import { useEffect, useRef, useState } from 'react';
import { engineIPC } from '../../lib/ipc';
import type { DiscoveredHost } from '../../stores/intrusionStore';
import { useAuditResultsStore, finishedWebExposure, type WebExposureRun, type VulnByTarget, type TracePath } from '../../stores/auditResultsStore';

export type ResultKind = 'smb' | 'vuln' | 'traceroute' | 'ssl';
export type Notify = (message: string, type?: 'success' | 'error' | 'info') => void;

/** Ports a web exposure check is offered on, one button each. */
export const WEB_PORTS = [80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9090, 9443];

/*
  The common implicit-TLS set rather than 443 alone, because a mail or LDAP
  service with an expired certificate is the same finding and the port scan
  already reports those. 80 is deliberately absent: STARTTLS is a different
  negotiation and this scanner does not speak it, so offering the button there
  would produce a failure that reads like a result.
*/
export const TLS_PORTS = [443, 465, 636, 993, 995, 8443];

/** Ports an SMB enumeration is offered on. */
export const SMB_PORTS = [139, 445];

export function useInspections(notify: Notify) {
  // The listeners are registered once; the latest `notify` is read through this.
  const notifyRef = useRef(notify);
  notifyRef.current = notify;
  const smbTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  /*
    Every inspection result below starts from what was saved (see
    auditResultsStore): they were plain component state, so a reload -- or just
    switching to another page and back -- threw them all away.
  */
  const saved = useAuditResultsStore.getState();

  /*
    Web exposure check, per (host, port).

    Keyed so a result for one host is never shown under another's header, and so
    each run's completeness travels with its findings into the archive.
  */
  const [webExposure, setWebExposure] = useState<Record<string, WebExposureRun>>(
    () => finishedWebExposure(saved.webExposure));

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

  /*
    Every SMB, TLS and traceroute result this sweep, keyed by subject, for the
    archive. The panels above show the latest of each; the archive carried only
    that one, so a report written after inspecting five hosts raised the fifth.
    A dismissed panel does not remove its result from here: dismissing is about
    the screen, and the measurement was still taken.
  */
  const [smbByTarget, setSmbByTarget] = useState<Record<string, any>>(() => saved.smbByTarget ?? {});
  const [tlsByTarget, setTlsByTarget] = useState<Record<string, any>>(() => saved.tlsByTarget ?? {});
  const [traceByTarget, setTraceByTarget] = useState<Record<string, TracePath>>(() => saved.traceByTarget ?? {});

  const [tracerouteState, setTracerouteState] = useState<'IDLE' | 'TRACING' | 'DONE'>(() => saved.traceroute ? 'DONE' : 'IDLE');
  const [tracerouteHops, setTracerouteHops] = useState<any[]>(() => saved.traceroute?.hops ?? []);
  const [tracerouteAnalysis, setTracerouteAnalysis] = useState<any[]>(() => saved.traceroute?.analysis ?? []);
  // Taken from the engine's own payload, not from the selected host: the path
  // in the archive must be labelled with the address it was actually traced to.
  const [tracerouteTarget, setTracerouteTarget] = useState<string | null>(() => saved.traceroute?.target ?? null);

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
  const ownsResult = (kind: ResultKind, ip?: string | null) => {
    const owner = resultOwner[kind];
    // No recorded owner means the result predates this change or the engine sent
    // none; showing it is the previous behaviour and withholding it would hide a
    // real result, so it is shown and the mismatch case is the one that is gated.
    if (!owner || !ip) return true;
    return owner === ip;
  };

  /*
    Written back whenever a result changes. A panel is kept only while it shows
    a finished result: one still running, or one the operator dismissed, is
    kept as not run.
  */
  useEffect(() => {
    useAuditResultsStore.getState().save({
      webExposure: finishedWebExposure(webExposure),
      vulnByTarget: vulnScanByTarget,
      smbByTarget, tlsByTarget, traceByTarget,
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
      vlanState, vlanReport, vlanError, resultOwner, smbByTarget, tlsByTarget, traceByTarget]);

  // A finished trace joins the sweep's set. The hops stream in before the
  // completion event, so this reads them once the state says DONE.
  useEffect(() => {
    if (tracerouteState !== 'DONE' || !tracerouteTarget || tracerouteAnalysis.length === 0) return;
    setTraceByTarget(prev => {
      const cur = prev[tracerouteTarget];
      if (cur && cur.hops === tracerouteHops && cur.analysis === tracerouteAnalysis) return prev;
      return { ...prev, [tracerouteTarget]: { target: tracerouteTarget, hops: tracerouteHops, analysis: tracerouteAnalysis } };
    });
  }, [tracerouteState, tracerouteTarget, tracerouteHops, tracerouteAnalysis]);

  // The engine's answers.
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
      if (!d?.target || !d?.port) { notifyRef.current(String(d?.message ?? 'Web exposure check failed.'), 'error'); return; }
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
      // Keyed by host and port: one host can serve TLS on several.
      if (owner) setTlsByTarget(prev => ({ ...prev, [`${owner}:${d?.port ?? ''}`]: d }));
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
      if (owner) setSmbByTarget(prev => ({ ...prev, [owner]: d }));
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
        notifyRef.current(`Vulnerability scan did not run: ${d.error}`, 'error');
      }
    });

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
        if (d?.error) notifyRef.current(`Traceroute did not run: ${d.error}`, 'error');
      } else {
        setTracerouteState('DONE');
      }
    });
    const unsubTraceError = engineIPC.on('traceroute_error', () => {
      setTracerouteState('IDLE');
    });

    return () => {
      for (const unsub of [
        unsubWeStart, unsubWeFinding, unsubWeDone, unsubWeError,
        unsubVlanStart, unsubVlanDone, unsubSslDone, unsubSslError,
        unsubSmbStart, unsubSmbError, unsubSmbCompleted,
        unsubVulnStart, unsubVulnComplete,
        unsubTraceHop, unsubTraceComplete, unsubTraceError,
      ]) unsub();
    };
  }, []);

  // ── Commands ────────────────────────────────────────────────────────────

  /*
    Per-host inspection results belong to the sweep they were run in. They were
    left in place, so a new sweep's archive carried the previous sweep's SMB,
    TLS, VLAN, web exposure, traceroute and vulnerability results.
  */
  const resetForNewSweep = () => {
    setSmbEnumState('IDLE');
    setSmbEnumFindings(null);
    setSslScanReport(null);
    setVlanReport(null);
    setVulnScanFindings([]);
    setVulnScanByTarget({});
    setSmbByTarget({});
    setTlsByTarget({});
    setTraceByTarget({});
    setWebExposure({});
    setTracerouteHops([]);
    setTracerouteAnalysis([]);
    setTracerouteTarget(null);
    setResultOwner({});
  };

  /** The host drawer was dismissed by its backdrop: the trace on screen goes with it. */
  const clearTraceroute = () => {
    setTracerouteState('IDLE');
    setTracerouteHops([]);
    setTracerouteAnalysis([]);
    setTracerouteTarget(null);
  };

  const startVlanDetect = async () => {
    setVlanReport(null);
    setVlanError(null);
    try {
      // No subnets passed: the engine reads them from the LAN scanner, which
      // knows what was actually swept. Sending the frontend's idea of the
      // subnets would re-derive it from host addresses and quietly disagree.
      await engineIPC.send('start_vlan_detect', {});
      setVlanState('SCANNING');
    } catch (e) {
      setVlanError(`The segmentation check could not be started — ${e instanceof Error ? e.message : String(e)}. Nothing was analysed.`);
      setVlanState('DONE');
    }
  };

  const startVulnScan = (host: DiscoveredHost) => {
    if (vulnScanState === 'SCANNING') return;
    // Claimed at the start, like the trace: the gate must not hide a scan that
    // is running on the host being shown.
    setResultOwner(prev => ({ ...prev, vuln: host.ip }));
    engineIPC.send('start_vuln_scan', { target_ip: host.ip, open_ports: host.open_ports.map(p => p.port) }).catch(console.error);
  };

  /*
    Doubles as STOP while a trace is running. A trace is one blocking subprocess
    whose timeout is derived from its own parameters, so without this the only
    way out was to wait it out.
  */
  const toggleTraceroute = (ip: string) => {
    if (tracerouteState === 'TRACING') {
      engineIPC.send('stop_traceroute').catch(console.error);
      // The engine's terminal event clears the state; this is only so the
      // button stops inviting another click.
      setTracerouteState('IDLE');
      return;
    }
    setTracerouteHops([]);
    setTracerouteAnalysis([]);
    setTracerouteTarget(null);
    setTracerouteState('TRACING');
    /*
      The owner is claimed at the start, not at completion.

      `resultOwner.traceroute` was written only by `traceroute_completed`, and
      the panel is gated on it — so tracing A, then selecting B and tracing it,
      hid the whole ROUTE TRACE panel for the entire run: the spinner, the
      streaming hops, all of it, because the owner was still A. The gate is meant
      to stop a result being shown under the wrong host, not to hide a live one.
    */
    setResultOwner(prev => ({ ...prev, traceroute: ip }));
    engineIPC.send('start_traceroute', { target_ip: ip }).catch(console.error);
  };

  /*
    `httpsAvailable`: whether the sweep saw HTTPS open on the same host. The
    engine reports a plain-HTTP service that does not redirect only when it
    does; on a device with no HTTPS at all a missing redirect adds nothing.
  */
  const startWebExposure = (ip: string, port: number, httpsAvailable?: boolean) => {
    engineIPC.send('start_web_exposure', { target_ip: ip, port, https_available: httpsAvailable ?? null })
      .catch(err => notifyRef.current(`Could not start the web exposure check: ${err}`, 'error'));
  };

  const stopWebExposure = (ip: string) => {
    engineIPC.send('stop_web_exposure', { target_ip: ip }).catch(console.error);
  };

  const startTlsScan = async (host: DiscoveredHost) => {
    // The port actually seen open decides what is scanned. Defaulting to 443
    // would scan a closed port on a host whose TLS service is on 8443, and then
    // report that failure as the host's posture.
    const tlsPort = host.open_ports
      .map(p => p.port)
      .filter(n => TLS_PORTS.includes(n))
      .sort((a, b) => a - b)[0] ?? 443;
    setSslScanReport(null);
    setSslScanError(null);
    setResultOwner(prev => ({ ...prev, ssl: host.ip }));
    try {
      await engineIPC.send('start_deep_ssl_scan', { target_ip: host.ip, port: tlsPort });
      // Only after the engine took it. The passive-SIGINT panel shipped the
      // other way round and showed a capture running against a sidecar that was
      // not attached.
      setSslScanState('SCANNING');
    } catch (e) {
      setSslScanError(`The scan could not be started — ${e instanceof Error ? e.message : String(e)}. Nothing was inspected.`);
      setSslScanState('SUCCESS');
    }
  };

  const startSmbEnum = (ip: string) => {
    setSmbEnumState('SCANNING');
    setSmbEnumFindings(null);
    setResultOwner(prev => ({ ...prev, smb: ip }));
    engineIPC.send('start_smb_enum', { target_ip: ip }).catch(console.error);
  };

  return {
    ownsResult,
    resetForNewSweep,
    clearTraceroute,

    webExposure,
    startWebExposure,
    stopWebExposure,

    vlan: { state: vlanState, report: vlanReport, error: vlanError, progress: vlanProgress },
    startVlanDetect,
    dismissVlan: () => setVlanState('IDLE'),

    tls: { state: sslScanState, report: sslScanReport, error: sslScanError },
    startTlsScan,
    dismissTls: () => setSslScanState('IDLE'),

    smb: { state: smbEnumState, findings: smbEnumFindings },
    startSmbEnum,
    dismissSmb: () => setSmbEnumState('IDLE'),

    vuln: { state: vulnScanState, findings: vulnScanFindings, byTarget: vulnScanByTarget },
    /** Every SMB, TLS and trace result this sweep, for the archive. */
    archive: { smbByTarget, tlsByTarget, traceByTarget },
    startVulnScan,

    trace: { state: tracerouteState, hops: tracerouteHops, analysis: tracerouteAnalysis, target: tracerouteTarget },
    toggleTraceroute,
  };
}

export type Inspections = ReturnType<typeof useInspections>;
