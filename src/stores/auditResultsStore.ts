/**
 * The finished inspection results of the LAN audit in progress.
 *
 * Web exposure, the vulnerability scan, SMB enumeration, TLS, traceroute and the
 * VLAN check used to be component state in IntrusionPage, so every one of them
 * was lost by a reload -- and by nothing more than switching to another page and
 * back. The page now restores from here on mount and writes back as results
 * change.
 *
 * Finished results only. A check that was running when the page reloaded was
 * stopped with the engine, so it comes back as not run rather than stuck on
 * SCANNING; a panel the operator dismissed stays dismissed.
 */
import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import { safeSessionStorage } from './sessionPersist';

export interface WebExposureRun {
  target: string; port: number; state: 'SCANNING' | 'DONE' | 'ERROR';
  findings: any[]; complete?: boolean; caveat?: string | null; catch_all?: boolean;
  /**
   * Paths in the check, sent, and tested: a path refused (429) or failed (5xx)
   * was sent and not tested, and one STOP cut was neither.
   */
  paths_total?: number; paths_attempted?: number; paths_answered?: number; paths_refused?: number;
  halted?: boolean; message?: string;
  /** Where the paths were asked in the end, and why there when it is not the port's usual scheme. */
  url?: string; scheme?: string; scheme_note?: string | null;
}

/** A web port the vulnerability scan's exposure check could not test fully, and why. */
/** `reached: false`: a stopped scan never got to the port, and nothing was asked there. */
/** `exposure_complete: true`: every path was tested, and STOP came before the port's header check. */
export interface IncompletePort { port: number; caveat?: string; reached?: boolean; exposure_complete?: boolean }

export interface VulnByTarget {
  findings: any[];
  ports_examined?: number[];
  ports_without_a_check?: number[];
  ports_incomplete?: IncompletePort[];
  /** Stopped with a port left unchecked: one in none of the lists above was not checked. */
  halted?: boolean;
  caveat?: string;
  error?: string;
  at: number;
}

/** A finished trace, for the archive. */
export interface TracePath { target: string | null; hops: any[]; analysis: any[] }

export interface AuditResults {
  webExposure: Record<string, WebExposureRun>;
  vulnByTarget: Record<string, VulnByTarget>;
  /*
    Every SMB, TLS and traceroute result of this sweep, keyed by subject.

    The drawer shows one of each, the latest, and the archive used to carry
    exactly that: inspect five hosts and the report raised the fifth. These
    keep them all, like `vulnByTarget`, and are what goes into the archive.
  */
  smbByTarget: Record<string, any>;
  tlsByTarget: Record<string, any>;
  traceByTarget: Record<string, TracePath>;
  smb: { findings: any; owner?: string } | null;
  ssl: { report: any; error: string | null; owner?: string } | null;
  vuln: { findings: any[]; owner?: string } | null;
  traceroute: { hops: any[]; analysis: any[]; target: string | null; owner?: string } | null;
  vlan: { report: any; error: string | null } | null;
}

interface AuditResultsState extends AuditResults {
  save: (results: Partial<AuditResults>) => void;
  clear: () => void;
  /*
    The engine's inspection results, recorded where they land.

    Every one of these was written only by listeners inside the LAN AUDIT page,
    so a TLS or segmentation check that finished while the operator was on
    another page was simply lost: not on screen when they came back, and not in
    SAVE INTEL. The router now records each result here as it arrives, and the
    page reads from here. Each takes the engine's payload as sent.
  */
  recordVulnScan: (d: any) => void;
  recordSmb: (d: any) => void;
  recordTls: (d: any) => void;
  recordTlsError: (d: any) => void;
  recordTrace: (d: any) => void;
  recordVlan: (d: any) => void;
  webExposureStarted: (d: any) => void;
  webExposureFinding: (d: any) => void;
  webExposureDone: (d: any) => void;
  /** Returns false when the payload named no run, so the caller can say so instead. */
  webExposureError: (d: any) => boolean;
  /**
   * The engine went away: web exposure runs still SCANNING end as ERROR with
   * this message. Returns how many were cut short.
   */
  interruptWebExposure: (message: string) => number;
}

const weKey = (d: any) => `${d?.target}:${d?.port}`;

const EMPTY: AuditResults = {
  webExposure: {}, vulnByTarget: {}, smbByTarget: {}, tlsByTarget: {}, traceByTarget: {}, smb: null, ssl: null, vuln: null, traceroute: null, vlan: null,
};

/** Web exposure runs that ended; one that was SCANNING died with the engine. */
export function finishedWebExposure(runs: Record<string, WebExposureRun>): Record<string, WebExposureRun> {
  return Object.fromEntries(Object.entries(runs ?? {}).filter(([, r]) => r && r.state !== 'SCANNING'));
}

export const useAuditResultsStore = create<AuditResultsState>()(
  persist(
    (set, get) => ({
      ...EMPTY,
      save: (results) => set(results),
      clear: () => set({ ...EMPTY }),

      recordVulnScan: (d) => {
        const target = String(d?.target ?? '').trim();
        if (!target) return;
        const findings = Array.isArray(d?.findings) ? d.findings : [];
        // The whole payload, not just `findings`: which ports had a check, and
        // the caveat that an empty result is not a clean bill of health.
        set(s => ({
          vulnByTarget: {
            ...s.vulnByTarget,
            [target]: {
              findings,
              ports_examined: Array.isArray(d?.ports_examined) ? d.ports_examined : undefined,
              ports_without_a_check: Array.isArray(d?.ports_without_a_check) ? d.ports_without_a_check : undefined,
              ports_incomplete: Array.isArray(d?.ports_incomplete) ? d.ports_incomplete : undefined,
              ...(d?.halted === true ? { halted: true } : {}),
              caveat: d?.caveat ? String(d.caveat) : undefined,
              error: d?.error ? String(d.error) : undefined,
              at: Date.now(),
            },
          },
          // A scan that did not run is not shown as a finished one.
          ...(d?.error ? {} : { vuln: { findings, owner: target } }),
        }));
      },

      recordSmb: (d) => {
        const target = String(d?.target ?? '').trim();
        if (!target) return;
        set(s => ({ smbByTarget: { ...s.smbByTarget, [target]: d }, smb: { findings: d, owner: target } }));
      },

      recordTls: (d) => {
        const owner = typeof d?.target === 'string' ? d.target : undefined;
        set(s => ({
          // Keyed by host and port: one host can serve TLS on several.
          ...(owner ? { tlsByTarget: { ...s.tlsByTarget, [`${owner}:${d?.port ?? ''}`]: d } } : {}),
          ssl: { report: d, error: null, owner },
        }));
      },

      recordTlsError: (d) => {
        const owner = typeof d?.target === 'string' ? d.target : undefined;
        set({ ssl: {
          report: null,
          error: typeof d?.message === 'string' ? d.message : 'The TLS inspection could not complete.',
          owner,
        } });
      },

      recordTrace: (d) => {
        // `ok === false` is a trace that did not run; it is not a path.
        const target = d?.target ? String(d.target) : null;
        if (!target || d?.ok === false) return;
        const hops = Array.isArray(d?.hops) ? d.hops : [];
        const analysis = Array.isArray(d?.analysis) ? d.analysis : [];
        set(s => ({
          traceByTarget: { ...s.traceByTarget, [target]: { target, hops, analysis } },
          traceroute: { hops, analysis, target, owner: target },
        }));
      },

      recordVlan: (d) => set({ vlan: { report: d, error: null } }),

      webExposureStarted: (d) => set(s => ({ webExposure: { ...s.webExposure, [weKey(d)]: {
        target: String(d?.target), port: Number(d?.port), state: 'SCANNING', findings: [],
      } } })),

      // `run_port` is the run a finding came from: one that followed a
      // redirect to HTTPS finds its files on another port.
      webExposureFinding: (d) => set(s => {
        const key = weKey({ target: d?.target, port: d?.run_port ?? d?.port });
        const cur = s.webExposure[key];
        if (!cur) return {};
        return { webExposure: { ...s.webExposure, [key]: { ...cur, findings: [...cur.findings, d] } } };
      }),

      webExposureDone: (d) => set(s => ({ webExposure: { ...s.webExposure, [weKey(d)]: {
        target: String(d?.target), port: Number(d?.port), state: 'DONE',
        findings: Array.isArray(d?.findings) ? d.findings : [],
        complete: d?.complete === true, caveat: d?.caveat ?? null, catch_all: !!d?.catch_all,
        paths_total: d?.paths_total, paths_attempted: d?.paths_attempted, paths_answered: d?.paths_answered,
        paths_refused: d?.paths_refused, halted: d?.halted === true,
        url: typeof d?.url === 'string' ? d.url : undefined,
        scheme: typeof d?.scheme === 'string' ? d.scheme : undefined,
        scheme_note: typeof d?.scheme_note === 'string' ? d.scheme_note : null,
      } } })),

      webExposureError: (d) => {
        if (!d?.target || !d?.port) return false;
        if (d?.already_running) {
          /*
            A second start's answer, not the run's: the run goes on. Read as the
            run's error, a double-click turned SCANNING into ERROR, and the run's
            STOP button went with it.
          */
          set(s => (s.webExposure[weKey(d)]?.state === 'SCANNING' ? {} : { webExposure: { ...s.webExposure, [weKey(d)]: {
            target: String(d.target), port: Number(d.port), state: 'SCANNING', findings: [],
          } } }));
          return true;
        }
        set(s => ({ webExposure: { ...s.webExposure, [weKey(d)]: {
          target: String(d.target), port: Number(d.port), state: 'ERROR', findings: [],
          message: String(d?.message ?? 'The check could not complete.'),
        } } }));
        return true;
      },

      interruptWebExposure: (message) => {
        const runs = get().webExposure;
        const cut = Object.entries(runs).filter(([, r]) => r?.state === 'SCANNING');
        if (!cut.length) return 0;
        const next = { ...runs };
        for (const [k, r] of cut) next[k] = { ...r, state: 'ERROR', message };
        set({ webExposure: next });
        return cut.length;
      },
    }),
    {
      name: 'lockon-audit-results',
      storage: safeSessionStorage,
      partialize: (s) => ({
        webExposure: finishedWebExposure(s.webExposure),
        vulnByTarget: s.vulnByTarget,
        smbByTarget: s.smbByTarget, tlsByTarget: s.tlsByTarget, traceByTarget: s.traceByTarget,
        smb: s.smb, ssl: s.ssl, vuln: s.vuln, traceroute: s.traceroute, vlan: s.vlan,
      }),
    },
  ),
);
