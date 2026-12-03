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
  paths_attempted?: number; paths_answered?: number; message?: string;
}

export interface VulnByTarget {
  findings: any[];
  ports_examined?: number[];
  ports_without_a_check?: number[];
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
}

const EMPTY: AuditResults = {
  webExposure: {}, vulnByTarget: {}, smbByTarget: {}, tlsByTarget: {}, traceByTarget: {}, smb: null, ssl: null, vuln: null, traceroute: null, vlan: null,
};

/** Web exposure runs that ended; one that was SCANNING died with the engine. */
export function finishedWebExposure(runs: Record<string, WebExposureRun>): Record<string, WebExposureRun> {
  return Object.fromEntries(Object.entries(runs ?? {}).filter(([, r]) => r && r.state !== 'SCANNING'));
}

export const useAuditResultsStore = create<AuditResultsState>()(
  persist(
    (set) => ({
      ...EMPTY,
      save: (results) => set(results),
      clear: () => set({ ...EMPTY }),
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
