import { create } from 'zustand';
import { useEffect, useMemo, useState } from 'react';
import { saveReport, listReports, getReportRawData, removeReport, updateReportName, clearAllReports } from '../lib/reportDB';
import type { ArchiveDigest } from '../lib/report/archiveDigest';

export interface Report {
  id: string;
  type: 'INTRUSION' | 'WIFI_WARDRIVE' | 'WIFI_SCAN';
  targetName: string;
  timestamp: number;
  /**
   * True when any of the underlying data came from the hardware simulator.
   * Every view and the exported PDF must say so — a simulated sweep that reads
   * as field evidence is the worst failure this tool can have.
   */
  simulated?: boolean;
  /**
   * Where this archive came from. `'LOCAL'` means this rig produced it;
   * `'IMPORTED'` means it arrived as a file.
   *
   * The distinction is a provenance claim the PDF cover prints, and it went
   * unmade for a long time: `markImported` existed with no callers, so every
   * imported archive kept the schema default of `'LOCAL'` and the cover
   * asserted "LIVE HARDWARE [FIELD DATA]" for a hand-written JSON file. That
   * is a way around the `simulated` chain entirely, through the one door that
   * takes input from outside.
   */
  origin?: string;
  summary: {
    totalNodes?: number;
    criticalNodes?: number;
    totalAPs?: number;
    vulnerableAPs?: number;
  };
  /**
   * The archive's data: access points and route, or hosts and everything the
   * sweep inspected.
   *
   * `undefined` on a row read from the database for the list (`listReports`):
   * the list does not need it, and reading every archive's data at start cost
   * tens of megabytes. `withRawData` / `useArchiveData` read it when an archive
   * is opened, merged or exported. A report built or imported in this session
   * carries its data.
   */
  rawData: any;
  /** What can be read about the archive without its data. See archiveDigest.ts. */
  digest?: ArchiveDigest | null;
}

/*
  The data of the archives opened recently, by id.

  Small on purpose: an archive is opened one at a time, and a merge reads a
  handful. Holding every one ever opened would bring back, one click at a time,
  the memory the list stopped holding.
*/
const RAW_CACHE_SIZE = 6;
const rawCache = new Map<string, any>();

/** Drop every archive's data held in memory: after a PURGE, none of it exists. */
export function forgetArchiveData(): void {
  rawCache.clear();
}

function remember(id: string, rawData: any): void {
  rawCache.delete(id);
  rawCache.set(id, rawData);
  while (rawCache.size > RAW_CACHE_SIZE) rawCache.delete(rawCache.keys().next().value!);
}

/** The data of an archive already read, or undefined. Never reads the database. */
export function cachedRawData(id: string): any {
  return rawCache.get(id);
}

/**
 * The report with its data, read from the database when the row has none.
 *
 * Rejects when the archive is no longer in the database: an export of nothing
 * must fail, not print an empty survey.
 */
export async function withRawData(report: Report): Promise<Report> {
  if (report.rawData !== undefined) return report;
  let rawData = rawCache.get(report.id);
  if (rawData === undefined) {
    rawData = await getReportRawData(report.id);
    if (rawData === null) throw new Error(`archive ${report.id} is not in the database`);
  }
  remember(report.id, rawData);
  return { ...report, rawData };
}

export function withRawDataAll(reports: Report[]): Promise<Report[]> {
  return Promise.all(reports.map(withRawData));
}

/**
 * The listed report with its data, for a view that shows one archive.
 *
 * Null while the data is being read, so the view never shows a survey as empty
 * because it has not arrived yet. A row that already carries its data (saved in
 * this session, or set by a test) comes straight back.
 */
export function useArchiveData(report: Report | null): { report: Report | null; error: string | null } {
  const [loaded, setLoaded] = useState<{ id: string; rawData: any } | null>(null);
  const [error, setError] = useState<{ id: string; message: string } | null>(null);
  const id = report?.id ?? null;
  const needsRead = !!report && report.rawData === undefined;

  useEffect(() => {
    if (!id || !needsRead) return;
    let live = true;
    withRawData({ id, rawData: undefined } as Report)
      .then(full => { if (live) setLoaded({ id, rawData: full.rawData }); })
      .catch(err => { if (live) setError({ id, message: err instanceof Error ? err.message : String(err) }); });
    return () => { live = false; };
  }, [id, needsRead]);

  const rawData = !report ? undefined
    : !needsRead ? report.rawData
    : loaded?.id === report.id ? loaded.rawData
    : cachedRawData(report.id);
  const full = useMemo(
    () => (report && rawData !== undefined ? (needsRead ? { ...report, rawData } : report) : null),
    [report, rawData, needsRead],
  );
  return { report: full, error: error && error.id === id && !full ? error.message : null };
}

interface ReportState {
  reports: Report[];
  /** Why the archives could not be read, until they are: the list is then not known to be empty. */
  loadError: string | null;

  // Actions
  loadReports: () => Promise<void>;
  addReport: (report: Report) => Promise<void>;
  deleteReport: (id: string) => Promise<void>;
  renameReport: (id: string, newName: string) => Promise<void>;
  clearAll: () => Promise<void>;
}

export const useReportStore = create<ReportState>((set) => ({
  reports: [],
  loadError: null,

  loadReports: async () => {
    try {
      const data = await listReports();
      rawCache.clear();
      set({ reports: data, loadError: null });
    } catch (e) {
      console.error("Failed to load reports from DB", e);
      set({ loadError: e instanceof Error ? e.message : String(e) });
    }
  },

  // Rejects rather than swallowing: a duplicate id (re-importing the same
  // archive) used to fail the INSERT and still show a success toast, so the
  // operator believed a report had been stored when nothing had.
  addReport: async (report) => {
    await saveReport(report);
    set((state) => ({
      reports: [report, ...state.reports]
    }));
  },
  
  // Rejects too, so the page can say the archive is still there.
  deleteReport: async (id) => {
    await removeReport(id);
    rawCache.delete(id);
    set((state) => ({
      reports: state.reports.filter(r => r.id !== id)
    }));
  },

  renameReport: async (id, newName) => {
    try {
      await updateReportName(id, newName);
      set((state) => ({
        reports: state.reports.map(r => r.id === id ? { ...r, targetName: newName } : r)
      }));
    } catch (e) {
      console.error("Failed to rename report", e);
    }
  },
  
  clearAll: async () => {
    try {
      await clearAllReports();
      rawCache.clear();
      set({ reports: [] });
    } catch (e) {
      console.error("Failed to clear all reports", e);
    }
  }
}));
