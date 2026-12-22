/**
 * What saved an archive: the application's version, and on a survey the
 * version of the position method that placed its access points.
 *
 * Stamped when the archive is saved, from v2.1.1. Before that nothing in an
 * archive said what produced it, and the method appendix printed the build
 * making the PDF as though it had made every archive in it: "Position method
 * version 3" under surveys whose positions were frozen by version 2, and an
 * application version that said nothing about which build ran a sweep.
 *
 * Read from the constants, not restated, so a bump moves the stamp with it.
 * Two versions the appendix prints are not stamped, on purpose. The risk rule
 * set: every finding in a report is assessed at export, from the archive's
 * observations, by the rule set the appendix names, so that row is already
 * right. The rogue-AP rule set: its verdicts are worked out by the engine while
 * the survey runs and frozen then, not at the save, so a version read when the
 * archive is saved (a replay of an older survey, say) could be the wrong one.
 */
import { LOCALIZATION_VERSION } from '../localization';
import type { Report } from '../../stores/reportStore';

export interface SavedBy {
  /** The application version (package.json), or null when the build carries none. */
  app: string | null;
  /** `LOCALIZATION_VERSION` when a survey was saved. Not on a LAN archive, which has no positions. */
  positionMethod?: number;
}

/** The release that began stamping, for the archives saved before it. */
export const SAVED_BY_SINCE = 'v2.1.1';

/** The version stamped into this build (`VITE_APP_VERSION`), or null when it has none. */
export function buildVersion(): string | null {
  const v = (import.meta as any).env?.VITE_APP_VERSION;
  return typeof v === 'string' && v.trim() ? v.trim() : null;
}

/**
 * The stamp to write into an archive being saved now. No time in it: SAVE
 * pressed again on an unchanged sweep has to write the same text, which is how
 * it is found already archived (`sameSweepArchive`).
 */
export function savedByStamp(kind: 'survey' | 'sweep'): SavedBy {
  return kind === 'survey'
    ? { app: buildVersion(), positionMethod: LOCALIZATION_VERSION }
    : { app: buildVersion() };
}

/**
 * The stamp an archive carries, as recorded; null when it has none (saved
 * before v2.1.1) or none that can be read. An imported archive's stamp is the
 * build that saved it on the other computer, and is read as that.
 */
export function savedByOf(report: Pick<Report, 'rawData'>): SavedBy | null {
  const raw = (report.rawData as any)?.savedBy;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const app = typeof raw.app === 'string' && raw.app.trim() ? raw.app.trim() : null;
  const method = raw.positionMethod;
  return Number.isInteger(method) && method > 0 ? { app, positionMethod: method } : { app };
}
