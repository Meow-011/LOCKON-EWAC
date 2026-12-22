/**
 * Where an access point is filed: its level, its issue and its place in a list.
 *
 * The KMZ files each placed access point under its level, then its issue
 * ("CRITICAL · 9", then "Unencrypted network · 5"), and the owner found it easy
 * to read. The CSV of the same archive listed the access points in the order the
 * archive held them, with the severity in column 29 and no issue column at all,
 * and read as a dump. Both now take the level, the issue and the order from
 * here, so a row of the spreadsheet sits where its mark sits in Google Earth's
 * list. The order is: worst level first; within a level, the issue with the most
 * access points first; within an issue, by name, then BSSID.
 */
import { SEVERITY_ORDER, type Finding, type Severity } from '../../riskEngine';
import { AP_SHAPES, findingShape, markOfFindings, type ApShape } from '../../apMarks';
import { issueOf } from '../findingGroups';
import type { ApExportRow } from './apRows';

/** The levels an access point is filed under, worst first. INFO is the level of no finding. */
export const LEVELS: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

/** How a level is named in a folder and a card. */
export const LEVEL_LABEL: Record<Severity, string> = {
  CRITICAL: 'CRITICAL', HIGH: 'HIGH', MEDIUM: 'MEDIUM', LOW: 'LOW', INFO: 'No finding',
};

/** The issue of an access point no rule raised a finding against. */
export const NO_FINDING = 'No finding';

/**
 * The finding a mark stands for: the worst, ties broken by the shape order,
 * exactly as `markOfFindings` picks the shape. Its issue names the folder the
 * access point is filed under, so the folder and the mark always agree.
 */
export function headlineOf(findings: readonly Finding[]): Finding | null {
  const order = new Map(AP_SHAPES.map((row, i) => [row.shape, i]));
  let best: Finding | null = null;
  for (const f of findings) {
    if (!best) { best = f; continue; }
    const d = SEVERITY_ORDER[f.severity] - SEVERITY_ORDER[best.severity];
    if (d > 0 || (d === 0 && order.get(findingShape(f))! < order.get(findingShape(best))!)) best = f;
  }
  return best;
}

/** What an access point is called in a list: the network name, or a short stand-in for a hidden one. */
export function displayName(ap: any): string {
  const ssid = typeof ap.ssid === 'string' ? ap.ssid.trim() : '';
  if (ssid) return ssid;
  const bssid = String(ap.bssid ?? '').toUpperCase();
  return bssid ? `(hidden) …${bssid.slice(-8)}` : '(hidden)';
}

/** Where one access point is filed. */
export interface Filing {
  level: Severity;
  shape: ApShape;
  /** The headline finding's issue, or `NO_FINDING`. */
  issue: string;
  /** The finding the mark stands for; null when none was raised. */
  headline: Finding | null;
  name: string;
}

export function filingOf(row: ApExportRow): Filing {
  const mark = markOfFindings(row.findings);
  const headline = headlineOf(row.findings);
  return {
    level: mark.severity,
    shape: mark.shape,
    issue: headline ? issueOf(headline.title) : NO_FINDING,
    headline,
    name: displayName(row.ap),
  };
}

/** The order within an issue: by name, then BSSID. */
export function byName(a: { name: string; bssid: unknown }, b: { name: string; bssid: unknown }): number {
  return a.name.localeCompare(b.name) || String(a.bssid ?? '').localeCompare(String(b.bssid ?? ''));
}

/**
 * One level's access points by issue: the issue with the most access points
 * first, then by the issue's name. Each list keeps the order it was given in.
 */
export function issueGroups<T>(items: readonly T[], issue: (item: T) => string): { issue: string; list: T[] }[] {
  const by = new Map<string, T[]>();
  for (const item of items) {
    const key = issue(item);
    const list = by.get(key);
    if (list) list.push(item);
    else by.set(key, [item]);
  }
  return [...by].map(([key, list]) => ({ issue: key, list }))
    .sort((a, b) => b.list.length - a.list.length || a.issue.localeCompare(b.issue));
}

/** Every row with its filing, in the order the KMZ lists them. */
export function inFolderOrder(rows: readonly ApExportRow[]): { row: ApExportRow; filing: Filing }[] {
  const filed = rows.map(row => ({ row, filing: filingOf(row) }))
    .sort((a, b) => byName({ name: a.filing.name, bssid: a.row.ap.bssid }, { name: b.filing.name, bssid: b.row.ap.bssid }));
  return LEVELS.flatMap(level => issueGroups(filed.filter(f => f.filing.level === level), f => f.filing.issue)
    .flatMap(g => g.list));
}
