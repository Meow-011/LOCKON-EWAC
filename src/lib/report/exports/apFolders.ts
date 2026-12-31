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
import { SEVERITY_ORDER, type Confidence, type Finding, type Severity } from '../../riskEngine';
import { AP_SHAPES, findingShape, markOfFindings, type ApShape } from '../../apMarks';
import { issueOf } from '../findingGroups';
import { visibleText } from '../../html';
import type { ApExportRow } from './apRows';

/** The levels an access point is filed under, worst first. INFO is the level of no finding. */
export const LEVELS: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

/** How a level is named in a folder and a card. */
export const LEVEL_LABEL: Record<Severity, string> = {
  CRITICAL: 'CRITICAL', HIGH: 'HIGH', MEDIUM: 'MEDIUM', LOW: 'LOW', INFO: 'No finding',
};

/**
 * The issue of an access point no rule raised a finding against, and what the
 * CSV's SEVERITY says for it: the words the PDF and the KMZ use.
 */
export const NO_FINDING = 'No finding';

/**
 * The rogue verdicts that lead an access point's filing, whatever else it has.
 *
 * An open copy of the office network with a LIKELY verdict scores 75 (HIGH) as
 * a rogue and 95 (CRITICAL) as an open network, so the worst finding was the
 * open network. The KMZ filed it under "Unencrypted network", and its card and
 * the CSV said to enable WPA2 or WPA3 on a radio that may not be the reader's.
 * Finding out whose it is comes first. A CONFIRMED twin (90, CRITICAL) already
 * won the tie with an open network, so LIKELY and CONFIRMED twins also landed
 * in different folders. A SUSPECTED verdict is not enough to set a worse
 * finding aside: it leads only where it is the worst, as before.
 */
const LEADING_ROGUE: ReadonlySet<Confidence> = new Set<Confidence>(['LIKELY', 'CONFIRMED']);

/**
 * The finding an access point is filed under. Its issue names the KMZ folder and
 * the CSV's ISSUE, and its fix is the card's WHAT TO DO and the CSV's WHAT_TO_DO.
 *
 * A rogue verdict of LIKELY or CONFIRMED when there is one (`LEADING_ROGUE`).
 * Otherwise the worst finding, ties broken by the shape order, exactly as
 * `markOfFindings` picks the shape, so the folder and the mark agree.
 *
 * The level stays the worst severity (`filingOf`), and the mark keeps the worst
 * finding's colour and shape: an open copy with a LIKELY verdict is a CRITICAL
 * triangle in the folder "Possible rogue access point (LIKELY)", with the open
 * network under ALSO FOUND. Every map draws the worst finding's shape
 * (`markOfFindings`), so the mark is not changed here; the KMZ's summary says
 * why such a mark is filed under the rogue verdict.
 */
export function headlineOf(findings: readonly Finding[]): Finding | null {
  const rogue = findings.filter(f => f.category === 'rogue_ap' && LEADING_ROGUE.has(f.confidence))
    .sort((a, b) => b.risk_score - a.risk_score)[0];
  if (rogue) return rogue;
  const order = new Map(AP_SHAPES.map((row, i) => [row.shape, i]));
  let best: Finding | null = null;
  for (const f of findings) {
    if (!best) { best = f; continue; }
    const d = SEVERITY_ORDER[f.severity] - SEVERITY_ORDER[best.severity];
    if (d > 0 || (d === 0 && order.get(findingShape(f))! < order.get(findingShape(best))!)) best = f;
  }
  return best;
}

/**
 * What an access point is called in a list: the network name, its invisible
 * characters marked, or a short stand-in for a hidden one.
 */
export function displayName(ap: any): string {
  const ssid = typeof ap.ssid === 'string' ? ap.ssid.trim() : '';
  if (ssid) return visibleText(ssid);
  const bssid = String(ap.bssid ?? '').toUpperCase();
  return bssid ? `(hidden) …${bssid.slice(-8)}` : '(hidden)';
}

/** Where one access point is filed. */
export interface Filing {
  /** The worst finding's severity: the mark's colour. INFO when none was raised. */
  level: Severity;
  /** The worst finding's kind, as `markOfFindings` decides it on every map. */
  shape: ApShape;
  /** The headline finding's issue, or `NO_FINDING`. */
  issue: string;
  /** The finding the access point is filed under (`headlineOf`); null when none was raised. */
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
