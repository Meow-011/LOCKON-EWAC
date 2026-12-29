/**
 * LOCKON EWAC — findings grouped by the issue they are about.
 *
 * Why the report groups.
 *
 * The findings table was one row per finding, highest score first, with the
 * rule's reason printed once per rule underneath. On a survey of 545 networks
 * that was 540 rows across 17 pages, and the WPS and rogue-AP sections then
 * listed the same networks again. What a network owner needs is the other way
 * round: one issue, what to do about it, and which of their networks have it.
 *
 * So a group is one rule outcome -- the same category and severity, and the
 * same issue (an access point) or remedy (a host) -- and the document prints the reason and the remedy once per group
 * and one short row per affected network or host. The executive summary's top
 * actions are these groups, counted; the FINDINGS section is these groups,
 * listed. Both read this one function, so the count in the summary is the
 * number of rows in the section.
 *
 * Every category the rule set raises lands in a group, including one this
 * module has never heard of: a group is keyed on fields every finding carries,
 * not on a list of known categories.
 */
import { SEVERITY_ORDER, type Confidence, type Finding, type Severity } from '../riskEngine';

export interface FindingGroup {
  key: string;
  category: string;
  severity: Severity;
  /** What the issue is, in the rule's own words: the title before " — <subject>". */
  issue: string;
  /** True when the findings' own titles differ within the group (a CVE id, a port). */
  issueVaries: boolean;
  remediation: string;
  /** The rule's reason, when every finding in the group shares it (or extends it). */
  rationale: string | null;
  findings: Finding[];
  /** Highest and lowest score in the group. */
  maxScore: number;
  minScore: number;
  /** How many findings at each confidence. */
  confidence: Partial<Record<Confidence, number>>;
  subjectType: Finding['subject_type'];
}

/** The issue part of a finding title: "Unencrypted network — Cafe (AA:..)" -> "Unencrypted network". */
export function issueOf(title: string): string {
  const at = title.indexOf(' — ');
  return (at > 0 ? title.slice(0, at) : title).trim();
}

/** "network" / "host" / "segment", counted. */
export function subjectNoun(type: Finding['subject_type'], n: number): string {
  const noun = type === 'AP' ? 'network' : type === 'HOST' ? 'host' : type === 'NETWORK' ? 'network segment' : 'subject';
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

/**
 * How sure a finding is, for ordering: observed, then strong evidence, then
 * indicators only.
 *
 * A finding with no confidence ranks as observed: the findings table stores
 * CONFIRMED when none is given, and the headline counts every finding that is
 * not SUSPECTED (`countsInHeadline`).
 */
const confidenceRank = (c: Confidence | null | undefined): number =>
  (c === 'SUSPECTED' ? 0 : c === 'LIKELY' ? 1 : 2);

/** The rank of the surest finding in a group. */
const surest = (g: FindingGroup): number => Math.max(...g.findings.map(f => confidenceRank(f.confidence)));

/**
 * Group findings by rule outcome, worst group first.
 *
 * Within a severity the surest group comes first: one with a CONFIRMED finding,
 * then one whose best is LIKELY, then one that is all SUSPECTED. TOP ACTIONS and
 * FINDINGS are read to decide what to fix first, and they ranked by score,
 * count and then the issue's name, so two SUSPECTED CVE guesses came before a
 * proven unauthenticated Redis only because "C" sorts before "R" (review of
 * v2.1.2). Score, count and the name still order groups that are equally sure.
 *
 * Within a group the rows are worst first, then by subject, so the order of a
 * printed table does not depend on the order the archives were selected in.
 */
export function groupFindings(findings: Finding[]): FindingGroup[] {
  const byKey = new Map<string, Finding[]>();
  for (const f of findings) {
    // An access point's issue is named by its rule ("Unencrypted network"), so
    // the wording keys it: two rules with one title and slightly different
    // remedies (WPA and WPA-PSK) are one issue to a reader. A host's wording
    // carries the port or the CVE, so its remedy keys it instead.
    const what = f.subject_type === 'AP' ? issueOf(f.title) : (f.remediation ?? '');
    const key = [f.category, f.severity, what].join('|');
    const bucket = byKey.get(key);
    if (bucket) bucket.push(f);
    else byKey.set(key, [f]);
  }

  const groups: FindingGroup[] = [];
  for (const [key, list] of byKey) {
    list.sort((a, b) => b.risk_score - a.risk_score || a.subject_id.localeCompare(b.subject_id));
    const issues = new Map<string, number>();
    for (const f of list) issues.set(issueOf(f.title), (issues.get(issueOf(f.title)) ?? 0) + 1);
    // The most common wording names the group; a group whose wordings differ
    // says so, and each row then carries its own.
    const issue = [...issues.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0][0];
    // The reason, once, when it is the same reason: the shortest one, provided
    // every other one starts with it (an OPEN network's reason gains a sentence
    // about the stations seen on it, which the row states as evidence).
    const shortest = list.map(f => f.rationale).sort((a, b) => a.length - b.length)[0] ?? '';
    const shared = list.every(f => f.rationale.startsWith(shortest));
    const confidence: Partial<Record<Confidence, number>> = {};
    for (const f of list) confidence[f.confidence] = (confidence[f.confidence] ?? 0) + 1;
    groups.push({
      key,
      category: list[0].category,
      severity: list[0].severity,
      issue,
      issueVaries: issues.size > 1,
      remediation: list[0].remediation || 'No remediation text is attached to this rule.',
      rationale: shared && shortest ? shortest : null,
      findings: list,
      maxScore: list[0].risk_score,
      minScore: list[list.length - 1].risk_score,
      confidence,
      subjectType: list[0].subject_type,
    });
  }
  return groups.sort((a, b) =>
    SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
    || surest(b) - surest(a)
    || b.maxScore - a.maxScore
    || b.findings.length - a.findings.length
    || a.issue.localeCompare(b.issue));
}

/** Groups at or above a severity. */
export function groupsAtLeast(groups: FindingGroup[], level: Severity): FindingGroup[] {
  return groups.filter(g => SEVERITY_ORDER[g.severity] >= SEVERITY_ORDER[level]);
}

/** "score 95" or "score 55-95". */
export function scoreRange(g: FindingGroup): string {
  return g.minScore === g.maxScore ? `score ${g.maxScore}` : `score ${g.minScore}-${g.maxScore}`;
}

/** "CONFIRMED", or "12 LIKELY, 3 SUSPECTED" when they differ. */
export function confidenceLabel(g: FindingGroup): string {
  const parts = (['CONFIRMED', 'LIKELY', 'SUSPECTED'] as Confidence[]).filter(c => g.confidence[c]);
  if (parts.length === 1) return parts[0];
  return parts.map(c => `${g.confidence[c]} ${c}`).join(', ');
}

/** True when nothing in the group was more than indicated: every finding SUSPECTED. */
export function allSuspected(g: FindingGroup): boolean {
  return (g.confidence.SUSPECTED ?? 0) === g.findings.length;
}
