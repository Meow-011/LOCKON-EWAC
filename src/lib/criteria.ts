/**
 * What the CRITERIA panel prints, read from the rules that score a survey.
 *
 * Why this exists.
 *
 * The maps say what kind of problem an access point has and how bad it is, and
 * the report beside them grades every finding -- and nowhere on screen said
 * which rule produced a rating, with what score, for what reason. A reader had
 * the PDF's method appendix or the source.
 *
 * Every row below is built from the tables `assessAccessPoint` scores with
 * (`ENCRYPTION_RULES`, `WPS_RULES`, `ROGUE_RULES`) rather than written out
 * again, so a rule cannot change without its explanation changing with it, and
 * the component test fails if a rule is added that the panel does not show.
 *
 * The one exception is the rogue-AP indicators, which are scored by the engine
 * (`engine/scanner/evil_twin.py`), not here. Their weights and thresholds are
 * printed only when the engine answers `get_methodology`; what each indicator
 * looks for is described in `ROGUE_INDICATORS` below, and a test reads the
 * engine's source so a new or renamed indicator fails it.
 *
 * Nothing here touches React, MapLibre or the DOM.
 */
import {
  assessAccessPoint,
  encryptionRuleKey,
  ENCRYPTION_FINDING_MIN_SCORE,
  ENCRYPTION_RULES,
  ROGUE_REMEDIATION,
  ROGUE_RULES,
  scoreToSeverity,
  SEVERITY_ORDER,
  UNRECOGNISED_ENCRYPTION_RULE,
  unrecognisedEncryptionRationale,
  WPS_REMEDIATION,
  WPS_RULES,
  wpsRuleKey,
  type ApInput,
  type Confidence,
  type Finding,
  type Severity,
} from './riskEngine';
import { toApInput } from './apRisk';
import { AP_SHAPES, findingShape } from './apMarks';

export type CriteriaSectionId = 'marks' | 'severity' | 'encryption' | 'wps' | 'rogue' | 'positions';

/** The panel's sections, in the order it shows them. */
export const CRITERIA_SECTIONS: readonly { id: CriteriaSectionId; title: string }[] = [
  { id: 'marks', title: 'Map marks' },
  { id: 'severity', title: 'Severity and confidence' },
  { id: 'encryption', title: 'Wi-Fi security rules' },
  { id: 'wps', title: 'WPS' },
  { id: 'rogue', title: 'Possible rogue / evil twin' },
  { id: 'positions', title: 'Positions' },
];

/** The element id of a section. Stable: a test and a link both use it. */
export const criteriaAnchor = (section: CriteriaSectionId) => `criteria-${section}`;

/** The element id of one rule's row within a section. */
export const criteriaRowAnchor = (section: CriteriaSectionId, key: string) => `criteria-${section}-${key}`;

/** Where the panel opens: a section, and optionally the one rule row to mark. */
export interface CriteriaTarget {
  section: CriteriaSectionId;
  row?: string;
}

/** One rule, as the panel prints it. */
export interface CriteriaRuleRow {
  key: string;
  score: number;
  severity: Severity;
  confidence: Confidence;
  title: string;
  /** What an access point has to show for this rule to apply, when the table says. */
  when?: string;
  rationale: string;
  remediation: string;
  /** False for a rule that scores below the reporting floor and raises nothing. */
  raisesFinding: boolean;
}

/** The row key for a security mode no rule covers. */
export const UNRECOGNISED_ROW = 'UNRECOGNISED';

/** Every encryption rule, then the row for a mode no rule covers. */
export function encryptionCriteriaRows(): CriteriaRuleRow[] {
  const rows: CriteriaRuleRow[] = Object.entries(ENCRYPTION_RULES).map(([key, r]) => ({
    key,
    score: r.score,
    severity: scoreToSeverity(r.score),
    // Read from the beacon: every encryption finding is CONFIRMED.
    confidence: 'CONFIRMED',
    title: r.title,
    rationale: r.rationale,
    remediation: r.remediation,
    raisesFinding: r.score >= ENCRYPTION_FINDING_MIN_SCORE,
  }));
  rows.push({
    key: UNRECOGNISED_ROW,
    score: UNRECOGNISED_ENCRYPTION_RULE.score,
    severity: scoreToSeverity(UNRECOGNISED_ENCRYPTION_RULE.score),
    confidence: UNRECOGNISED_ENCRYPTION_RULE.confidence,
    title: UNRECOGNISED_ENCRYPTION_RULE.title,
    when: 'A security mode the adapter reported that no rule above covers.',
    rationale: unrecognisedEncryptionRationale('<mode>'),
    remediation: UNRECOGNISED_ENCRYPTION_RULE.remediation,
    raisesFinding: true,
  });
  return rows;
}

/** Every WPS rule. */
export function wpsCriteriaRows(): CriteriaRuleRow[] {
  return Object.entries(WPS_RULES).map(([key, r]) => {
    const row = r as { score: number; rationale: string; when?: string; title?: string };
    return {
      key,
      score: row.score,
      severity: scoreToSeverity(row.score),
      confidence: 'CONFIRMED' as Confidence,
      title: row.title ?? 'WPS',
      when: row.when ?? key.replace(/_/g, ' '),
      rationale: row.rationale,
      remediation: WPS_REMEDIATION,
      raisesFinding: true,
    };
  });
}

/** Every step of the rogue-AP ladder, worst first. */
export function rogueCriteriaRows(): CriteriaRuleRow[] {
  return Object.entries(ROGUE_RULES).map(([verdict, r]) => ({
    key: verdict,
    score: r.score,
    severity: scoreToSeverity(r.score),
    confidence: r.confidence,
    title: `Possible rogue access point (${verdict})`,
    when: `The engine's verdict is ${verdict}.`,
    rationale: 'The verdict comes from the engine\'s indicator scoring; the finding quotes the indicators that were observed.',
    remediation: ROGUE_REMEDIATION,
    raisesFinding: true,
  }));
}

/**
 * What each indicator in `engine/scanner/evil_twin.py` looks for, in the order
 * of its `WEIGHTS` table. Plain descriptions of the engine's own checks: no
 * weight or threshold is written here, because those are the engine's and are
 * printed only when it answers.
 *
 * `encryption` marks the indicators in its `ENCRYPTION_INDICATORS`: without
 * one of them the verdict stops at SUSPECTED.
 */
export const ROGUE_INDICATORS: readonly { code: string; encryption: boolean; meaning: string }[] = [
  {
    code: 'open_clone_of_secured', encryption: true,
    meaning: 'Broadcasts the network name with no encryption while another access point serves the same name secured. Only the open one is marked.',
  },
  {
    code: 'vendor_mismatch', encryption: false,
    meaning: 'Serves the name on another company\'s hardware than the rest of the access points carrying it. Vendors are compared by company, and an unknown maker is never a mismatch.',
  },
  {
    code: 'encryption_downgrade', encryption: true,
    meaning: 'Offers WEP or WPA1 for the name while other access points offer WPA2 or WPA3.',
  },
  {
    code: 'unexpected_encryption_split', encryption: true,
    meaning: 'The name is offered under security modes that are not a recognised transition pair, and this access point is on the weaker side.',
  },
  {
    code: 'channel_conflict', encryption: false,
    meaning: 'Shares a channel with another access point carrying the name. Counted only beside a real vendor difference, because a mesh shares one channel by design.',
  },
  {
    code: 'signal_outlier', encryption: false,
    meaning: 'Heard far stronger than the other access points carrying the name in the same scan cycle: physically much closer.',
  },
  {
    code: 'oui_randomized', encryption: false,
    meaning: 'The BSSID is locally administered (a randomised or spoofed MAC address).',
  },
];

const SHAPE_PRECEDENCE = Object.fromEntries(AP_SHAPES.map((r, i) => [r.shape, i])) as Record<string, number>;

/**
 * The finding a rating is "about": the worst, ties broken the way the map
 * breaks them (`AP_SHAPES` order), so the panel opens on the rule the mark's
 * shape and colour came from.
 */
function headlineFinding(findings: readonly Finding[]): Finding | null {
  let best: Finding | null = null;
  for (const f of findings) {
    if (!best || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[best.severity]
      || (f.severity === best.severity && SHAPE_PRECEDENCE[findingShape(f)] < SHAPE_PRECEDENCE[findingShape(best)])) {
      best = f;
    }
  }
  return best;
}

/**
 * Where "Why this rating?" opens for one access point's findings.
 *
 * `input` is the rule set's input for the same access point, which says which
 * WPS rule fired and, when nothing was raised, which encryption rule scored it
 * below the floor -- a WPA2 network is explained by the WPA2 row, not by an
 * empty panel.
 */
export function criteriaTargetOf(findings: readonly Finding[], input?: ApInput): CriteriaTarget {
  const f = headlineFinding(findings.filter(x => x.subject_type === 'AP'));
  if (f?.category === 'rogue_ap') {
    const verdict = Object.entries(ROGUE_RULES).find(([, r]) => r.confidence === f.confidence)?.[0];
    return { section: 'rogue', row: verdict };
  }
  if (f?.category === 'wps') {
    return { section: 'wps', row: input ? wpsRuleKey(input) ?? undefined : undefined };
  }
  if (f?.category === 'encryption') {
    // The rule key is the fingerprint's last part: `AP|<bssid>|encryption|<KEY>`.
    const key = String(f.fingerprint ?? '').split('|').slice(3).join('|');
    return { section: 'encryption', row: key in ENCRYPTION_RULES ? key : UNRECOGNISED_ROW };
  }
  if (f) return { section: 'severity' };
  if (!input) return { section: 'encryption' };
  const key = encryptionRuleKey(input.encryption, input.auth_type, input.cipher);
  return { section: 'encryption', row: key in ENCRYPTION_RULES ? key : undefined };
}

/** Where "Why this rating?" opens for an access point record, live or archived. */
export function criteriaTargetOfAp(ap: unknown, simulated = false): CriteriaTarget {
  const input = toApInput(ap, simulated);
  return criteriaTargetOf(assessAccessPoint(input), input);
}
