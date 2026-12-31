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
  ENCRYPTION_RULE_SELECTION,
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
  type WpsRuleKey,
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
  /**
   * For a Wi-Fi security rule: which step of `ENCRYPTION_RULE_SELECTION` chose
   * it for this access point, so the flowchart can mark the path it took. Known
   * only when the access point's own input is, from `encryptionSelectionStep`.
   */
  step?: number;
}

/** One rule, as the panel prints it. */
export interface CriteriaRuleRow {
  key: string;
  /** What a reader calls it: the rule's title, or for WPS what the beacon shows. */
  label: string;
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

/** The selection steps before the last, which each name the one rule they choose. */
const BRANCH_STEPS = ENCRYPTION_RULE_SELECTION.slice(0, -1);

/**
 * What an access point has to show for an encryption rule, from the selection
 * table: the family's own name, and the step that also chooses it, if one does.
 */
function encryptionWhen(key: string): string {
  const step = BRANCH_STEPS.find(s => s.rule === key);
  // A rule no family name reaches (the open half of an OWE pair) is chosen by
  // its step alone, and says so.
  if (step && encryptionRuleKey(key) !== key) return step.check;
  return step ? `${step.check}; or the family reads ${key}` : `The family reads ${key}`;
}

/** Every encryption rule, then the row for a mode no rule covers. */
export function encryptionCriteriaRows(): CriteriaRuleRow[] {
  const rows: CriteriaRuleRow[] = Object.entries(ENCRYPTION_RULES).map(([key, r]) => ({
    key,
    label: r.title,
    score: r.score,
    severity: scoreToSeverity(r.score),
    // Read from the beacon: every encryption finding is CONFIRMED.
    confidence: 'CONFIRMED',
    title: r.title,
    when: encryptionWhen(key),
    rationale: r.rationale,
    remediation: r.remediation,
    raisesFinding: r.score >= ENCRYPTION_FINDING_MIN_SCORE,
  }));
  rows.push({
    key: UNRECOGNISED_ROW,
    label: UNRECOGNISED_ENCRYPTION_RULE.title,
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
    const when = row.when ?? key.replace(/_/g, ' ');
    return {
      key,
      // The table has no titles, and "WPS" three times names nothing: what the
      // beacon showed is what tells the three apart.
      label: row.title ?? when,
      score: row.score,
      severity: scoreToSeverity(row.score),
      confidence: 'CONFIRMED' as Confidence,
      title: row.title ?? 'WPS',
      when,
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
    label: `Possible rogue access point (${verdict})`,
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
    code: 'key_management_mismatch', encryption: true,
    meaning: 'Asks for a shared password (WPA-PSK or WPA3-SAE) for a name another access point serves with 802.1X (Enterprise) logins: the setup for collecting the passwords people type. Only the password side is marked. WPA3-SAE beside WPA2-PSK is how WPA3 is rolled out and is not a mismatch.',
  },
  {
    code: 'vendor_mismatch', encryption: false,
    meaning: 'Serves the name on another company\'s hardware than the rest of the access points carrying it. Vendors are compared by company, and an unknown maker is never a mismatch.',
  },
  {
    code: 'lookalike_ssid', encryption: false,
    meaning: 'Its name displays the same as another access point\'s but is a different string: invisible characters (zero-width, direction controls, control characters), other Unicode forms of the same letters, or Cyrillic or Greek letters that look like Latin ones ("HOME" with a Cyrillic O). Only the name written with the look-alike letters is marked, and only beside a name in a script it does not use; a Russian or Greek name with no Latin look-alike nearby is not. Latin look-alikes such as "rn" for "m" or "0" for "O" are not caught.',
  },
  {
    code: 'encryption_downgrade', encryption: true,
    meaning: 'Offers WEP or WPA1 for the name while other access points offer WPA2 or WPA3. WPA1 is not marked beside WPA2 alone, nor where the name has WPA1, WPA2 and WPA3 access points, unless in that case it is another vendor\'s hardware.',
  },
  {
    code: 'unexpected_encryption_split', encryption: true,
    meaning: 'The name is offered under security modes that are not a recognised transition pair, and this access point is on the weaker side. WPA1, WPA2 and WPA3 together are an estate being renewed, and are recognised. One whose security was not read is on neither side.',
  },
  {
    code: 'fresh_boot', encryption: false,
    meaning: 'Its radio had been running for under an hour, by the beacon\'s timestamp, while every other access point carrying the name had been up for at least a day: the shape of a copy brought up for the occasion, and of an access point just restarted. A timestamp of zero, or one past five years, is not read as an uptime.',
  },
  {
    code: 'element_fingerprint_mismatch', encryption: false,
    meaning: 'Its beacon carries a different set of elements from most of the same vendor\'s access points carrying the name: other hardware or software behind the vendor\'s address. Only elements every band carries alike are compared (802.11k, 802.11r, Interworking, Extended Capabilities, vendor elements), by presence, and it takes two differences, so the 2.4 and 5 GHz radios of one access point are not told apart.',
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

/**
 * Which step of `ENCRYPTION_RULE_SELECTION` chose an access point's rule, or
 * null when no security mode was reported.
 *
 * `encryptionRuleKey` decides; this only reads its answers. When the full
 * answer is the one the family alone gives, the key management and ciphers
 * changed nothing and the last step ("the family name alone") applied.
 * Otherwise the answer is the rule of the one earlier step that names it -- each
 * names a different rule, which the component test holds.
 */
export function encryptionSelectionStep(
  input: Pick<ApInput, 'encryption' | 'auth_type' | 'cipher' | 'owe_transition_bssid'>,
): number | null {
  const key = encryptionRuleKey(input.encryption, input.auth_type, input.cipher, input.owe_transition_bssid);
  if (!key || key === 'UNKNOWN') return null;
  const last = ENCRYPTION_RULE_SELECTION.length - 1;
  if (key === encryptionRuleKey(input.encryption)) return last;
  const i = BRANCH_STEPS.findIndex(s => s.rule === key);
  return i === -1 ? last : i;
}

/** A question in the WPS decision tree, and the answers it can take. */
export type WpsQuestion = 'advertised' | 'locked' | 'version';

/**
 * The WPS rules as a decision tree: what the beacon has to show to reach each
 * leaf, in the order `wpsRuleKey` asks, with an input that reaches it.
 *
 * Drawn by the panel; `wpsRuleKey` decides. The component test runs every
 * example through it and checks it lands on the leaf's rule, and that every key
 * of `WPS_RULES` is a leaf, so a rule or a branch that changes without the tree
 * fails there.
 */
export const WPS_TREE: {
  questions: readonly { id: WpsQuestion; text: string }[];
  leaves: readonly {
    /** The rule this leaf is, or null for "nothing raised". */
    key: WpsRuleKey | null;
    /** The answers on the way, in order. */
    path: readonly { q: WpsQuestion; answer: string }[];
    example: Pick<ApInput, 'wps_enabled' | 'wps_locked' | 'wps_version'>;
  }[];
} = {
  questions: [
    { id: 'advertised', text: 'WPS advertised in the beacon?' },
    { id: 'locked', text: 'Locked (AP Setup Locked) when heard?' },
    { id: 'version', text: 'Version 2.0 or later?' },
  ],
  leaves: [
    { key: null, path: [{ q: 'advertised', answer: 'no, or not measured' }], example: { wps_enabled: false } },
    {
      key: 'enabled_locked',
      path: [{ q: 'advertised', answer: 'yes' }, { q: 'locked', answer: 'yes' }],
      example: { wps_enabled: true, wps_locked: true, wps_version: '1.0' },
    },
    {
      key: 'enabled_unlocked_v2',
      path: [{ q: 'advertised', answer: 'yes' }, { q: 'locked', answer: 'no' }, { q: 'version', answer: 'yes' }],
      example: { wps_enabled: true, wps_locked: false, wps_version: '2.0' },
    },
    {
      key: 'enabled_unlocked_v1_or_unstated',
      path: [{ q: 'advertised', answer: 'yes' }, { q: 'locked', answer: 'no' }, { q: 'version', answer: 'no, or none stated' }],
      example: { wps_enabled: true, wps_locked: false, wps_version: '1.0' },
    },
  ],
};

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
    // The rule key, from the access point's own input when it is known: a rule
    // re-rating an earlier one keeps that one's fingerprint key (the open half
    // of an OWE pair is `…|encryption|OPEN`). Otherwise the fingerprint's last
    // part: `AP|<bssid>|encryption|<KEY>`.
    const key = input
      ? encryptionRuleKey(input.encryption, input.auth_type, input.cipher, input.owe_transition_bssid)
      : String(f.fingerprint ?? '').split('|').slice(3).join('|');
    return { section: 'encryption', row: key in ENCRYPTION_RULES ? key : UNRECOGNISED_ROW, ...stepOf(input) };
  }
  if (f) return { section: 'severity' };
  if (!input) return { section: 'encryption' };
  const key = encryptionRuleKey(input.encryption, input.auth_type, input.cipher, input.owe_transition_bssid);
  return key in ENCRYPTION_RULES
    ? { section: 'encryption', row: key, ...stepOf(input) }
    : { section: 'encryption' };
}

function stepOf(input?: ApInput): { step?: number } {
  const step = input ? encryptionSelectionStep(input) : null;
  return step === null ? {} : { step };
}

/** Where "Why this rating?" opens for an access point record, live or archived. */
export function criteriaTargetOfAp(ap: unknown, simulated = false): CriteriaTarget {
  const input = toApInput(ap, simulated);
  return criteriaTargetOf(assessAccessPoint(input), input);
}
