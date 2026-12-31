/**
 * What an access point's mark on a map looks like: one table for every map.
 *
 * Why this exists.
 *
 * The survey maps drew every access point as a circle in one of two colours,
 * red where the rule set's worst finding was HIGH or above and green otherwise,
 * while the report beside them grades findings in four levels. Red and green
 * alone are also the pair a red-green colour-blind reader cannot separate, and
 * with every mark on the map a circle -- dots, second candidates, unlocated
 * groups, rings -- nothing but colour told them apart.
 *
 * So a mark now carries two things, each on its own channel:
 *
 *   * **colour is the severity of the access point's worst finding**, in the
 *     palette the badges use (`SEVERITY_HEX`), with no finding in a quiet
 *     neutral rather than green, because "nothing was raised" is not a
 *     clearance;
 *   * **shape is the kind of problem that worst finding is**: a triangle for an
 *     open network, a diamond for a possible rogue or evil twin, a square for
 *     WPS, and a circle for everything else -- including WPA1/TKIP and OWE,
 *     whose colour already says how bad they are.
 *
 * Both come from `assessAccessPoint`, the same call the report's tables make,
 * so a mark can never disagree with the row it stands for. The tables below are
 * the whole vocabulary, in the order a key lists it; the live map, the report's
 * map, the PDF figure and its legend all read them, and the criteria page the
 * report will gain reads them too.
 *
 * Nothing here touches MapLibre, jsPDF or the DOM.
 */
import { assessAccessPoint, SEVERITY_ORDER, type Finding, type Severity } from './riskEngine';
import { toApInput } from './apRisk';
import { SEVERITY_HEX } from './severityStyle';

/** The four shapes a mark can take. */
export type ApShape = 'diamond' | 'triangle' | 'square' | 'circle';

export interface ApShapeRow {
  shape: ApShape;
  /** The shape as a character, for plain text. */
  glyph: string;
  /** What a key calls it. */
  label: string;
  /** One line: what an access point drawn this way has. */
  meaning: string;
}

/**
 * The shapes, in order of precedence.
 *
 * An access point with several findings takes the shape of its worst one. When
 * two findings share the worst severity, the one listed first here wins: a
 * possible rogue is the most urgent thing to walk to, an open network the next,
 * then WPS. The order is the rule, so it is also the order a key lists them in.
 */
export const AP_SHAPES: readonly ApShapeRow[] = [
  {
    shape: 'diamond', glyph: '◆', label: 'Possible rogue',
    meaning: 'a rogue or evil-twin verdict: suspected, likely or confirmed',
  },
  {
    shape: 'triangle', glyph: '▲', label: 'Unencrypted',
    meaning: 'an open network: anyone in range can read its traffic',
  },
  {
    shape: 'square', glyph: '■', label: 'WPS',
    meaning: 'WPS advertised; how exposed it is depends on its version and lock',
  },
  {
    shape: 'circle', glyph: '●', label: 'Other',
    meaning: 'any other finding (WEP, WPA1, TKIP, ...), or none',
  },
];

/**
 * The colour a mark takes for no finding at all.
 *
 * Slate, and the same value as `NO_FINDING_RGB` on paper. Not the screen's INFO
 * blue: an access point the rule set raised nothing against is one this tool
 * had no opinion about, and a map should say that quietly rather than give it a
 * colour of its own to be read as a level. An access point finding never sits
 * at INFO -- a mode below LOW raises no finding at all -- so INFO and "none"
 * are the same mark.
 */
export const MARK_NEUTRAL_HEX = '#94a3b8';

export interface ApColourRow {
  severity: Severity;
  hex: string;
  label: string;
  meaning: string;
}

/** The colours, worst first, ending with the neutral. */
export const AP_MARK_COLOURS: readonly ApColourRow[] = [
  { severity: 'CRITICAL', hex: SEVERITY_HEX.CRITICAL, label: 'CRITICAL', meaning: 'worst finding CRITICAL' },
  { severity: 'HIGH', hex: SEVERITY_HEX.HIGH, label: 'HIGH', meaning: 'worst finding HIGH' },
  { severity: 'MEDIUM', hex: SEVERITY_HEX.MEDIUM, label: 'MEDIUM', meaning: 'worst finding MEDIUM' },
  { severity: 'LOW', hex: SEVERITY_HEX.LOW, label: 'LOW', meaning: 'worst finding LOW' },
  { severity: 'INFO', hex: MARK_NEUTRAL_HEX, label: 'none', meaning: 'no finding raised; not a clearance' },
];

/** The screen colour of a mark at this severity; anything unrecognised is neutral. */
export function markHex(severity: unknown): string {
  const row = AP_MARK_COLOURS.find(r => r.severity === String(severity ?? '').toUpperCase());
  return row ? row.hex : MARK_NEUTRAL_HEX;
}

/** What one access point's mark is: the colour and the shape. */
export interface ApMark {
  severity: Severity;
  shape: ApShape;
}

/** No finding: the neutral circle. */
export const NO_FINDING_MARK: ApMark = { severity: 'INFO', shape: 'circle' };

/**
 * The shape one finding asks for.
 *
 * An open network is told apart from the other encryption findings by the rule
 * key the rule set put in the finding's fingerprint (`AP|<bssid>|encryption|OPEN`),
 * which is the identity the finding is stored and compared under -- not by
 * reading the record's encryption column a second time beside the rule set.
 */
export function findingShape(f: Pick<Finding, 'category' | 'fingerprint'>): ApShape {
  if (f.category === 'rogue_ap') return 'diamond';
  if (f.category === 'wps') return 'square';
  if (f.category === 'encryption' && String(f.fingerprint ?? '').toUpperCase().endsWith('|ENCRYPTION|OPEN')) {
    return 'triangle';
  }
  return 'circle';
}

const PRECEDENCE: Record<ApShape, number> = Object.fromEntries(
  AP_SHAPES.map((row, i) => [row.shape, i]),
) as Record<ApShape, number>;

/**
 * The mark for a set of findings about one access point.
 *
 * Colour is the worst severity; shape is the kind of the worst finding, ties
 * broken by `AP_SHAPES` order. Ties go by severity rather than by score on
 * purpose: the colour shows the severity, so a shape chosen by a score the
 * reader cannot see would look arbitrary next to it.
 */
export function markOfFindings(findings: readonly Finding[]): ApMark {
  let severity: Severity | null = null;
  let shape: ApShape = 'circle';
  for (const f of findings) {
    const s = findingShape(f);
    if (severity === null || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[severity]) {
      severity = f.severity;
      shape = s;
    } else if (f.severity === severity && PRECEDENCE[s] < PRECEDENCE[shape]) {
      shape = s;
    }
  }
  return severity === null ? NO_FINDING_MARK : { severity, shape };
}

/**
 * The mark for an access point record -- live or archived -- through the rule set.
 *
 * Computed once per access point when a map builds its features, never per
 * frame: it runs every rule for that radio.
 */
export function apMark(ap: any, simulated = false): ApMark {
  return markOfFindings(assessAccessPoint(toApInput(ap, simulated)));
}

/** Whether a severity is one the RISK filter keeps: HIGH or above, as `isHighRiskAp`. */
export function isHighRiskSeverity(severity: Severity): boolean {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER.HIGH;
}

/**
 * Each access point's mark from findings already assessed, by BSSID.
 *
 * For the PDF figure, which must draw a radio with the findings the document
 * prints for it rather than assess it a second time.
 */
export function markBySubject(findings: readonly Finding[]): (id: unknown) => ApMark {
  const grouped = new Map<string, Finding[]>();
  for (const f of findings) {
    if (f.subject_type !== 'AP') continue;
    const key = String(f.subject_id ?? '').toUpperCase();
    const bucket = grouped.get(key);
    if (bucket) bucket.push(f);
    else grouped.set(key, [f]);
  }
  const resolved = new Map<string, ApMark>();
  for (const [key, group] of grouped) resolved.set(key, markOfFindings(group));
  return (id: unknown) => resolved.get(String(id ?? '').toUpperCase()) ?? NO_FINDING_MARK;
}
