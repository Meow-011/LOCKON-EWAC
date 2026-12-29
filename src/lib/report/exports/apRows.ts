/**
 * The rows every text export of a wireless archive is built from.
 *
 * Why this is shared rather than three similar loops.
 *
 * Severity, the rogue verdict and *whether the access point has a position at
 * all* were each decided separately by the CSV, the KML and the GeoJSON. The
 * first two happened to agree. The third did not:
 *
 *   - KML filtered on `coordinatePair`, which rejects exactly `0, 0` -- the value
 *     a NULL column decays into -- and anything out of range;
 *   - GeoJSON filtered on `typeof === 'number' && Number.isFinite`, so it
 *     exported an access point at `0, 0` and would have exported latitude 95;
 *   - CSV did not filter at all, printing `lat.toFixed(6)` whenever the field was
 *     a number.
 *
 * So one archive exported three ways put a radio in the Gulf of Guinea in two of
 * them and left it out of the third, which is the defect `coordinatePair`'s own
 * comment was written about -- fixed in the KML and in both maps, and never
 * carried to the other two exports.
 *
 * The position is resolved once, here, and the three formatters read `fix`.
 */
import { apsOf } from '../archive';
import { coordinatePair } from '../../numbers';
import { isMovingWithRig } from '../../position';
import { parseDbTime, toIsoUtc } from '../../time';
import { toApInput, worstOf, rogueVerdictOf } from '../../apRisk';
import { assessAccessPoint, type Finding, type Severity, type Confidence } from '../../riskEngine';
import type { Report as IntelReport } from '../../../stores/reportStore';

export interface ApExportRow {
  ap: any;
  findings: Finding[];
  worst: { severity: Severity; confidence: Confidence | null };
  verdict: string;
  /**
   * The access point's position, or null when it has none.
   *
   * One rule, shared with the live map, the report figure and the recorder:
   * `coordinatePair`. A row with `fix === null` is not a located transmitter and
   * no export may place it anywhere. That includes an access point that moved
   * with the receiver (`isMovingWithRig`): the coordinate it carries is the
   * receiver's own, so it is exported with no position, like one never fixed.
   */
  fix: { lat: number; lon: number } | null;
}

/** The verdict exported for an AP the rogue scorer never assessed. */
export const NOT_SCORED = 'NOT SCORED';

/** Base name for any file exported from one archive. */
export function exportBaseName(report: IntelReport): string {
  return `${report.targetName.replace(/[^A-Za-z0-9_-]+/g, '_')}_${report.id}`;
}

/**
 * Per-AP severity, rogue verdict and position for the geospatial and tabular
 * exports, from the same rule set the PDF uses.
 */
export function apExportRows(report: IntelReport): ApExportRow[] {
  const simulated = !!report.simulated;
  return apsOf(report).map(ap => {
    const findings = assessAccessPoint(toApInput(ap, simulated));
    const worst = worstOf(findings);
    const { verdict } = rogueVerdictOf(ap);
    // An AP the rogue scorer never assessed (an older or imported archive) is
    // NOT SCORED, as the PDF prints it, not CLEAR: not measured is not absent.
    const fix = isMovingWithRig(ap) ? null : coordinatePair(ap.latitude, ap.longitude);
    return { ap, findings, worst, verdict: verdict ?? NOT_SCORED, fix };
  });
}

/**
 * A stamp for a machine-readable export: ISO 8601 in UTC with a `Z`.
 *
 * `first_seen` and `last_seen` are SQLite's `datetime('now')` -- UTC written
 * with no zone -- and went into the CSV, the KML and the GeoJSON as they were,
 * so a GIS tool or a spreadsheet read them as local time and every one was
 * off by the machine's offset. A value that cannot be read as a time is kept
 * as written rather than dropped; absent is null.
 */
export function exportTime(value: unknown): string | null {
  if (value === null || value === undefined || value === '') return null;
  const d = parseDbTime(value as string | number | Date);
  return d ? toIsoUtc(d) : String(value);
}

/**
 * Only the rows a geospatial export may draw. `rows` is `apExportRows(report)`
 * when the caller has it already: the KML counts every row and draws these.
 */
export function positionedRows(report: IntelReport, rows: ApExportRow[] = apExportRows(report)): ApExportRow[] {
  return rows.filter(r => r.fix !== null);
}
