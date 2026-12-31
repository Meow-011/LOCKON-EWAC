/**
 * LOCKON EWAC — Reading an archive, and turning it into report values.
 *
 * These lived at the top of `ReportsPage.tsx`, which had grown to 6,558 lines
 * with a 3,500-line PDF builder inside the component's closure. None of this is
 * page logic: it is how an archive is read (`apsOf`, `hostsOf`
 * and friends), how it is assessed (`assessReport`, `worstBySubject`), and how
 * the results are worded for a document (`formatMetres`, `positionCaveats`,
 * `wpsLabel`).
 *
 * Moved verbatim rather than rewritten, so the compiler could verify the move
 * and nothing about the output changed. Two things follow from it being here:
 * the page shrinks to the thing it is named after, and these functions become
 * reachable from a test — most of them are pure, and several encode judgments
 * the report depends on ("not measured" is not "not present", an absent radius
 * is not a radius of zero) that were previously untestable.
 */
import { type Report as IntelReport } from '../../stores/reportStore';
import { finiteNumber, coordinatePair } from '../../lib/numbers';
import { NOT_XML_CHAR, visibleProse } from '../html';
import {
  assessAccessPoint,
  assessHost,
  assessServiceObservations,
  assessSegmentation,
  dedupeFindings,
  smbObservations,
  tlsObservations,
  dirbusterObservations,
  hostOfUrl,
  pairOweTransitions,
  type Finding,
  type Severity,
  type Confidence,
} from '../../lib/riskEngine';
import type { BaselineSource } from '../findingsDB';

export function errText(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

/**
 * The Thai characters the bundled font draws: U+0E01-U+0E3A and U+0E3F-U+0E5B,
 * every assigned code point in the block. A regex character-class body.
 *
 * Here rather than in `thaiFont.ts` so that formatting a value does not pull
 * the font files into everything that imports this module.
 */
export const THAI_CHARS = '\u0E01-\u0E3A\u0E3F-\u0E5B';

/**
 * The Latin beyond ASCII that both bundled Sarabun weights draw, as a regex
 * character-class body: Latin-1 and Latin Extended-A (\u00E9 \u00FC \u00F1 \u00DF \u00F8 \u0142 \u0151 ...), the
 * Romanian and pinyin-tone letters, Vietnamese (\u01A1 \u01B0 and U+1EA0-U+1EF9), \u20AC and \u2122.
 *
 * Read from the fonts' own character maps (both weights, intersected), not
 * from a list of what Latin "usually" needs: a code point here that the font
 * lacked would print as a blank box, which is worse than "?". U+00A0 and the
 * soft hyphen are left out on purpose -- `ascii()` turns the first into a space
 * and the second is invisible.
 */
export const LATIN_EXTRA_CHARS = '\u00A1-\u00AC\u00AE-\u017E\u018F\u0192\u01A0\u01A1\u01AF\u01B0\u01CD-\u01DC\u0218-\u021B\u1E9E\u1EA0-\u1EF9\u20AC\u2122';

/** Everything beyond ASCII the report draws, in Sarabun. */
export const SARABUN_CHARS = THAI_CHARS + LATIN_EXTRA_CHARS;
// `u`: an emoji is one code point and one marker, not two halves of a pair.
const NOT_PRINTABLE = new RegExp(`[^\\t\\n\\x20-\\x7e${SARABUN_CHARS}]`, 'gu');
/** Emoji presentation selectors, after an emoji or in a keycap: they change how it is drawn, not which it is. */
const PRESENTATION_SELECTORS = /(?<=\p{Extended_Pictographic})[\uFE0E\uFE0F]|(?<=[0-9#*])[\uFE0E\uFE0F](?=\u20E3)/gu;

/** `<U+1F337>`: the code point of a character no font in the document draws. */
function codePointMarker(ch: string): string {
  return `<U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}>`;
}

/**
 * jsPDF's standard fonts are WinAnsi-encoded, so anything outside that set is
 * silently dropped or mangled in the output. Every string that reaches the
 * document goes through here, which also means field-captured data (an SSID
 * with a smart quote, a CVE description with an em dash) cannot corrupt a page.
 *
 * Thai and accented Latin are kept: the document draws any line containing
 * them in the bundled Sarabun (`thaiFont.ts`), which carries both. Any other
 * character -- Cyrillic, Greek, CJK, Arabic, an emoji, an invisible format
 * character -- is printed as its code point, `<U+1F337>`, because no font in the
 * document can draw it. It was "?", one per UTF-16 unit, so "\u{1F337}Home" and
 * "\u{1F33B}Home" were both "??Home" and two networks could not be told apart
 * in the report. The screens mark only invisible characters (`visibleText`),
 * with the same code point. An emoji's presentation selector (U+FE0E, U+FE0F) is
 * dropped: on screen it changes how the emoji is drawn, not which one it is. One
 * after anything else is invisible, and is printed as its code point.
 *
 * The string is composed (NFC) first, so an "\u00E9" typed as "e" plus a combining
 * accent, as macOS and some routers store it, is the one character Sarabun has
 * rather than a letter and a "?".
 */
export function ascii(value: unknown): string {
  const s = value === null || value === undefined ? '' : String(value).normalize('NFC');
  return s
    .replace(/[‘’‚‛]/g, "'")
    .replace(/[“”„]/g, '"')
    .replace(/[‐-―]/g, '-')
    .replace(/[•·●▪]/g, '-')
    .replace(/…/g, '...')
    .replace(/[   ]/g, ' ')
    .replace(/→/g, '->')
    .replace(PRESENTATION_SELECTORS, '')
    .replace(NOT_PRINTABLE, codePointMarker);
}

// csvCell / csvRow moved to src/lib/csv.ts so they can be tested: they also
// neutralise spreadsheet formula injection now, and an SSID is a string the
// owner of the access point chooses.

/**
 * XML text/attribute escaping for KML. Control characters are illegal in XML 1.0,
 * and so are U+FFFE, U+FFFF and a lone surrogate: `visibleProse` marks those, and
 * anything XML refuses that is left (`NOT_XML_CHAR`) is taken out, so one SSID
 * cannot make the whole document unreadable.
 *
 * Invisible characters are shown as markers (`visibleProse`): Google Earth
 * renders a bidi override, so `‮TSEUG-PROC` read as "CORP-GUEST" on the pin.
 */
export function xmlEscape(value: unknown): string {
  const s = visibleProse(value);
  return s
    .replace(NOT_XML_CHAR, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/*
  Print colour per severity level.

  Defined in `src/lib/severityStyle.ts`, which owns the screen palette beside
  this one so the two cannot drift apart unnoticed. Re-exported here because
  every PDF section already imports its formatting from this module.
*/
export { SEVERITY_RGB, severityRgb } from '../severityStyle';

/*
  Position formatting and geometry moved to `src/lib/position.ts`.

  Which estimator produced a coordinate, the radius it is entitled to, whether
  a second position fits equally well and the ring that says so are not
  archive-reading -- and by the end the live map, the target drawer and the
  uncertainty overlay all needed them, which meant importing a module that
  reaches `engineIPC` to format a number.

  Re-exported here so the move itself changed no call site.
*/
export {
  LOCATION_METHOD_LABEL,
  LOCATION_METHOD_NOTE,
  locationMethodLabel,
  locationMethodNote,
  formatCoord,
  formatLocationConfidence,
  formatErrorRadius,
  formatMetres,
  apMirror,
  isMirrorAmbiguous,
  isUnresolved,
  isMovingWithRig,
  isHeardApart,
  isHeardFromTwoPlaces,
  isHeardAtTwoGroups,
  UNRESOLVED_CAVEAT,
  TWO_PLACES_CAVEAT,
  MOVING_LABEL,
  MOVING_CAVEAT,
  APART_LABEL,
  APART_CAVEAT,
  TWO_GROUPS_LABEL,
  TWO_GROUPS_CAVEAT,
  movingLabelOf,
  locationNotesOf,
  positionCaveats,
  AMBIGUOUS_FLAG,
  circlePolygon,
} from '../position';
// Bound here as well as re-exported above: a bare `export ... from` re-exports
// without binding the names in this module's own scope, and these are called
// by functions that stayed.
import { isMirrorAmbiguous, isUnresolved, isMovingWithRig, isHeardApart, isHeardAtTwoGroups, formatCoord, formatErrorRadius, AMBIGUOUS_FLAG } from '../position';

/**
 * The flag a table prints beside a position no estimator could derive.
 *
 * Distinct from `AMBIGUOUS_FLAG`: an ambiguous row has two real candidates, an
 * unresolved one has none, and its coordinate is where the sightings were taken.
 */
export const UNRESOLVED_FLAG = 'UNRESOLVED';

/**
 * A position as a report table prints it: the coordinate, the 95% radius under
 * it, and -- where asked -- the ambiguity flag.
 *
 * One presentation for every table. The rogue-AP and WPS tables printed
 * `formatCoord` alone: no radius, no flag, and not range-checked as a pair, so
 * an access point at 0, 0 (an absent column) printed "0.00000, 0.00000" while
 * the telemetry table beside it said "no fix", and a mirror-ambiguous one read
 * as a confident fix. The telemetry table carries the flag in its method
 * column, so it does not ask for it here.
 */
// "MOVES WITH THE RIG" was field slang a client reading the report would not know.
export const MOVING_FLAG = 'MOBILE DEVICE';

/** `positionCell`'s flag for a network heard at places too far apart (`isHeardApart`). */
export const APART_FLAG = 'HEARD TOO FAR APART';

export function positionCell(ap: any, opts: { flag?: boolean } = {}): string {
  // No position at all: the coordinate it carries is the receiver's own.
  if (isHeardApart(ap)) return `${APART_FLAG}\ndoes not fit one fixed transmitter; not placed`;
  if (isMovingWithRig(ap)) return `${MOVING_FLAG}\nmoved with the survey vehicle; not placed`;
  const pair = coordinatePair(ap?.latitude, ap?.longitude);
  if (!pair) return 'no fix';
  const lines = [formatCoord(pair.lat, pair.lon), formatErrorRadius(ap?.location_error_m)];
  if (opts.flag && isMirrorAmbiguous(ap)) lines.push(AMBIGUOUS_FLAG);
  if (opts.flag && isUnresolved(ap)) lines.push(UNRESOLVED_FLAG);
  return lines.join('\n');
}

/**
 * Colour a `positionCell` the way the telemetry table colours its own: amber
 * where the position is one of two or carries no radius, grey for no fix.
 * An autotable `didParseCell` hook for that column.
 */
export function markPositionCell(data: { cell: { text: string[]; styles: any } }): void {
  const text = data.cell.text.join('\n');
  if (text.includes(AMBIGUOUS_FLAG) || text.includes(UNRESOLVED_FLAG) || text.includes(MOVING_FLAG)
    || text.includes(APART_FLAG)) {
    data.cell.styles.textColor = [161, 98, 7];
    data.cell.styles.fontStyle = 'bold';
  } else if (text.includes('no stated radius')) {
    data.cell.styles.textColor = [161, 98, 7];
  } else if (text === 'no fix') {
    data.cell.styles.textColor = [130, 130, 130];
  }
}

/** Median of a numeric set. Returns null for an empty set rather than 0. */
export function medianOf(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

export interface PositionQuality {
  total: number;
  positioned: number;
  ambiguous: number;
  /**
   * Positioned rows whose estimator could not run (`location_resolved === false`).
   * They carry a coordinate, but it is where the sightings were taken.
   */
  unresolved: number;
  /**
   * Access points that travelled with the receiver, or were heard at places
   * too far apart for one fixed transmitter (`isMovingWithRig` covers both;
   * `isHeardApart` tells them apart). Not positioned, not unresolved: they
   * have no position to state.
   */
  moving: number;
  wellConstrained: number;
  radiusStated: number;
  radiusMissing: number;
  medianErrorM: number | null;
  medianWellConstrainedM: number | null;
  worstErrorM: number | null;
  ambiguousAps: any[];
  unresolvedAps: any[];
  movingAps: any[];
  methods: Map<string, number>;
}

/**
 * Position quality across a set of access point rows.
 *
 * "Well constrained" means positioned, resolved, not mirror-ambiguous and not
 * heard at two groups of places (`isHeardAtTwoGroups`, whose radius may be
 * neither radio's). It does not mean accurate: it means the geometry of the
 * drive was good enough to pick one side of the road, and the stated radius
 * still applies.
 *
 * Unresolved rows are counted apart. `isMirrorAmbiguous` is deliberately false
 * for them (there is no second candidate), so "positioned minus ambiguous" used
 * to count the operator's standing point as a well-constrained position and put
 * its radius into the well-constrained median.
 */
export function summarisePositions(aps: any[]): PositionQuality {
  // Checked as a pair and range-checked: a row with no fix must not be counted
  // as positioned, and 0, 0 is a legal coordinate no survey here will produce.
  // A transmitter that moved with the receiver carries the receiver's position
  // and no estimate: it is counted apart, in none of the position figures.
  const movingAps = aps.filter(isMovingWithRig);
  const positionedAps = aps.filter(ap => !isMovingWithRig(ap) && coordinatePair(ap?.latitude, ap?.longitude) !== null);
  const ambiguousAps = positionedAps.filter(isMirrorAmbiguous);
  const unresolvedAps = positionedAps.filter(isUnresolved);
  const radii = positionedAps
    .map(ap => finiteNumber(ap?.location_error_m))
    .filter((v): v is number => v !== null && v >= 0);
  const wellConstrainedAps = positionedAps.filter(ap => !isMirrorAmbiguous(ap) && !isUnresolved(ap) && !isHeardAtTwoGroups(ap));
  const wellConstrainedRadii = wellConstrainedAps
    .map(ap => finiteNumber(ap?.location_error_m))
    .filter((v): v is number => v !== null && v >= 0);
  const methods = new Map<string, number>();
  for (const ap of positionedAps) {
    const key = typeof ap?.location_method === 'string' && ap.location_method ? ap.location_method : 'not recorded';
    methods.set(key, (methods.get(key) ?? 0) + 1);
  }
  return {
    total: aps.length,
    positioned: positionedAps.length,
    ambiguous: ambiguousAps.length,
    unresolved: unresolvedAps.length,
    moving: movingAps.length,
    wellConstrained: wellConstrainedAps.length,
    radiusStated: radii.length,
    radiusMissing: positionedAps.length - radii.length,
    medianErrorM: medianOf(radii),
    medianWellConstrainedM: medianOf(wellConstrainedRadii),
    worstErrorM: radii.length ? Math.max(...radii) : null,
    ambiguousAps,
    unresolvedAps,
    movingAps,
    methods,
  };
}

/*
  The record-to-rule-set bridge moved to `src/lib/apRisk.ts`.

  It was always a different subject from this file -- turning a row into the risk
  engine's input is not wording an archive for a document -- and the difference
  became load-bearing when the live map needed `isHighRiskAp`. This file reaches
  `engineIPC`, so importing it from the dashboard pulled the sidecar
  bridge and the SQL plugin along; `apRisk.ts` depends on nothing but the rule set.

  Re-exported rather than relocated at every call site, so the move itself changed
  no behaviour and `tsc` checked it.
*/
// Bound here as well as re-exported below: a bare `export ... from` re-exports
// without binding the names in this module's own scope, and three of them are
// called by functions that stayed.
import { toApInput, toHostInput, worstOf, wpsMeasured } from '../apRisk';

export {
  wpsMeasured,
  wpsObserved,
  wpsLabel,
  rogueIndicatorsOf,
  rogueVerdictOf,
  toApInput,
  toHostInput,
  worstOf,
  isHighRiskAp,
  HEURISTIC_ONLY_INDICATOR,
  type RogueIndicator,
} from '../apRisk';

/**
 * A stable identifier for a set of archives.
 *
 * Deterministic: the same selection always yields the same id, and any change
 * to the selection yields a different one. That is what makes it usable as a
 * reference — the previous `MULTI-${Date.now()}` was a fresh number on every
 * export of the same content, recorded nowhere.
 *
 * FNV-1a, because this needs to be reproducible and short, not cryptographic:
 * the document's integrity is established by the SHA-256 digests recorded for
 * the file, not by its name.
 */
export function stableSelectionId(ids: string[]): string {
  const joined = [...ids].sort().join('|');
  let hash = 0x811c9dc5;
  for (let i = 0; i < joined.length; i++) {
    hash ^= joined.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).toUpperCase().padStart(8, '0');
}

/**
 * `worstOf` applied per subject, so every view and every export label a row the
 * same way.
 *
 * Returns a lookup rather than a Map so the callers read identically.
 */
export function worstBySubject(findings: Finding[]): (id: unknown) => { severity: Severity; confidence: Confidence | null } {
  const grouped = new Map<string, Finding[]>();
  for (const f of findings) {
    const key = f.subject_id.toUpperCase();
    const bucket = grouped.get(key);
    if (bucket) bucket.push(f);
    else grouped.set(key, [f]);
  }
  const resolved = new Map<string, { severity: Severity; confidence: Confidence | null }>();
  for (const [key, group] of grouped) resolved.set(key, worstOf(group));
  return (id: unknown) =>
    resolved.get(String(id ?? '').toUpperCase()) ?? { severity: 'INFO' as Severity, confidence: null };
}

/**
 * Every archive that is not a LAN intrusion sweep is a wireless survey. The page
 * used to test for `WIFI_WARDRIVE` exactly, so a `WIFI_SCAN` archive was rendered
 * and exported through the LAN-host path and came out empty.
 */
export function isWirelessReport(report: IntelReport): boolean {
  return report.type !== 'INTRUSION';
}

/**
 * Which kinds of survey a document holds.
 *
 * A section about a kind of survey the document does not contain has nothing
 * to report, and anything it prints is a claim about a measurement that was
 * never taken: a LAN sweep's PDF carried a green "no rogue-AP indicators" box
 * and advice to run a WPS scan over "0 access point(s)".
 */
export function surveyKindsOf(reports: IntelReport[]): { wireless: boolean; lan: boolean } {
  return {
    wireless: reports.some(isWirelessReport),
    lan: reports.some(r => !isWirelessReport(r)),
  };
}

/**
 * Where one archive's data came from, as every output names it.
 *
 * The CSV, GeoJSON and KML read `simulated` alone, so an imported archive left
 * as FIELD / "live hardware" while the PDF cover said it was not gathered by
 * this rig. Imported wins over simulated, as on the cover: nothing in a file
 * can vouch for how it was produced, the simulator flag included.
 */
export type Provenance = 'IMPORTED' | 'SIMULATED' | 'FIELD';

export const PROVENANCE_LABEL: Record<Provenance, {
  /** For a machine-read column or property. */
  code: string;
  /** For a narrow table cell. */
  short: string;
  /** For a sentence or a tag a reader sees. */
  text: string;
}> = {
  IMPORTED: { code: 'IMPORTED', short: 'IMPORTED FILE', text: 'IMPORTED FILE - NOT GATHERED BY THIS TOOL' },
  SIMULATED: { code: 'SIMULATED', short: 'SIMULATOR', text: 'HARDWARE SIMULATOR - NOT FIELD-VERIFIED' },
  FIELD: { code: 'FIELD', short: 'live hardware', text: 'LIVE HARDWARE - FIELD DATA' },
};

export function provenanceOf(report: Pick<IntelReport, 'origin' | 'simulated'>): Provenance {
  if (report.origin === 'IMPORTED') return 'IMPORTED';
  return report.simulated ? 'SIMULATED' : 'FIELD';
}

/**
 * Every AP row an archive might carry, under either key the engine has used.
 *
 * An open row that an OWE row's transition element names is marked as that
 * pair's open half (`pairOweTransitions`), so every table, map and export read
 * from here rates it alike. The rows are otherwise returned as stored.
 */
export function apsOf(report: IntelReport): any[] {
  const raw = report.rawData?.accessPoints ?? report.rawData?.aps ?? [];
  // Rows only: a `null` in the list (an archive stored before imports were
  // checked) was read as `ap.bssid` by the table and threw.
  return Array.isArray(raw) ? pairOweTransitions(raw.filter(isRecord)) : [];
}

const isRecord = (v: unknown): boolean => v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * One entry per physical radio, by BSSID, keeping the first sighting of each.
 *
 * Every population figure in the document is deduplicated this way, because two
 * archives of one estate are still one estate: `totalAPs` in `assemble.ts` sets the
 * rule, and `allFindings`, `wpsEntries`, `rogueEntries` and POSITIONS all
 * follow it, each with a comment saying why.
 *
 * Two places did not. The WPS denominator and the survey map's AP set were plain
 * `flatMap`s, so a merged export of two archives covering the same 50 radios printed
 * "Of the 100 access point(s) in this archive" beside an ACCESS POINTS tile reading
 * 50 — and halved the apparent WPS coverage rate, because `wpsEntries` *was*
 * deduplicated and only the denominator doubled. The map drew every radio twice and
 * double-counted it in the figure's own census.
 *
 * An AP with no BSSID cannot be deduplicated, so it is kept as its own entry rather
 * than silently collapsed with every other blank one — the same choice `totalAPs`
 * makes, for the same reason.
 *
 * Not every sighting carries WPS (an archive from before v2.0.7, a scan path
 * that returns no beacon elements, or a separate WPS scan in an older build),
 * so it is often only a later archive that measured a radio. Keeping the first sighting whole lost that measurement: the
 * WPS section said WPS was never assessed while the key findings, read from
 * every archive, said the same radio advertises it. So a radio is measured if
 * any sighting was, and its `wps_*` values come from the first one that was.
 */
export function dedupeApsByBssid(aps: any[]): any[] {
  const at = new Map<string, number>();
  const out: any[] = [];
  for (const ap of aps) {
    const id = String(ap?.bssid ?? '').toUpperCase();
    if (!id) { out.push(ap); continue; }
    const i = at.get(id);
    if (i === undefined) {
      at.set(id, out.length);
      out.push(ap);
    } else if (!wpsMeasured(out[i]) && wpsMeasured(ap)) {
      // Every WPS field from the measured sighting and none from the other, so
      // an unscanned default (wps_locked 0) cannot outlive the measurement.
      const isWps = ([k]: [string, unknown]) => k.startsWith('wps_');
      out[i] = Object.fromEntries([
        ...Object.entries(out[i]).filter(e => !isWps(e)),
        ...Object.entries(ap).filter(isWps),
      ]);
    }
  }
  return out;
}

export function hostsOf(report: IntelReport): any[] {
  const raw = report.rawData?.hosts ?? [];
  return Array.isArray(raw) ? raw.filter(isRecord) : [];
}

/**
 * Per-subnet sweep coverage carried by an intrusion archive.
 *
 * Empty for archives written before this was recorded, which is why the report
 * distinguishes "no coverage figures were recorded" from "the sweep was
 * complete" rather than assuming the latter.
 */
export function sweepScopesOf(report: IntelReport): any[] {
  const raw = (report.rawData as any)?.sweepScopes ?? [];
  return Array.isArray(raw) ? raw : [];
}

/**
 * The mode (QUICK, DEEP, STEALTH) the sweep in this archive ran in, or null.
 *
 * Read from the per-subnet scopes the engine reported, since that is the only
 * place an archive records it. One sweep has one mode, so anything other than
 * exactly one recorded value -- none (an older archive, a single-host export)
 * or several -- is treated as unknown, which a retest reads as "not re-checked"
 * unless the sweep's own row on this computer says what it probed.
 */
export function sweepModeOf(report: IntelReport): string | null {
  if (report.type !== 'INTRUSION') return null;
  const modes = new Set(sweepScopesOf(report)
    .map(s => String(s?.scanMode ?? '').trim().toUpperCase())
    .filter(Boolean));
  return modes.size === 1 ? [...modes][0] : null;
}

/**
 * Mission id, if the archive carries one. Coverage is computed per mission, so
 * an archive without one cannot have a coverage section — and the report says so
 * rather than dropping the section silently.
 */
export function missionIdOf(report: IntelReport): string | null {
  const raw = report.rawData ?? {};
  const candidate = raw.missionId ?? raw.mission_id ?? raw.mission?.id ?? null;
  return typeof candidate === 'string' && candidate.trim() ? candidate : null;
}

/**
 * The mission id to look up in this computer's database: `missionIdOf`, except
 * for an imported archive, which gets null.
 *
 * An imported archive's id names a mission on the computer that recorded it.
 * Looked up here it finds nothing, or finds a mission of this computer's that
 * happens to share the id -- and then its GPS track was drawn as the imported
 * survey's route, and its coverage computed, frozen into `mission_coverage` and
 * printed as the imported survey's. The file's id is still shown as what the
 * file says; only the lookups go through here, so an imported archive is drawn
 * and reported from what it carries.
 */
export function localMissionIdOf(report: IntelReport): string | null {
  return report.origin === 'IMPORTED' ? null : missionIdOf(report);
}

/** Sweep session id, if a LAN audit archive carries one (written since v2.0). */
export function sessionIdOf(report: IntelReport): string | null {
  const raw = report.rawData ?? {};
  const candidate = raw.sessionId ?? raw.session_id ?? null;
  return typeof candidate === 'string' && candidate.trim() ? candidate : null;
}

/**
 * The sweep session id to look up in this computer's database: `sessionIdOf`,
 * except for an imported archive, which gets null, for the reason
 * `localMissionIdOf` gives. Its id names a sweep on the computer that recorded
 * it, and looked up here it finds nothing, or another sweep that shares the id.
 */
export function localSessionIdOf(report: IntelReport): string | null {
  return report.origin === 'IMPORTED' ? null : sessionIdOf(report);
}

/**
 * The archive a baseline recorded from this one keeps as its source (v2.1.4):
 * its id, when it was saved, and what it holds. EXPORT NODE REPORT names its
 * archives `NODE-<ip>-<time>` (`nodeReport`), and an imported copy keeps the
 * prefix.
 */
export function baselineSourceOf(report: IntelReport): BaselineSource {
  const at = new Date(report.timestamp as number | string).getTime();
  return {
    kind: isWirelessReport(report) ? 'survey' : String(report.id).startsWith('NODE-') ? 'host' : 'sweep',
    archive_id: String(report.id),
    saved_at: Number.isFinite(at) && at > 0 ? at : null,
  };
}

/** The engine's freshness threshold for CVE data (`cve_feed.STALE_AFTER_DAYS`), in days. */
export const CVE_STALE_AFTER_DAYS = 30;

/**
 * Whole days from `generatedAt` to `at` (epoch ms), counted as the engine counts
 * them (`cve_feed._age_days`: a time with no zone is UTC, and never below 0), or
 * null when either cannot be read.
 */
export function cveAgeDays(generatedAt: unknown, at: number): number | null {
  if (typeof generatedAt !== 'string' || !generatedAt.trim() || !Number.isFinite(at)) return null;
  const text = generatedAt.trim();
  const zoned = /\d[T ]\d/.test(text) && !/(Z|[+-]\d\d(:?\d\d)?)$/i.test(text) ? `${text}Z` : text;
  const ms = Date.parse(zoned);
  return Number.isFinite(ms) ? Math.max(0, Math.floor((at - ms) / 86_400_000)) : null;
}

/**
 * A sweep archive's recorded CVE data, with the age the data had when the sweep
 * was saved.
 *
 * The age used to be the engine's own figure, which it works out when the page
 * asks for it, once per engine connection. With the app left open, data 9 days
 * old at connect and 34 days old at the sweep was archived as 9 days old and
 * fresh, though past the 30-day threshold, and the report said it was 9 days
 * old "when this report was generated". An archive saved since v2.1.0 records
 * `age_at: 'saved'` instead of a figure, and its age and staleness are worked
 * out here from `generated_at` and the archive's own timestamp, which is when
 * it was saved. Worked out on reading rather than stored, so pressing SAVE again
 * a day later still finds the same archive (`sameSweepArchive`). An older
 * archive is returned as it is and reads as it always did.
 */
export function cveDataAsSaved(cveData: any, savedAt: unknown): any {
  if (!cveData || typeof cveData !== 'object' || cveData.age_at !== 'saved') return cveData;
  const age = cveAgeDays(cveData.generated_at, Number(savedAt));
  const after = typeof cveData.stale_after_days === 'number' ? cveData.stale_after_days : CVE_STALE_AFTER_DAYS;
  return { ...cveData, age_days: age, stale: age === null || age > after };
}

/**
 * Service-inspection results carried by an intrusion archive.
 *
 * Absent from archives written before these were recorded, which is why the
 * report says the inspection was not recorded rather than that it found nothing.
 */
export function serviceObservationsOf(report: IntelReport): any[] {
  const raw = (report.rawData as any)?.serviceObservations ?? [];
  return Array.isArray(raw) ? raw : [];
}

/**
 * SMB enumeration result carried by an intrusion archive, if any.
 *
 * The single-result field older archives carry. Kept for them; new archives
 * carry every host enumerated, read with `smbEnumsOf`.
 */
export function smbEnumOf(report: IntelReport): Record<string, any> | null {
  const raw = (report.rawData as any)?.smbEnum;
  return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : null;
}

/**
 * Every result of one inspection kind an archive carries, one per subject.
 *
 * Archives held one SMB, one TLS and one traceroute result: the drawer kept
 * the latest, so after inspecting five hosts the report raised findings for
 * the fifth. New archives carry a list (`smbEnums`, `tlsInspections`,
 * `traceroutePaths`); an older archive's single field is read as a list of one.
 */
function listOf(report: IntelReport, listKey: string, single: Record<string, any> | null): Record<string, any>[] {
  const raw = (report.rawData as any)?.[listKey];
  if (Array.isArray(raw)) return raw.filter(v => v && typeof v === 'object' && !Array.isArray(v));
  return single ? [single] : [];
}

export function smbEnumsOf(report: IntelReport): Record<string, any>[] {
  return listOf(report, 'smbEnums', smbEnumOf(report));
}

/**
 * Network segmentation result carried by an intrusion archive.
 *
 * Context, not findings -- the same treatment as the traceroute path and for a
 * sharper reason. Every field in the map except `gateway_alive` is derived from
 * a CIDR string: the VLAN id is the third octet, the gateway is the first usable
 * address by convention. The engine ships `vlan_id_basis` and `gateway_basis`
 * alongside them so a consumer cannot render a guess as a measurement, and
 * nothing here is routed through the risk rule set, because a findings count is
 * a number management acts on and an inferred topology has no business inflating
 * it.
 */
export function segmentationOf(report: IntelReport): Record<string, any> | null {
  const raw = (report.rawData as any)?.segmentation;
  return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : null;
}

/**
 * TLS inspection result carried by an intrusion archive.
 *
 * One per archive, like the SMB result and for the same reason: the drawer holds
 * the most recent scan, so an archive written after inspecting several hosts
 * carries only the last. The payload names its own target and its own port, so a
 * result is never attributed to whichever host was selected at archive time, and
 * never to the wrong port on the right host.
 */
export function tlsInspectionOf(report: IntelReport): Record<string, any> | null {
  const raw = (report.rawData as any)?.tlsInspection;
  return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : null;
}

/** Every TLS inspection in the archive; see `smbEnumsOf`. */
export function tlsInspectionsOf(report: IntelReport): Record<string, any>[] {
  return listOf(report, 'tlsInspections', tlsInspectionOf(report));
}

/**
 * Directory-enumeration result carried by an intrusion archive.
 *
 * The host comes from each hit's own URL rather than from the archive, for the
 * same reason as above.
 *
 * `complete` is `null` when the archive does not record it, which is not the
 * same as `false`. Only an exhausted wordlist licenses a statement about the
 * paths that did *not* respond, so the three states stay distinct all the way
 * to the page.
 */
export function dirbusterOf(report: IntelReport): { hits: any[]; complete: boolean | null } {
  const raw = (report.rawData as any)?.dirbuster;
  if (!raw) return { hits: [], complete: null };
  const hits = Array.isArray(raw?.hits) ? raw.hits : [];
  return { hits, complete: typeof raw?.complete === 'boolean' ? raw.complete : null };
}

/**
 * Traceroute path carried by an intrusion archive.
 *
 * Deliberately *not* turned into findings. "NAT boundary detected at hop 4" and
 * "possible firewall between hop 6 and the target" describe the shape of the
 * path, not a weakness in it; running them through the rule set would pad the
 * findings table — and therefore the headline count a manager reads — with rows
 * that are not vulnerabilities. It gets its own context section instead.
 */
export function traceroutePathOf(report: IntelReport): { target?: string; hops?: any[]; analysis?: any[] } | null {
  const raw = (report.rawData as any)?.traceroutePath;
  return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : null;
}

/** Every traced path in the archive; see `smbEnumsOf`. */
export function traceroutePathsOf(report: IntelReport): { target?: string; hops?: any[]; analysis?: any[] }[] {
  return listOf(report, 'traceroutePaths', traceroutePathOf(report));
}

/** Findings for one archive, from the single rule set. Pure; no database. */
export function assessReport(report: IntelReport): Finding[] {
  const simulated = !!report.simulated;
  if (report.type === 'INTRUSION') {
    const hostFindings = hostsOf(report).flatMap(h => assessHost(toHostInput(h, simulated)));
    // Deep-inspection results are assessed by the same rule set as everything
    // else, so an unauthenticated Redis reaches the document through the same
    // path — and with the same severity scale — as an exposed port.
    const serviceFindings = serviceObservationsOf(report).flatMap((entry: any) =>
      assessServiceObservations(
        String(entry?.target ?? ''),
        Array.isArray(entry?.findings) ? entry.findings : [],
        { simulated }
      )
    );

    // SMB enumeration. Only `true`/`false` answers become findings — the engine
    // sends `null` for a check that could not complete, and a missing answer
    // must never read as "signing is required".
    const smbFindings = smbEnumsOf(report).flatMap(smb =>
      assessServiceObservations(String(smb.target ?? ''), smbObservations(smb), { simulated }));

    // Directory enumeration, grouped by the host each hit's URL names.
    const hitsByHost = new Map<string, any[]>();
    for (const hit of dirbusterOf(report).hits) {
      const host = hostOfUrl(hit?.url);
      if (!host) continue;
      const bucket = hitsByHost.get(host);
      if (bucket) bucket.push(hit);
      else hitsByHost.set(host, [hit]);
    }
    const dirbusterFindings = [...hitsByHost.entries()].flatMap(([host, hits]) =>
      assessServiceObservations(host, dirbusterObservations(hits), { simulated })
    );

    // TLS inspection. Same rule as SMB above: only a `true` answer becomes a
    // finding. `expired`, `self_signed` and `hsts.enabled` are all null when the
    // check could not establish an answer, and a null that read as "valid" would
    // certify a certificate nobody managed to parse.
    const tlsFindings = tlsInspectionsOf(report).flatMap(tls =>
      assessServiceObservations(String(tls.target ?? ''), tlsObservations(tls), { simulated }));

    // The measured parts of the segmentation check: rogue DHCP, and the flat
    // network inference at LOW/SUSPECTED. The rest stays context.
    const segFindings = assessSegmentation(
      String((report.rawData as any)?.subnet ?? report.targetName ?? ''), segmentationOf(report), { simulated });

    // The DEEP sweep's TLS check and an on-demand inspection of the same port
    // produce the same fingerprints; one finding each.
    return dedupeFindings([...hostFindings, ...serviceFindings, ...smbFindings, ...dirbusterFindings, ...tlsFindings, ...segFindings]);
  }
  return apsOf(report).flatMap(ap => assessAccessPoint(toApInput(ap, simulated)));
}

/** Hand a generated file to the browser's download handler. Throws on failure. */
export function downloadBlob(blob: Blob, fileName: string): void {
  const objectUrl = URL.createObjectURL(blob);
  try {
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = fileName;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  } catch (err) {
    URL.revokeObjectURL(objectUrl);
    throw err;
  }
  setTimeout(() => URL.revokeObjectURL(objectUrl), 60000);
}

/*
  The engine's `methodology` payload moved to `src/lib/engineMethodology.ts`,
  so the CRITERIA panel on the live map can ask for the rogue-AP weights
  without importing this file. Re-exported so no call site changed.
*/
export { fetchEngineMethodology, type EngineMethodology } from '../engineMethodology';

