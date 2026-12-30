/**
 * The KML document a GIS analyst or Google Earth opens.
 *
 * What it is built to look like, and why.
 *
 * The first version was one flat list: every access point a placemark, every
 * label drawn on the map at once, and an ambiguous position drawn as two pins
 * named "[CANDIDATE A OF 2]" and "[CANDIDATE B OF 2 - MIRROR]". A 510-AP survey
 * opened as 658 entries with no folders and a wall of overlapping labels, and the
 * owner could not read it. So the document is organised the way the report is:
 *
 *   Survey route                    the track, broken where the GPS dropped out
 *   CRITICAL / HIGH / MEDIUM / LOW  placed access points, by severity, then issue
 *   No finding                      off by default: most of a survey, and quiet
 *   Heard, not placed               one dashed ring per spot, as on the app's maps
 *   Second possible positions       off by default: the mirror candidates
 *   Position uncertainty (95%)      off by default: one ring per placed access point
 *
 * "Heard, not placed" matters most. In the survey that prompted this, 386 of
 * 510 access points could not be placed, and each was drawn as its own mark at
 * the spot it was heard from: a pile of marks along the road, each implying a
 * radio there.
 *
 * An access point with no position at all (it moved with the receiver, was
 * heard too far apart, or was heard with no GPS fix) is drawn nowhere, but it
 * is counted: the summary's headline counts every access point in the survey,
 * as the PDF and the CSV do, and one line says how many were left off the map,
 * why, and how many of them are CRITICAL or HIGH. The headline used to count
 * only what was drawn, so a 60-network survey opened as "55 access points" and
 * two CRITICAL open networks went unmentioned.
 *
 * Marks use the app's own vocabulary (`apMarks.ts`): colour is the worst
 * finding's severity, shape is its kind, and a hollow mark is the second
 * candidate of a mirror-ambiguous position, joined to the first by a line.
 * Labels are hidden until the pointer is on a mark. The list beside the map
 * shows one line per access point, and a click opens one card.
 *
 * What did not change: every value is escaped (an SSID is text chosen by whoever
 * owns the access point and must never be able to close a tag), and nothing the
 * survey could not determine is drawn as if it had. An ambiguous position still
 * carries both candidates; the second is in a folder that is off when the file
 * opens, and the first says in its own line and card that it is one of two. A
 * position heard at two groups of places (code G) is drawn where it was placed,
 * in its severity's folder, and says in its line, its card and the summary that
 * it may be neither of two radios.
 */
import { PROVENANCE_LABEL, provenanceOf, xmlEscape } from '../archive';
import { escapeHtml } from '../../html';
import { apMirror, formatCoord, formatErrorRadius, formatMetres, isHeardApart, isHeardAtTwoGroups, isHeardFromTwoPlaces, isMirrorAmbiguous, isMovingWithRig, isUnresolved, locationMethodLabel, locationNotesOf, formatLocationConfidence, TWO_GROUPS_CAVEAT, TWO_GROUPS_NOTE } from '../../position';
import { wpsLabel } from '../../apRisk';
import { SEVERITY_ORDER, type Finding, type Severity } from '../../riskEngine';
import { AP_SHAPES, isHighRiskSeverity, markHex, type ApShape } from '../../apMarks';
import { finiteNumber } from '../../numbers';
import { issueOf } from '../findingGroups';
import { groupUnresolved, type UnresolvedGroup } from '../../map/unresolvedGroups';
import { apExportRows, exportTime, positionedRows, type ApExportRow } from './apRows';
import { byName, filingOf, issueGroups, LEVEL_LABEL, LEVELS } from './apFolders';
import { toIsoUtc } from '../../time';
import type { SurveyTrack } from '../surveyTracks';
import type { Report as IntelReport } from '../../../stores/reportStore';

/**
 * The icons the archive carries, by shape: filled for a position, hollow for
 * the second candidate of an ambiguous one.
 *
 * Written out as literals because `npm run check:kmz` reads this file for every
 * `icons/...png` it names and checks that the exporter packs each one and that
 * it exists on disk. A viewer that cannot resolve an icon draws its default pin
 * and says nothing. The artwork is drawn by `scripts/make-kml-icons.py`, white,
 * because KML's `<color>` multiplies: a white source takes the colour exactly.
 */
export const KML_ICONS: Record<ApShape, { filled: string; hollow: string }> = {
  circle: { filled: 'icons/mark-circle.png', hollow: 'icons/mark-circle-hollow.png' },
  triangle: { filled: 'icons/mark-triangle.png', hollow: 'icons/mark-triangle-hollow.png' },
  square: { filled: 'icons/mark-square.png', hollow: 'icons/mark-square-hollow.png' },
  diamond: { filled: 'icons/mark-diamond.png', hollow: 'icons/mark-diamond-hollow.png' },
};

/** Access points heard from one spot and placed nowhere: a dashed ring, as on the app's maps. */
export const KML_GROUP_ICON = 'icons/mark-group.png';

/**
 * Mark size by level: the worst are the largest, so a dense block reads as its
 * worst marks first. Raised by a third under the pointer.
 */
const ICON_SCALE: Record<Severity, number> = { CRITICAL: 1.0, HIGH: 0.9, MEDIUM: 0.8, LOW: 0.7, INFO: 0.6 };

/** The route, in the live map's colour (`surveyLayers.ts`). */
const ROUTE_HEX = '#38bdf8';

/** KML colours are aabbggrr. */
function kmlColour(hex: string, alpha = 0xff): string {
  const h = hex.replace('#', '');
  const a = alpha.toString(16).padStart(2, '0');
  return `${a}${h.slice(4, 6)}${h.slice(2, 4)}${h.slice(0, 2)}`.toLowerCase();
}

/** Text that reads on a band of this level's colour. */
function inkOn(level: Severity): string {
  return level === 'CRITICAL' || level === 'HIGH' ? '#ffffff' : '#111827';
}

/** A coordinate as KML writes it: longitude first. */
function coord(lon: number, lat: number): string {
  return `${lon.toFixed(6)},${lat.toFixed(6)},0`;
}

/** One access point, resolved once for every folder it appears in. */
interface Item {
  row: ApExportRow;
  name: string;
  level: Severity;
  shape: ApShape;
  issue: string;
  /** The finding the access point is filed under (`headlineOf`); null when none was raised. */
  headline: Finding | null;
  colour: string;
  lat: number;
  lon: number;
  mirror: { lat: number; lon: number; distanceM: number | null } | null;
  ambiguous: boolean;
  /** Placed, but heard at two groups of places that may be two radios (`isHeardAtTwoGroups`). */
  twoGroups: boolean;
  unresolved: boolean;
  radius: number | null;
}

/** Filed by `filingOf`, the rule the CSV's order and its SEVERITY and ISSUE columns follow. */
function itemOf(row: ApExportRow): Item {
  const { ap, fix } = row;
  const { name, level, shape, issue, headline } = filingOf(row);
  const unresolved = isUnresolved(ap);
  return {
    row,
    name,
    level,
    shape,
    issue,
    headline,
    colour: markHex(level),
    lat: fix!.lat,
    lon: fix!.lon,
    mirror: unresolved ? null : apMirror(ap),
    ambiguous: !unresolved && isMirrorAmbiguous(ap),
    twoGroups: isHeardAtTwoGroups(ap),
    unresolved,
    radius: finiteNumber(ap.location_error_m),
  };
}

/** The one line the list beside the map shows under a placemark's name. */
function snippetOf(it: Item): string {
  // Short enough for the Places panel: what is wrong and how well it is placed.
  // The channel, the vendor and the rest are in the card.
  const parts = [it.level === 'INFO' ? `No finding · ${it.row.ap.encryption || 'security unknown'}` : `${it.level} · ${it.issue}`];
  if (it.unresolved) parts.push('position not derived');
  else {
    if (it.radius !== null) parts.push(formatErrorRadius(it.radius));
    if (it.twoGroups) parts.push('heard at two groups of places');
    if (it.ambiguous) parts.push('1 of 2 possible positions');
  }
  return parts.join(' · ');
}

// ── Cards ────────────────────────────────────────────────────────────────────
//
// The description of a placemark is HTML, shown in the balloon a click opens.
// Every value is escaped for HTML first, so a value cannot close the CDATA
// section the card is carried in: "]]>" in an SSID is written "]]&gt;".
//
// A card is read in the order someone clicking a mark asks: what is wrong, what
// to do about it, where it is and how sure that is. So the band names the
// finding, the network's facts are one row of chips instead of a table, the fix
// is the one boxed thing on the card, and position and provenance come last in
// small type. The first version was a table of eight rows, then the findings with
// their fix in grey, then the position in a paragraph, a table and a second
// paragraph saying the same; the owner found it hard to read.
//
// Google Earth renders a balloon without a doctype, in quirks mode: a table does
// not inherit the font of what it sits in, so every table states it.

const FONT = 'font-family:Segoe UI,Tahoma,Arial,sans-serif;font-size:13px;line-height:1.4;color:#0f172a';
const MUTED = 'color:#64748b';
const SMALL = `font-size:11px;${MUTED}`;
const LABEL = 'font-size:11px;font-weight:bold;letter-spacing:0.4px;color:#475569';
const MONO = 'font-family:Consolas,Menlo,monospace;font-size:12px';
const GOOD = '#16a34a';

/** A colour mixed toward white: `amount` 1 is the colour, 0 is white. */
function tint(hex: string, amount: number): string {
  const h = hex.replace('#', '');
  return '#' + [0, 2, 4].map(i => {
    const c = parseInt(h.slice(i, i + 2), 16);
    return Math.round(255 - (255 - c) * amount).toString(16).padStart(2, '0');
  }).join('');
}

/** A colour darkened, for text on its own tint. */
function shade(hex: string, amount = 0.6): string {
  const h = hex.replace('#', '');
  return '#' + [0, 2, 4].map(i => Math.round(parseInt(h.slice(i, i + 2), 16) * amount).toString(16).padStart(2, '0')).join('');
}

/** A short fact in a rounded tag; coloured when it is good or bad, grey when it is neither. */
function chip(text: string, hex: string | null = null): string {
  const look = hex ? `background:${tint(hex, 0.16)};color:${shade(hex)}` : 'background:#f1f5f9;color:#334155';
  return `<span style="display:inline-block;padding:1px 8px;margin:0 4px 4px 0;border-radius:10px;font-size:12px;${look}">${escapeHtml(text)}</span>`;
}

/** The coloured band at the top of a card: what it is about on the left, a qualifier on the right. */
function band(level: Severity, colour: string, text: string, right = ''): string {
  return `<table cellspacing="0" cellpadding="0" style="${FONT};width:100%;background:${colour};color:${inkOn(level)}"><tr>`
    + `<td style="padding:7px 10px;font-size:12px;font-weight:bold;letter-spacing:0.3px">${escapeHtml(text)}</td>`
    + (right ? `<td style="padding:7px 10px;font-size:11px;text-align:right;white-space:nowrap">${escapeHtml(right)}</td>` : '')
    + '</tr></table>';
}

function heading(name: string, sub: string): string {
  return `<div style="font-size:18px;font-weight:bold;margin-top:10px;word-wrap:break-word">${escapeHtml(name)}</div>`
    + `<div style="${MONO};${MUTED}">${escapeHtml(sub)}</div>`;
}

/** "2.4G" as "2.4 GHz"; anything else as written. */
function bandLabel(value: unknown): string {
  const s = String(value ?? '').trim();
  const m = /^(\d+(?:\.\d+)?)\s*G(?:Hz)?$/i.exec(s);
  return m ? `${m[1]} GHz` : s;
}

/**
 * The network's facts as chips. Security is coloured by the worst finding about
 * it, or green when it raised none; WPS is coloured when it is on and unlocked.
 * A rogue verdict that is not clear is a red chip here, not a footnote.
 */
function chipsOf(it: Item): string {
  const { ap, findings, verdict } = it.row;
  const out: string[] = [];
  const enc = String(ap.encryption ?? '').trim();
  const encFinding = [...findings].filter(f => f.category === 'encryption')
    .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity])[0];
  out.push(chip(enc || 'security unknown', encFinding ? markHex(encFinding.severity) : enc ? GOOD : null));
  const wps = wpsLabel(ap);
  if (wps === 'ENABLED (unlocked)') {
    const f = findings.find(x => x.category === 'wps');
    out.push(chip('WPS on, unlocked', markHex(f?.severity ?? 'MEDIUM')));
  } else if (wps === 'ENABLED (rate-limited)') out.push(chip('WPS on, rate-limited'));
  else if (wps === 'not measured') out.push(chip('WPS not measured'));
  const channel = ap.channel ?? null;
  if (channel !== null || ap.band) out.push(chip([channel !== null ? `ch ${channel}` : '', bandLabel(ap.band)].filter(Boolean).join(' · ')));
  if (ap.rssi !== null && ap.rssi !== undefined) out.push(chip(`${ap.rssi} dBm`));
  if (verdict !== 'CLEAR' && verdict !== 'NOT SCORED') out.push(chip(`Rogue: ${verdict}`, markHex('CRITICAL')));
  return `<div style="margin:8px 0 2px">${out.join('')}</div>`;
}

/** The fix for the finding the mark stands for, boxed in its colour, then any other findings. */
function actionOf(it: Item): string {
  const { findings } = it.row;
  if (!it.headline) {
    return `<div style="margin:6px 0">No finding above the reporting threshold. <span style="${MUTED}">That is not a clearance.</span></div>`;
  }
  const fix = it.headline.remediation
    ? `<div style="margin:8px 0;padding:8px 10px;background:${tint(it.colour, 0.1)};border-left:4px solid ${it.colour}">`
      + `<div style="${LABEL};color:${shade(it.colour, 0.55)}">WHAT TO DO</div>${escapeHtml(it.headline.remediation)}</div>`
    : '';
  const others = [...findings].filter(f => f !== it.headline)
    .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || b.risk_score - a.risk_score);
  const also = others.length
    ? `<div style="${LABEL};margin-top:10px">ALSO FOUND</div>`
      + others.map(f => `<div style="margin-top:3px"><b style="color:${markHex(f.severity)}">${escapeHtml(f.severity)}</b> ${escapeHtml(issueOf(f.title))}`
        + ` <span style="${SMALL}">${escapeHtml(f.confidence)}</span>`
        + (f.remediation ? `<div style="${SMALL}">${escapeHtml(f.remediation)}</div>` : '') + '</div>').join('')
    : '';
  return fix + also;
}

/** "Heard 18:22:17 – 18:22:25 UTC, 2026-12-12", or the stamps as written when they are not times. */
function heardOf(ap: any): string {
  const first = exportTime(ap.first_seen);
  const last = exportTime(ap.last_seen);
  const iso = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)Z$/;
  const a = first ? iso.exec(first) : null;
  const b = last ? iso.exec(last) : null;
  if (!first && !last) return '';
  if (a && b && a[1] === b[1]) return `Heard ${a[2]} – ${b[2]} UTC, ${a[1]}`;
  return `First heard ${first ?? 'n/r'} · last heard ${last ?? 'n/r'}`;
}

function pill(text: string, hex: string): string {
  return `<span style="display:inline-block;padding:0 7px;border-radius:10px;font-size:11px;font-weight:bold;letter-spacing:0;background:${tint(hex, 0.18)};color:${shade(hex, 0.55)}">${escapeHtml(text)}</span>`;
}

const AMBER = '#d97706';

/** Position in three lines: a status and the radius, one sentence if it needs one, then the figures. */
function positionOf(it: Item): string {
  const { ap } = it.row;
  const radius = it.radius !== null ? formatErrorRadius(it.radius) : '';
  const own = locationNotesOf(ap);
  let status = '';
  let say = '';
  if (it.unresolved) {
    status = pill('NO POSITION DERIVED', '#64748b');
    say = isHeardFromTwoPlaces(ap)
      ? 'It was heard from only two places, too few to place it. This mark is the middle of the two, not where it is.'
      : 'The receiver did not move far enough past it to place it. This mark is where it was heard from, not where it is.';
  } else {
    const pills: string[] = [];
    const says: string[] = [];
    // The estimator's note says it with its figures; the caveat stands in for a record without it.
    if (it.twoGroups) {
      pills.push(pill('TWO GROUPS', AMBER));
      says.push(own.find(n => TWO_GROUPS_NOTE.test(n)) ?? TWO_GROUPS_CAVEAT);
    }
    if (it.ambiguous) {
      pills.push(pill('1 of 2 possible', AMBER));
      says.push(it.mirror
        ? `The route here was a straight line, so the radio may be on the other side of it: ${formatCoord(it.mirror.lat, it.mirror.lon)}`
          + `${it.mirror.distanceM !== null ? `, about ${formatMetres(it.mirror.distanceM)} away` : ''}, the hollow mark in "Second possible positions". `
          + 'Neither is the better one; one more pass with a turn settles it.'
        : 'The route here was a straight line, so the radio may be on the other side of it, and that position was not recorded. '
          + 'One more pass with a turn settles it.');
    }
    status = pills.join(' ');
    say = says.join(' ');
  }
  const spread = finiteNumber(ap.location_mode_error_m);
  const figures = [
    formatCoord(it.lat, it.lon),
    ...(ap.location_method ? [locationMethodLabel(ap.location_method)] : []),
    ...(spread !== null ? [`spread ${formatMetres(spread)}`] : []),
    ...(finiteNumber(ap.location_confidence) !== null ? [`confidence ${formatLocationConfidence(ap.location_confidence)} (from the radius)`] : []),
  ];
  // The estimator's own notes, less the ones about the mirror and the two groups: the sentences above say them.
  const notes = own.filter(n => !(it.ambiguous && /mirror/i.test(n)) && !(it.twoGroups && TWO_GROUPS_NOTE.test(n)));
  return `<div style="${LABEL};margin-top:10px">POSITION &nbsp;${status}${radius ? ` &nbsp;<span style="font-weight:normal;color:#0f172a">${escapeHtml(radius)}</span>` : ''}</div>`
    + (say ? `<div style="margin-top:2px">${escapeHtml(say)}</div>` : '')
    + `<div style="${SMALL};margin-top:3px">${figures.map(escapeHtml).join(' &nbsp;·&nbsp; ')}</div>`
    + (notes.length ? `<div style="${SMALL};margin-top:3px">${notes.map(escapeHtml).join('<br>')}</div>` : '');
}

function footer(lines: string[]): string {
  return `<div style="${SMALL};margin-top:10px;padding-top:6px;border-top:1px solid #e2e8f0">${lines.map(escapeHtml).join('<br>')}</div>`;
}

function cardOf(it: Item, source: string): string {
  const { ap, verdict } = it.row;
  const rogue = verdict === 'CLEAR' ? 'Rogue check: clear' : verdict === 'NOT SCORED' ? 'Rogue check: not scored' : `Rogue check: ${verdict}`;
  return [
    `<div style="${FONT};width:380px">`,
    it.headline
      ? band(it.level, it.colour, `${it.level} · ${it.issue}`, it.headline.confidence)
      : band(it.level, it.colour, 'NO FINDING RAISED'),
    heading(it.name, [ap.bssid || 'BSSID unknown', ap.vendor || 'vendor unknown'].join(' · ')),
    chipsOf(it),
    actionOf(it),
    positionOf(it),
    footer([
      [heardOf(ap), rogue].filter(Boolean).join(' · '),
      `Estimate from signal strength, not a surveyed location · ${source}`,
    ]),
    '</div>',
  ].join('');
}

function mirrorCardOf(it: Item): string {
  const m = it.mirror!;
  const { ap } = it.row;
  return [
    `<div style="${FONT};width:360px">`,
    band(it.level, it.colour, 'SECOND POSSIBLE POSITION'),
    heading(it.name, ap.bssid || 'BSSID unknown'),
    `<div style="${LABEL};margin-top:10px">POSITION &nbsp;${pill('2 of 2 possible', AMBER)}`
      + `${it.radius !== null ? ` &nbsp;<span style="font-weight:normal;color:#0f172a">${escapeHtml(formatErrorRadius(it.radius))}</span>` : ''}</div>`,
    `<div style="margin-top:2px">${escapeHtml(`The same access point as the filled mark at ${formatCoord(it.lat, it.lon)}`
      + `${m.distanceM !== null ? `, about ${formatMetres(m.distanceM)} away` : ''}. `
      + 'The route here was a straight line, so both fit the measurements equally well; this one is not less likely. '
      + 'One more pass with a turn settles it.')}</div>`,
    `<div style="${SMALL};margin-top:3px">${escapeHtml(formatCoord(m.lat, m.lon))} &nbsp;·&nbsp; ${escapeHtml(locationMethodLabel(ap.location_method))}</div>`,
    '</div>',
  ].join('');
}

// ── Geometry ─────────────────────────────────────────────────────────────────

/** A circle of `radiusM` metres as a closed ring, on a local flat-earth approximation. */
function ring(lat: number, lon: number, radiusM: number, steps = 40): string {
  const dLat = radiusM / 111_320;
  const dLon = radiusM / (111_320 * Math.max(Math.cos(lat * Math.PI / 180), 0.01));
  const pts: string[] = [];
  for (let i = 0; i <= steps; i++) {
    const a = (i % steps) / steps * 2 * Math.PI;
    pts.push(coord(lon + dLon * Math.sin(a), lat + dLat * Math.cos(a)));
  }
  return pts.join(' ');
}

/** A camera straight down over everything drawn, far enough out to see it all. */
function lookAt(points: [number, number][]): string {
  let [minLon, minLat, maxLon, maxLat] = [Infinity, Infinity, -Infinity, -Infinity];
  for (const [lon, lat] of points) {
    minLon = Math.min(minLon, lon); maxLon = Math.max(maxLon, lon);
    minLat = Math.min(minLat, lat); maxLat = Math.max(maxLat, lat);
  }
  const lat = (minLat + maxLat) / 2;
  const lon = (minLon + maxLon) / 2;
  const spanM = Math.max((maxLat - minLat) * 111_320, (maxLon - minLon) * 111_320 * Math.cos(lat * Math.PI / 180));
  // Google Earth's view is about 1.15 x the range wide when looking straight
  // down; a margin around the survey keeps the outer marks off the edge.
  const range = Math.max(Math.round(spanM * 1.4), 400);
  return `  <LookAt><longitude>${lon.toFixed(6)}</longitude><latitude>${lat.toFixed(6)}</latitude><altitude>0</altitude>`
    + `<heading>0</heading><tilt>0</tilt><range>${range}</range><altitudeMode>relativeToGround</altitudeMode></LookAt>`;
}

// ── Styles ───────────────────────────────────────────────────────────────────

/** The id of a mark's style map. */
const markStyleId = (level: Severity, shape: ApShape, hollow: boolean) => `m-${level}-${shape}${hollow ? '-b' : ''}`;

/**
 * A mark's style pair: no label normally, the label and a larger mark under the
 * pointer. The balloon shows the card alone, without Google Earth's
 * "Directions: To here - From here" links, which mean nothing for a radio.
 */
function markStyle(level: Severity, shape: ApShape, hollow: boolean): string {
  const id = markStyleId(level, shape, hollow);
  const colour = kmlColour(markHex(level));
  const href = hollow ? KML_ICONS[shape].hollow : KML_ICONS[shape].filled;
  const style = (suffix: string, scale: number, label: number) =>
    `  <Style id="${id}-${suffix}">`
    + `<IconStyle><color>${colour}</color><scale>${scale.toFixed(2)}</scale><Icon><href>${href}</href></Icon></IconStyle>`
    + `<LabelStyle><scale>${label}</scale></LabelStyle>`
    // The line joining the two candidates, for the hollow one.
    + `<LineStyle><color>${kmlColour(markHex(level), 0xcc)}</color><width>1.5</width></LineStyle>`
    + '<BalloonStyle><text>$[description]</text></BalloonStyle>'
    + '</Style>';
  return [
    style('n', ICON_SCALE[level], 0),
    style('h', ICON_SCALE[level] * 1.35, 1),
    `  <StyleMap id="${id}"><Pair><key>normal</key><styleUrl>#${id}-n</styleUrl></Pair>`
      + `<Pair><key>highlight</key><styleUrl>#${id}-h</styleUrl></Pair></StyleMap>`,
  ].join('\n');
}

function ringStyle(level: Severity): string {
  return `  <Style id="ring-${level}"><LineStyle><color>${kmlColour(markHex(level), 0xdd)}</color><width>1.5</width></LineStyle>`
    + `<PolyStyle><color>${kmlColour(markHex(level), 0x26)}</color></PolyStyle>`
    + '<BalloonStyle><text>$[description]</text></BalloonStyle></Style>';
}

// ── Document ─────────────────────────────────────────────────────────────────

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function folder(name: string, body: string[], { open = false, visible = true, snippet }: { open?: boolean; visible?: boolean; snippet?: string } = {}): string {
  return [
    '<Folder>',
    `<name>${xmlEscape(name)}</name>`,
    `<open>${open ? 1 : 0}</open>`,
    visible ? '' : '<visibility>0</visibility>',
    snippet !== undefined ? `<Snippet maxLines="1">${xmlEscape(snippet)}</Snippet>` : '<Snippet maxLines="0"></Snippet>',
    ...body,
    '</Folder>',
  ].filter(Boolean).join('\n');
}

function placemarkOf(it: Item, source: string): string {
  return [
    '<Placemark>',
    `<name>${xmlEscape(it.name)}</name>`,
    `<Snippet maxLines="1">${xmlEscape(snippetOf(it))}</Snippet>`,
    `<description><![CDATA[${cardOf(it, source)}]]></description>`,
    `<styleUrl>#${markStyleId(it.level, it.shape, false)}</styleUrl>`,
    // clampToGround is stated rather than left to the reader's viewer. These are
    // 2-D estimates from signal strength: a viewer that read the trailing 0 as an
    // absolute altitude would sink every mark to sea level.
    `<Point><altitudeMode>clampToGround</altitudeMode><coordinates>${coord(it.lon, it.lat)}</coordinates></Point>`,
    '</Placemark>',
  ].join('\n');
}

/**
 * The second candidate: a hollow mark and the line to the first, as one
 * placemark, so the list carries one entry per pair rather than two.
 */
function mirrorPlacemarkOf(it: Item): string {
  const m = it.mirror!;
  return [
    '<Placemark>',
    `<name>${xmlEscape(it.name)}</name>`,
    `<Snippet maxLines="1">${xmlEscape(`Second possible position · ${formatMetres(m.distanceM)} from the first`)}</Snippet>`,
    `<description><![CDATA[${mirrorCardOf(it)}]]></description>`,
    `<styleUrl>#${markStyleId(it.level, it.shape, true)}</styleUrl>`,
    '<MultiGeometry>',
    `<Point><altitudeMode>clampToGround</altitudeMode><coordinates>${coord(m.lon, m.lat)}</coordinates></Point>`,
    `<LineString><tessellate>1</tessellate><altitudeMode>clampToGround</altitudeMode><coordinates>${coord(it.lon, it.lat)} ${coord(m.lon, m.lat)}</coordinates></LineString>`,
    '</MultiGeometry>',
    '</Placemark>',
  ].join('\n');
}

function ringPlacemarkOf(it: Item): string {
  return [
    '<Placemark>',
    `<name>${xmlEscape(it.name)}</name>`,
    '<Snippet maxLines="0"></Snippet>',
    `<description><![CDATA[<div style="${FONT};width:300px"><b>${escapeHtml(it.name)}</b> &nbsp;${escapeHtml(formatErrorRadius(it.radius))}`
      + `<div style="${SMALL}">The radius containing roughly 95% of the position estimate.</div></div>]]></description>`,
    `<styleUrl>#ring-${it.level}</styleUrl>`,
    `<Polygon><tessellate>1</tessellate><altitudeMode>clampToGround</altitudeMode><outerBoundaryIs><LinearRing><coordinates>${ring(it.lat, it.lon, it.radius!)}</coordinates></LinearRing></outerBoundaryIs></Polygon>`,
    '</Placemark>',
  ].join('\n');
}

function routeFolder(tracks: SurveyTrack[]): { xml: string; points: [number, number][] } | null {
  const segments = tracks.flatMap(t => t.segments).filter(s => s.length >= 2);
  if (segments.length === 0) return null;
  const gaps = tracks.reduce((n, t) => n + t.gaps, 0);
  const untimed = tracks.some(t => !t.timed && t.segments.length > 0);
  const note = gaps > 0
    ? `Broken in ${plural(gaps, 'place')} where the GPS dropped out; nothing was recorded across a break.`
    : untimed
      ? 'Drawn whole: this archive has no fix times, so a GPS dropout in it cannot be found.'
      : 'No GPS dropout was found.';
  const xml = folder('Survey route', [
    '<Placemark>',
    '<name>Route driven</name>',
    `<Snippet maxLines="1">${xmlEscape(note)}</Snippet>`,
    `<description>${xmlEscape(`The receiver's GPS track during the survey. ${note}`)}</description>`,
    '<styleUrl>#route</styleUrl>',
    '<MultiGeometry>',
    ...segments.map(s => `<LineString><tessellate>1</tessellate><altitudeMode>clampToGround</altitudeMode><coordinates>${s.map(([lon, lat]) => coord(lon, lat)).join(' ')}</coordinates></LineString>`),
    '</MultiGeometry>',
    '</Placemark>',
  ], { snippet: note });
  return { xml, points: segments.flat() as [number, number][] };
}

// ── Heard, not placed ────────────────────────────────────────────────────────
//
// An access point the receiver never moved far enough past has no position;
// its coordinate is where the operator stood. Drawn one by one, a stationary
// stretch of survey became a pile of marks on the road, each implying a radio
// there. The app's maps group them by the spot they were heard from
// (`groupUnresolved`, a ~30 m grid) and say how many; so does this document.

function groupStyle(level: Severity): string {
  const id = `g-${level}`;
  const style = (suffix: string, scale: number, label: number) =>
    `  <Style id="${id}-${suffix}">`
    + `<IconStyle><color>${kmlColour(markHex(level))}</color><scale>${scale.toFixed(2)}</scale><Icon><href>${KML_GROUP_ICON}</href></Icon></IconStyle>`
    + `<LabelStyle><scale>${label}</scale></LabelStyle>`
    + '<BalloonStyle><text>$[description]</text></BalloonStyle>'
    + '</Style>';
  return [
    style('n', 1.1, 0),
    style('h', 1.4, 1),
    `  <StyleMap id="${id}"><Pair><key>normal</key><styleUrl>#${id}-n</styleUrl></Pair>`
      + `<Pair><key>highlight</key><styleUrl>#${id}-h</styleUrl></Pair></StyleMap>`,
  ].join('\n');
}

function groupCardOf(g: UnresolvedGroup, members: Item[]): string {
  const flagged = members.filter(m => m.level !== 'INFO').length;
  // Members by level, worst first, each level under its own coloured heading.
  const sections = LEVELS.map(level => ({ level, list: members.filter(m => m.level === level).sort((a, b) => a.name.localeCompare(b.name)) }))
    .filter(s => s.list.length > 0)
    .map(({ level, list }) => [
      `<div style="${LABEL};margin-top:10px;color:${level === 'INFO' ? '#475569' : shade(markHex(level), 0.8)}">`
        + `<span style="display:inline-block;width:8px;height:8px;border-radius:4px;background:${markHex(level)}"></span> `
        + `${escapeHtml(LEVEL_LABEL[level].toUpperCase())} · ${list.length}</div>`,
      `<table cellspacing="0" cellpadding="0" style="${FONT};width:100%">`,
      ...list.map(m => `<tr><td style="padding:2px 0;vertical-align:top">${escapeHtml(m.name)}`
        + `<div style="${SMALL}">${escapeHtml(m.level === 'INFO' ? (m.row.ap.encryption || 'security unknown') : m.issue)}</div></td>`
        + `<td style="padding:2px 0 2px 8px;vertical-align:top;text-align:right;${MONO};font-size:11px;${MUTED}">${escapeHtml(m.row.ap.bssid || '')}</td></tr>`),
      '</table>',
    ].join(''));
  return [
    `<div style="${FONT};width:400px">`,
    band(g.worst, markHex(g.worst), `${plural(g.n, 'ACCESS POINT', 'ACCESS POINTS')} HEARD HERE`, flagged ? `${flagged} with a finding` : 'none with a finding'),
    `<div style="${LABEL};margin-top:10px">POSITION &nbsp;${pill('NO POSITION DERIVED', '#64748b')}</div>`,
    '<div style="margin-top:2px">None of these could be placed: the receiver did not move far enough past them, '
      + 'or heard them from only two places. The ring marks where they were heard from, or the middle of the two places, '
      + 'not where any of them is. A pass by them places them.</div>',
    ...sections,
    '</div>',
  ].join('');
}

function groupPlacemarkOf(g: UnresolvedGroup, members: Item[]): string {
  const flagged = members.filter(m => m.level !== 'INFO').length;
  return [
    '<Placemark>',
    `<name>${xmlEscape(`${g.n} heard here`)}</name>`,
    `<Snippet maxLines="1">${xmlEscape(`${g.worst === 'INFO' ? 'No finding' : `Worst ${g.worst}`} · ${flagged} with a finding · position not derived`)}</Snippet>`,
    `<description><![CDATA[${groupCardOf(g, members)}]]></description>`,
    `<styleUrl>#g-${g.worst}</styleUrl>`,
    `<Point><altitudeMode>clampToGround</altitudeMode><coordinates>${coord(g.lon, g.lat)}</coordinates></Point>`,
    '</Placemark>',
  ].join('\n');
}

// ── Document ─────────────────────────────────────────────────────────────────

/** "a", "a and b", "a, b and c". */
function inWords(parts: string[]): string {
  return parts.length <= 1 ? (parts[0] ?? '') : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
}

/**
 * The line that accounts for the access points this document cannot draw.
 *
 * Drawing none of them is the rule: one that moved with the receiver carries
 * the receiver's own coordinate, one heard too far apart has no position that
 * fits, and one heard with no GPS fix has none at all. Saying nothing about them
 * was the defect. The headline counted the drawn ones only, so a 60-network
 * survey read "55 access points", and the two CRITICAL open networks among the
 * five left out were in the CSV and the PDF and nowhere here.
 */
function notDrawnLine(rows: readonly ApExportRow[]): string {
  const n = rows.length;
  const apart = rows.filter(r => isHeardApart(r.ap)).length;
  const moving = rows.filter(r => isMovingWithRig(r.ap)).length - apart;
  const noFix = n - apart - moving;
  const levels = rows.map(r => filingOf(r).level);
  const serious = levels.filter(isHighRiskSeverity).length;
  if (n === 1) {
    const why = moving ? 'it moved with the receiver' : apart ? 'it was heard too far apart' : 'it had no GPS fix';
    return `1 access point was recorded with no position, so it is not on the map: ${why}. `
      + `${serious ? `It is ${levels[0]}.` : 'It is not CRITICAL or HIGH.'} `
      + 'It is in the CSV, and the PDF lists it under FINDINGS if it has a finding at MEDIUM or above.';
  }
  const why = inWords([
    moving ? `${moving} moved with the receiver` : '',
    apart ? `${apart} ${apart === 1 ? 'was' : 'were'} heard too far apart` : '',
    noFix ? `${noFix} had no GPS fix` : '',
  ].filter(Boolean));
  return `${n} access points were recorded with no position, so they are not on the map: ${why}. `
    + `${serious === 0 ? 'None of them is' : `${serious} of them ${serious === 1 ? 'is' : 'are'}`} CRITICAL or HIGH. `
    + 'All of them are in the CSV, and the PDF lists under FINDINGS each one that has a finding at MEDIUM or above.';
}

function summaryOf(report: IntelReport, placed: Item[], unplaced: Item[], notDrawn: readonly ApExportRow[], spots: number, mirrors: number, hasRoute: boolean): string {
  const ambiguous = placed.filter(it => it.ambiguous).length;
  const twoGroups = placed.filter(it => it.twoGroups).length;
  const count = (list: Item[], l: Severity) => list.filter(it => it.level === l).length;
  const swatch = (hex: string) => `<span style="display:inline-block;width:10px;height:10px;border-radius:5px;background:${hex}"></span>`;
  const SECTION = `${LABEL};margin:12px 0 3px`;
  const warnings = [
    report.origin === 'IMPORTED' ? 'IMPORTED: this data came from a file and was not gathered by this tool; its provenance cannot be established from it.' : '',
    report.simulated ? 'SIMULATED: this data came from the hardware simulator and is not field-verified.' : '',
  ].filter(Boolean);
  // Every access point in the survey, as the PDF and the CSV count them, not
  // only the ones drawn; `notDrawnLine` accounts for the difference.
  const total = placed.length + unplaced.length + notDrawn.length;
  // Filed under a rogue verdict while drawn in another finding's shape (`headlineOf`).
  const filedAsRogue = placed.some(it => it.headline?.category === 'rogue_ap' && it.shape !== 'diamond');
  return [
    `<div style="${FONT};width:440px">`,
    `<div style="font-size:18px;font-weight:bold">${escapeHtml(report.targetName)}</div>`,
    `<div style="${MUTED}">Wireless survey · ${plural(total, 'access point')} · exported ${escapeHtml(toIsoUtc(new Date()))}</div>`,
    ...warnings.map(w => `<div style="background:#b91c1c;color:#fff;padding:5px 7px;margin-top:6px;font-weight:bold">${escapeHtml(w)}</div>`),
    `<div style="${SECTION}">WHAT IS ON THE MAP</div>`,
    `<table cellspacing="0" cellpadding="2" style="${FONT}">`,
    `<tr style="${MUTED}"><td></td><td></td><td style="text-align:right">Placed</td><td style="text-align:right">Heard, not placed</td><td></td></tr>`,
    ...LEVELS.map(l => `<tr><td>${swatch(markHex(l))}</td><td>${escapeHtml(LEVEL_LABEL[l])}</td>`
      + `<td style="text-align:right">${count(placed, l)}</td><td style="text-align:right">${count(unplaced, l)}</td>`
      + `<td style="${MUTED}">${l === 'INFO' ? 'placed ones off when the file opens' : ''}</td></tr>`),
    '</table>',
    notDrawn.length > 0 ? `<div style="margin-top:4px">${escapeHtml(notDrawnLine(notDrawn))}</div>` : '',
    `<div style="${SECTION}">HOW TO READ A MARK</div>`,
    '<div>Colour is the severity of the worst finding; grey means none was raised, which is not a clearance. Shape is the kind of that finding:</div>',
    `<table cellspacing="0" cellpadding="2" style="${FONT}">`,
    ...AP_SHAPES.map(s => `<tr><td style="font-size:14px">${s.glyph}</td><td>${escapeHtml(s.label)}</td><td style="${MUTED}">${escapeHtml(s.meaning)}</td></tr>`),
    `<tr><td style="font-size:14px">&#9676;</td><td>Heard here</td><td style="${MUTED}">a dashed ring: access points heard from this spot that could not be placed, coloured by the worst of them</td></tr>`,
    '</table>',
    filedAsRogue
      ? '<div style="margin-top:4px">An access point with a likely or confirmed rogue verdict is filed under the verdict even when another of its findings is worse: '
        + 'the first thing to find out is whose radio it is. Its mark keeps the colour and shape of the worst finding.</div>'
      : '',
    '<div style="margin-top:4px">Names appear when the pointer is on a mark. Click a mark for its card.</div>',
    `<div style="${SECTION}">POSITIONS</div>`,
    '<div>Every position is an estimate from received signal along the route, not a surveyed location. '
      + 'Each card states the radius containing roughly 95% of the estimate; the folder "Position uncertainty (95%)" draws them.</div>',
    unplaced.length > 0
      ? `<div style="margin-top:4px">${plural(unplaced.length, 'access point')} could not be placed: the receiver did not move far enough past them, or heard them from only two places. `
        + `They are grouped into ${plural(spots, 'dashed ring')} where they were heard, in "Heard, not placed". A re-drive past them places them.</div>`
      : '',
    ambiguous > 0
      ? `<div style="margin-top:4px">${plural(ambiguous, 'placed access point')} could be on either side of a straight stretch of route. `
        + `${mirrors > 0 ? `The other possible position of ${mirrors === ambiguous ? 'each' : `${mirrors} of them`} is a hollow mark in "Second possible positions", off when the file opens. ` : ''}`
        + 'Neither position is the better one; a re-drive with one turn settles it.</div>'
      : '',
    twoGroups > 0
      ? `<div style="margin-top:4px">${plural(twoGroups, 'placed access point')} ${twoGroups === 1 ? 'was' : 'were'} heard strongly at two groups of places whose readings each point to a transmitter of their own: `
        + 'two radios with one address, or one carried between the places, would explain them, so the mark and its radius may be neither radio\'s. '
        + 'Each card says where; look at both places.</div>'
      : '',
    hasRoute ? '' : '<div style="margin-top:4px">No route was recorded with this archive.</div>',
    footer([`Data source: ${PROVENANCE_LABEL[provenanceOf(report)].text}`, `Report ${report.id}`]),
    '<div style="color:#b91c1c;font-weight:bold;font-size:11px;margin-top:4px">CONFIDENTIAL / DO NOT DISTRIBUTE</div>',
    '</div>',
  ].join('');
}

/**
 * Returns the document text, or null when the archive has nothing to place.
 *
 * Null rather than an empty document: a KML with no placemarks opens as an empty
 * map, which reads as "nothing was there" rather than "nothing could be located".
 * The caller says which.
 *
 * `tracks` is the route, from `surveyTracksFor`; without it the document has no
 * route folder and its summary says so.
 */
export function buildKml(report: IntelReport, tracks: SurveyTrack[] = []): string | null {
  // Counted: every row. Drawn: the rows `positionedRows` keeps.
  const all = apExportRows(report);
  const rows = positionedRows(report, all);
  if (rows.length === 0) return null;
  const drawn = new Set(rows);
  const notDrawn = all.filter(r => !drawn.has(r));

  const source = PROVENANCE_LABEL[provenanceOf(report)].text;
  const items = rows.map(itemOf).sort((a, b) => byName({ name: a.name, bssid: a.row.ap.bssid }, { name: b.name, bssid: b.row.ap.bssid }));
  const placed = items.filter(it => !it.unresolved);
  const unplaced = items.filter(it => it.unresolved);
  const counts = Object.fromEntries(LEVELS.map(l => [l, placed.filter(it => it.level === l).length])) as Record<Severity, number>;
  const withMirror = placed.filter(it => it.mirror !== null);
  const withRing = placed.filter(it => it.radius !== null && it.radius > 0);
  const route = routeFolder(tracks);

  // The same grouping, by the same mark, as the app's maps.
  const byAp = new Map(unplaced.map(it => [it.row.ap, it]));
  const groups = groupUnresolved(unplaced.map(it => it.row.ap), ap => ({ severity: byAp.get(ap)!.level, shape: byAp.get(ap)!.shape }))
    .sort((a, b) => SEVERITY_ORDER[b.worst] - SEVERITY_ORDER[a.worst] || b.n - a.n);
  // A group lists its members by BSSID. Taken from a queue per BSSID, so two
  // records that share one are listed once each rather than one of them twice.
  const queue = new Map<unknown, Item[]>();
  for (const it of unplaced) queue.set(it.row.ap.bssid, [...(queue.get(it.row.ap.bssid) ?? []), it]);
  const membersOf = (g: UnresolvedGroup) => g.aps.map(m => queue.get(m.bssid)?.shift()).filter((x): x is Item => x !== undefined);

  // Only the styles something uses.
  const used = new Set<string>();
  for (const it of placed) used.add(`${it.level}|${it.shape}|0`);
  for (const it of withMirror) used.add(`${it.level}|${it.shape}|1`);
  const styles = [...used].map(k => {
    const [level, shape, hollow] = k.split('|');
    return markStyle(level as Severity, shape as ApShape, hollow === '1');
  });
  styles.push(...[...new Set(groups.map(g => g.worst))].map(groupStyle));
  styles.push(...LEVELS.filter(l => withRing.some(it => it.level === l)).map(ringStyle));
  styles.push(`  <Style id="route"><LineStyle><color>${kmlColour(ROUTE_HEX)}</color><width>3</width></LineStyle></Style>`);

  // One folder per level, then one per issue, the issue with the most access
  // points first (`issueGroups`, which orders the CSV's rows too).
  const levelFolders = LEVELS.filter(l => counts[l] > 0).map(level => {
    const here = placed.filter(it => it.level === level);
    const groups = level === 'INFO' ? [] : issueGroups(here, it => it.issue);
    const body = groups.length <= 1
      ? here.map(it => placemarkOf(it, source))
      : groups.map(({ issue, list }) => folder(`${issue} · ${list.length}`, list.map(it => placemarkOf(it, source))));
    const snippet = level === 'INFO'
      ? 'No finding raised; not a clearance. Off when the file opens.'
      : [...new Set(here.map(it => it.issue))].join(', ');
    return folder(`${LEVEL_LABEL[level]} · ${here.length}`, body, { visible: level !== 'INFO', snippet });
  });

  const groupFolder = groups.length
    ? folder(`Heard, not placed · ${unplaced.length}`, groups.map(g => groupPlacemarkOf(g, membersOf(g))), {
      snippet: `${plural(groups.length, 'spot')}. The receiver did not move far enough past them, or heard them from only two places, to place them.`,
    })
    : '';
  const mirrorFolder = withMirror.length
    ? folder(`Second possible positions · ${withMirror.length}`, withMirror.map(mirrorPlacemarkOf), {
      visible: false,
      snippet: 'The other side of a straight stretch of route. Hollow marks, joined to the first.',
    })
    : '';
  const ringFolder = withRing.length
    ? folder('Position uncertainty (95%)', LEVELS
      .map(level => ({ level, list: withRing.filter(it => it.level === level) }))
      .filter(g => g.list.length > 0)
      .map(g => folder(`${LEVEL_LABEL[g.level]} · ${g.list.length}`, g.list.map(ringPlacemarkOf), { visible: g.level !== 'INFO' })), {
      visible: false,
      snippet: 'One ring per placed access point: the radius containing roughly 95% of its estimate.',
    })
    : '';

  const framed: [number, number][] = [
    ...items.map(it => [it.lon, it.lat] as [number, number]),
    ...(route?.points ?? []),
  ];
  // Counts of placed and unplaced, not of findings: the folders count placed
  // access points only, and "45 critical" above "CRITICAL · 9" read as a
  // contradiction. The summary card has the findings by level, both ways. The
  // total is every access point in the survey, those with no position included,
  // as in the summary's headline.
  const docSnippet = [
    plural(all.length, 'access point'),
    ...(placed.length ? [`${placed.length} placed`] : []),
    ...(unplaced.length ? [`${unplaced.length} heard, not placed`] : []),
    ...(notDrawn.length ? [`${notDrawn.length} with no position`] : []),
  ].join(' · ');
  const title = `LOCKON EWAC ${report.targetName}${report.origin === 'IMPORTED' ? ' [IMPORTED]' : ''}${report.simulated ? ' [SIMULATED]' : ''}`;

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<kml xmlns="http://www.opengis.net/kml/2.2">',
    '<Document>',
    `  <name>${xmlEscape(title)}</name>`,
    '  <open>1</open>',
    `  <Snippet maxLines="1">${xmlEscape(docSnippet)}</Snippet>`,
    `  <description><![CDATA[${summaryOf(report, placed, unplaced, notDrawn, groups.length, withMirror.length, route !== null)}]]></description>`,
    lookAt(framed),
    ...styles,
    route?.xml ?? '',
    ...levelFolders,
    groupFolder,
    mirrorFolder,
    ringFolder,
    '</Document>',
    '</kml>',
    '',
  ].filter(s => s !== '').join('\n');
}
