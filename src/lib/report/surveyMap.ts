/**
 * LOCKON EWAC — the survey map, rendered for the report.
 *
 * Why an offscreen map rather than a screenshot of the one on the page.
 *
 * The preview map is wherever the operator last panned it, at whatever zoom, in
 * whatever view mode. Capturing that would make the figure in a delivered
 * document depend on how somebody was holding the UI a moment earlier — not
 * reproducible, not determined by the data, and a guaranteed false positive for
 * `pdfdiff` on every export. This builds its own map, fits it to the survey, and
 * throws it away.
 *
 * It is also deliberately a *simpler* view than the interactive one. No popups,
 * no 3D: a printed figure cannot be clicked.
 *
 * **What colour means here, and why it changed.** The first version spent hue on
 * positional certainty — amber for mirror-ambiguous, blue for resolved. On the
 * real survey that made the figure almost entirely amber, because 165 of 172
 * positions are ambiguous. A channel that is nearly constant carries nearly no
 * information, and it was spending the most legible channel on paper to carry
 * it, while severity — the thing a reader opens this figure to find — was not
 * shown at all. So hue is severity now, from `SEVERITY_RGB`, the same table the
 * tables and chips use.
 *
 * Certainty did not get dropped; it moved to fill, which suits it better. An
 * ambiguous position already draws two marks — the estimate and its mirror — so
 * the uncertainty is drawn as what it actually is: a filled mark with a hollow
 * twin, one radio with two candidate positions. That reads without a key, and
 * it cannot be confused with two radios the way two filled marks could.
 *
 * **Shape is the kind of problem**, as on both maps in the application: a
 * triangle for an open network, a diamond for a possible rogue, a square for
 * WPS, a circle for anything else (`src/lib/apMarks.ts`). It is what keeps the
 * figure readable on a greyscale printer, where five severities collapse into a
 * few greys and a shape does not.
 *
 * **`preserveDrawingBuffer` is the whole trick.** MapLibre draws through WebGL,
 * which clears its buffer after every frame, so `getCanvas().toDataURL()` on a
 * normally-configured map returns a blank image — and returns it *successfully*,
 * with no error anywhere. A silent blank figure in an evidence document is worse
 * than no figure, so the flag is set here and the result is checked before it is
 * handed back.
 */
import * as maplibregl from 'maplibre-gl';
import { REPORT_MAP_STYLE, REPORT_MAP_OFFLINE_STYLE } from '../constants';
import { offlineArchiveForReport } from '../basemap';
import { surveysCovered } from '../basemapStyle';
import { severityRgb } from '../severityStyle';
import { SEVERITY_LEVELS } from '../severityStyle';
import { AP_SHAPES, type ApShape } from '../apMarks';
import { addMarkImages, markIconExpression, MARK_ICON_RADIUS } from '../map/markIcons';
import { isBasemapSource } from '../map/basemapFallback';
import { circlePolygon, isMirrorAmbiguous, isUnresolved, isMovingWithRig, isHeardApart, apMirror } from './archive';
import { coordinatePair, finiteNumber } from '../numbers';
import { GAP_THRESHOLD_SECONDS } from '../coverageDB';
import type { SurveyTrack } from './surveyTracks';

export interface SurveyMapResult {
  /** JPEG data URL, or null when a usable image could not be produced. */
  image: string | null;
  /** Width/height of the captured bitmap, for placing it without distortion. */
  width: number;
  height: number;
  /** How many access points were drawn. */
  plotted: number;
  /** How many of those are mirror-ambiguous and drawn as such. */
  ambiguous: number;
  /** How many had no position derived at all, because the receiver never moved. */
  unresolved: number;
  /**
   * How many mirror twins were actually drawn.
   *
   * Lower than `ambiguous` whenever an AP was flagged ambiguous without usable
   * mirror coordinates, which the schema allows: the flag column and the coordinate
   * columns are independent. The caption states this number rather than `ambiguous`,
   * so a reader counting dots on the figure finds the text agrees with it.
   */
  mirrorsDrawn: number;
  /**
   * Devices that travelled with the receiver (`isMovingWithRig`): not drawn and
   * in none of the counts above, because they have no position. Optional so a
   * result built elsewhere without it reads as none.
   */
  moving?: number;
  /** Of those, heard at places too far apart for one fixed transmitter (`isHeardApart`), said apart. */
  apart?: number;
  /** Radii too large to draw at this scale; stated so the omission is visible. */
  ringsOmitted: number;
  /**
   * Whether a route was recorded *and the receiver actually went anywhere*.
   *
   * Not the same as "there are coordinates". See `MIN_ROUTE_SPAN_M`. True when
   * any one archive's track moved; tracks are never measured together.
   */
  hasRoute: boolean;
  /** How far the widest single track spans end to end, in metres. */
  routeSpanM: number;
  /** How many fixes were recorded, however little ground they covered. */
  routeFixes: number;
  /** Per-archive track counts and breaks, for the caption. See `RouteSummary`. */
  route: RouteSummary;
  /**
   * What the reader is actually looking at underneath the data.
   *
   * The basemap is a network resource. When it cannot load, MapLibre falls back
   * to a plain grid, and a grid that is not labelled as one reads as "there is
   * nothing there" rather than "we could not fetch the cartography".
   *
   * `offline-archive` is the PMTiles basemap installed on this machine, used
   * when the online cartography will not load; the grid is the last resort.
   */
  basemap: SurveyBasemap;
  /**
   * There was no network connection when the figure was made: Windows reported
   * none at the start, so the online basemap was not asked for, or the
   * connection went while it loaded. The note under the figure says so, rather
   * than that the online map failed.
   */
  basemapNoNetwork?: boolean;
  /**
   * With `offline-grid`: an offline basemap archive was read on this machine,
   * and the map drawn from it would not load. The note says so, rather than
   * that no archive could be read (review of v2.1.3).
   */
  basemapArchiveFailed?: boolean;
  /**
   * With `cartography`: the wait for the view ran out with most of its tiles
   * loaded and no offline archive to use instead, so the online map was kept.
   * How many of the tiles asked for had not arrived, for the note.
   */
  basemapIncomplete?: { missing: number; total: number };
  /**
   * With `offline-archive`: how many plotted marks and route fixes fall inside
   * the archive's bounds. An archive of one city is blank everywhere else, and
   * the caption has to say so rather than let a blank read as empty ground.
   */
  basemapCover?: { covered: number; total: number };
  /** How many plotted access points sit at each severity, for the legend. */
  counts: Record<string, number>;
  /** How many plotted access points are drawn in each shape, for the legend. */
  shapes: Record<ApShape, number>;
  /** Why there is no image, when there is none. */
  reason?: string;
  /**
   * There was something to draw and the capture did not produce it.
   *
   * Separate from `reason`, which is also set when there was nothing to draw
   * (a LAN-only export, no positions). The section was skipped in both cases,
   * so a figure that failed to render was indistinguishable from a survey that
   * never had one; this is the case the document now states.
   */
  failed?: boolean;
}

/**
 * What the recorded tracks amount to, one archive at a time.
 *
 * The figure used to measure every archive's fixes as one track, so two
 * stationary surveys 3 km apart read as a 3 km drive. Each archive is measured
 * on its own here and the caption speaks about the tracks it actually has.
 */
export interface RouteSummary {
  /** Archives with at least one fix. */
  tracks: number;
  /** Archives whose own track spans at least `MIN_ROUTE_SPAN_M`. */
  moving: number;
  /** Archives with several fixes that span less than that: the receiver stood still. */
  stationary: number;
  /** The widest single track, end to end, in metres. */
  maxSpanM: number;
  /** Fixes across every track. */
  fixes: number;
  /** GPS dropouts drawn as breaks in a line. */
  breaks: number;
  /** Moving tracks with no fix times, so a dropout in them could not be found. */
  untimedMoving: number;
}

export type SurveyBasemap = 'cartography' | 'offline-archive' | 'offline-grid';

/**
 * The callout under the figure that says what the backdrop is, or null when it
 * is the online cartography, all of it, and needs no comment.
 *
 * Each claim is one the capture actually established: which backdrop loaded,
 * and -- for the archive -- how much of the survey its bounds hold.
 */
export function basemapNote(
  basemap: SurveyBasemap,
  cover?: { covered: number; total: number },
  noNetwork = false,
  archiveFailed = false,
  incomplete?: { missing: number; total: number },
): { title: string; body: string; warn: boolean } | null {
  const unaffected = 'The route and the access point positions are unaffected: they come from the survey, not from the basemap.';
  // Why the online map is not the backdrop. With no connection it was not
  // asked for, which is not the same as having failed.
  const why = noNetwork
    ? 'There was no network connection when this document was generated'
    : 'The online basemap could not be fetched when this document was generated';
  if (basemap === 'cartography') {
    if (!incomplete) return null;
    return {
      title: 'BASEMAP MAY BE INCOMPLETE',
      body: 'The online basemap had not finished loading when this document was generated'
        + (incomplete.missing > 0
          ? `: ${incomplete.missing} of the ${incomplete.total} map tiles asked for here had not arrived`
          : '')
        + '. Part of the backdrop may be blank or less detailed for that reason and not because the area is empty. '
        + unaffected,
      warn: true,
    };
  }
  if (basemap === 'offline-grid') {
    // An archive that was read and then would not draw is not one that is absent.
    const archive = archiveFailed
      ? 'the offline basemap archive installed on this machine was read but would not load'
      : 'no offline basemap archive could be read on this machine';
    return {
      title: 'BASEMAP UNAVAILABLE - THIS IS A GRID, NOT CARTOGRAPHY',
      body: `${why} and ${archive}, so the backdrop is the offline `
        + 'grid. Street layout, buildings and landmarks are absent for that reason and not '
        + `because the area has none. ${unaffected}`,
      warn: true,
    };
  }
  const outside = cover ? cover.total - cover.covered : 0;
  return {
    title: outside > 0
      ? 'OFFLINE BASEMAP - PART OF THE SURVEY IS OUTSIDE IT'
      : 'BASEMAP FROM THE OFFLINE ARCHIVE ON THIS MACHINE',
    body: `${why}, so the `
      + 'backdrop is drawn from the offline basemap archive installed on this machine. It may '
      + 'be older or less detailed than the online map. '
      + (outside > 0
        ? `${outside} of the ${cover!.total} plotted marks and route fixes lie outside the area `
          + 'the archive covers, where the backdrop is blank: blank for that reason and not '
          + 'because the area is empty. '
        : '')
      + unaffected,
    warn: outside > 0,
  };
}

export const EMPTY_ROUTE: RouteSummary = {
  tracks: 0, moving: 0, stationary: 0, maxSpanM: 0, fixes: 0, breaks: 0, untimedMoving: 0,
};

/** No access point in any shape. A fresh object each time: a caller counts into it. */
export function noShapes(): Record<ApShape, number> {
  return Object.fromEntries(AP_SHAPES.map(r => [r.shape, 0])) as Record<ApShape, number>;
}

const EMPTY: SurveyMapResult = {
  image: null, width: 0, height: 0, plotted: 0, ambiguous: 0, ringsOmitted: 0,
  hasRoute: false, routeSpanM: 0, routeFixes: 0, route: EMPTY_ROUTE, basemap: 'offline-grid', counts: {},
  shapes: noShapes(), unresolved: 0, mirrorsDrawn: 0,
};

/** Build the figure's features from a report, independent of any live map. */
// `RING_LIMIT_M` is a fact about drawing an uncertainty ring rather than about
// this figure, and the live map needs it too -- importing it from here dragged
// MapLibre's stylesheet into the dashboard's overlay module.
export { RING_LIMIT_M } from '../position';
import { RING_LIMIT_M } from '../position';

/**
 * How far the receiver has to have travelled before a track counts as a route.
 *
 * The first version asked `route.length > 1`, which counts *fixes*, not ground.
 * The survey this was built against recorded **280 fixes spanning 7.6 metres**:
 * a receiver sitting still, logging its own GPS jitter. On that evidence the
 * report printed "the route shown is the recorded GPS track" and drew a line
 * too short to see, which is a claim the data does not support.
 *
 * It matters well beyond the figure. Every position here is trilaterated from
 * signal strength measured along the route, and resolving which side of a line
 * a transmitter sits on requires the receiver to have moved across a baseline.
 * A stationary survey cannot do it --- which is the direct cause of 165 of 172
 * positions coming back mirror-ambiguous. A reader looking at that number
 * deserves the explanation, not a figure implying a drive took place.
 *
 * 25 m is a conservative floor: consumer GPS jitter sits well under it, and
 * anything above it is movement a vehicle or a walk actually made.
 */
const MIN_ROUTE_SPAN_M = 25;

/** Metres between two WGS-84 points. */
function metresBetween(lon1: number, lat1: number, lon2: number, lat2: number): number {
  const R = 6371000;
  const rad = Math.PI / 180;
  const dLat = (lat2 - lat1) * rad;
  const dLon = (lon2 - lon1) * rad;
  const a = Math.sin(dLat / 2) ** 2
    + Math.cos(lat1 * rad) * Math.cos(lat2 * rad) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.min(1, Math.sqrt(a)));
}

/**
 * End-to-end extent of a track, as the diagonal of its bounding box.
 *
 * Deliberately not path length. A receiver standing still for an hour
 * accumulates hundreds of metres of path length out of noise alone, so summing
 * segments would report exactly the movement that is not there. The bounding
 * box asks the only question that matters for a baseline: how far apart are the
 * two most distant places this receiver ever was?
 */
function routeSpan(route: number[][]): number {
  if (route.length < 2) return 0;
  let minLon = Infinity, maxLon = -Infinity, minLat = Infinity, maxLat = -Infinity;
  for (const [lon, lat] of route) {
    if (lon < minLon) minLon = lon;
    if (lon > maxLon) maxLon = lon;
    if (lat < minLat) minLat = lat;
    if (lat > maxLat) maxLat = lat;
  }
  return metresBetween(minLon, minLat, maxLon, maxLat);
}

/**
 * Measure each archive's track on its own.
 *
 * A track's span is taken over all of its fixes, across its dropouts: the
 * receiver was at both ends of a gap, so the baseline it had is the whole box.
 * Two archives are never measured together -- that is the defect this replaced.
 */
export function routeSummary(tracks: SurveyTrack[]): RouteSummary {
  const out: RouteSummary = { ...EMPTY_ROUTE };
  for (const t of tracks) {
    const fixes = t.segments.flat();
    if (fixes.length === 0) continue;
    out.tracks += 1;
    out.fixes += fixes.length;
    out.breaks += t.gaps;
    const span = routeSpan(fixes);
    if (span > out.maxSpanM) out.maxSpanM = span;
    if (span >= MIN_ROUTE_SPAN_M) {
      out.moving += 1;
      if (!t.timed) out.untimedMoving += 1;
    } else if (fixes.length > 1) {
      out.stationary += 1;
    }
  }
  return out;
}

/**
 * The caption's sentence about the route, from the tracks the figure has.
 *
 * Exported so a test can hold the wording to the arithmetic. The old sentence
 * was written for one track; given several joined together it described a
 * drive between two buildings that nobody made.
 */
export function describeRoute(r: RouteSummary): string {
  const stationaryExplanation =
    'resolving which side of the receiver a transmitter sits on requires movement across a baseline, and there was none.';
  if (r.fixes <= 1) return 'No GPS track was recorded, so no route is drawn.';

  const breaks = r.breaks > 0
    ? ` The line is broken at ${r.breaks} GPS dropout(s) longer than ${GAP_THRESHOLD_SECONDS}s: where the receiver went during a dropout was not recorded, so nothing is drawn across it.`
    : '';
  const untimed = r.untimedMoving > 0
    ? ` ${r.untimedMoving === r.moving && r.moving === 1 ? 'This track carries' : `${r.untimedMoving} track(s) carry`} no fix times in this export, so a dropout in ${r.untimedMoving === 1 ? 'it' : 'them'} cannot be found and would appear as a straight line.`
    : '';

  if (r.tracks === 1) {
    if (r.moving === 1) {
      return `The route shown is the recorded GPS track, spanning ${Math.round(r.maxSpanM)} m end to end.${breaks}${untimed}`;
    }
    return `No route is drawn. ${r.fixes} GPS fixes were recorded but they span only ${r.maxSpanM.toFixed(1)} m end to end - the receiver did not move. These positions were therefore inferred from a stationary vantage point, which is why so many of them are mirror-ambiguous: ${stationaryExplanation}`;
  }

  if (r.moving === 0) {
    return `No route is drawn. The ${r.tracks} archives in this figure recorded ${r.fixes} GPS fixes between them, but no single archive's track spans more than ${r.maxSpanM.toFixed(1)} m end to end - the receiver did not move during any of them. These positions were therefore inferred from stationary vantage points, which is why so many of them are mirror-ambiguous: ${stationaryExplanation}`;
  }

  const still = r.stationary > 0
    ? ` ${r.stationary} other archive(s) recorded fixes spanning under ${MIN_ROUTE_SPAN_M} m - the receiver did not move during those - so positions from them were inferred from a stationary vantage point, which is why many of them are mirror-ambiguous.`
    : '';
  return `The routes shown are the recorded GPS tracks of ${r.moving} archive(s), each drawn on its own and never joined to another; the widest spans ${Math.round(r.maxSpanM)} m end to end.${breaks}${untimed}${still}`;
}

/*
  Exported for its own tests.

  Everything below it needs a canvas and a MapLibre instance, so the figure's
  arithmetic was unreachable from a test — and that arithmetic is where the KEY
  disagreed with the "N plotted" sentence printed under it. The counting invariant is
  worth more coverage than the drawing is.
*/
/**
 * How many marks on the figure stand for an access point.
 *
 * Exported so a test can hold the real rule rather than a copy of it. The rule used
 * to be written inline as `points.filter(p => !p.properties.mirror)`, and `mirror`
 * was overloaded — it meant "draw this hollow" and also "this is a second answer for
 * a radio already plotted". An unresolved access point carried it for the paint, so
 * it was excluded here while `counts[sev]` had already included it: the KEY summed
 * higher than the "N plotted" sentence printed beneath it, for dots that are on the
 * map.
 *
 * Only a mirror twin is excluded now, because that is the one mark which is not its
 * own radio.
 */
export function plottedCount(points: any[]): number {
  return points.filter(p => !p?.properties?.twin).length;
}

/**
 * `shapeFor` resolves a radio to the shape of its worst finding, from the same
 * findings `severityFor` reads; left out, every mark is a circle.
 */
export function featuresFor(
  aps: any[],
  tracks: SurveyTrack[],
  severityFor: (ap: any) => string,
  shapeFor: (ap: any) => ApShape = () => 'circle',
) {
  const points: any[] = [];
  const rings: any[] = [];
  let ambiguous = 0;
  let ringsOmitted = 0;
  let unresolvedCount = 0;
  /*
    How many second dots were actually drawn.

    `ambiguous` counts the APs the estimator flagged, and `isMirrorAmbiguous` returns
    true on `geometry_ambiguous === 1` alone — while a twin is only pushed when the
    mirror coordinates are both present and finite. The two columns are independent,
    which is why `isMirrorAmbiguous` ORs them. So the caption's claim that every
    ambiguous AP "is drawn twice" was higher than the number of double dots on the
    map, and a reader counting them found the figure wrong.
  */
  let mirrorsDrawn = 0;
  const counts: Record<string, number> = {};
  const shapes = noShapes();

  let moving = 0;
  let apart = 0;

  for (const ap of aps) {
    /*
      A device that travelled with the receiver has no position: the coordinate
      it carries is the receiver's own. It was drawn hollow at the receiver and
      counted as unresolved, so the caption said the receiver "never moved far
      enough" for a radio no drive could ever place. The tables, the exports and
      the report map leave it out of the position figures (`summarisePositions`);
      so does this one, and the caption says how many.

      Counted before the coordinate check, as `summarisePositions` counts it:
      one with no coordinate was left out of the caption's figure and kept in
      the tables', so the two disagreed.
    */
    if (isMovingWithRig(ap)) {
      moving += 1;
      if (isHeardApart(ap)) apart += 1;
      continue;
    }
    const pair = coordinatePair(ap.latitude, ap.longitude);
    if (!pair) continue;
    const { lat, lon } = pair;
    const amb = isMirrorAmbiguous(ap);
    if (amb) ambiguous += 1;
    // The same verdict the findings table prints for this radio — resolved by
    // the caller from `worstBySubject`, so the figure cannot disagree with the
    // table about how bad something is.
    const sev = severityFor(ap);
    counts[sev] = (counts[sev] ?? 0) + 1;
    const shape = shapeFor(ap);
    shapes[shape] = (shapes[shape] ?? 0) + 1;

    // Unresolved is drawn like a mirror candidate - hollow - because it is the
    // same kind of statement: this mark is not a measured transmitter position.
    // Ambiguous means two places fit; unresolved means none was derived at all.
    const unresolved = isUnresolved(ap);
    if (unresolved) unresolvedCount += 1;

    points.push({
      type: 'Feature',
      /*
        `mirror` is the paint flag — draw this hollow — and `twin` says whether the
        mark is a second answer for a radio already plotted.

        They were one property. An unresolved AP got `mirror: true` so it would be
        drawn hollow, and `plotted` was `points.filter(p => !p.properties.mirror)`,
        so it was excluded from the count of plotted marks while `counts[sev]` above
        had already included it. The figure's KEY therefore summed to more than the
        "N access point(s) plotted" sentence printed directly beneath it, for marks
        that are on the map — and the caption then separately said N "are drawn
        hollow", describing the same dots it had just left out of the total.
      */
      properties: { ambiguous: amb, sev, shape, mirror: unresolved, twin: false },
      geometry: { type: 'Point', coordinates: [lon, lat] },
    });

    /*
      The stated radius — but only where drawing it says something.

      Drawing all of them was tried and produced a solid orange disc with the
      city underneath it. The radii in a real survey run to hundreds and
      thousands of metres, and 165 circles centred within a few streets of each
      other overlap hundreds deep: at 3.5% fill that reaches 99.9% opacity, so no
      opacity is low enough. The fill is gone and the large ones are left out,
      because a ring wider than the area surveyed conveys nothing except that the
      figure is unreadable.

      What is omitted is counted and said in the caption, and every radius is in
      the position-quality table regardless. Omitting silently would be the one
      unacceptable version of this.
    */
    const radius = finiteNumber(ap.location_error_m);
    if (radius !== null && radius > 0) {
      if (radius <= RING_LIMIT_M) {
        rings.push({
          type: 'Feature',
          properties: { ambiguous: amb, sev },
          geometry: { type: 'Polygon', coordinates: [circlePolygon(lon, lat, radius)] },
        });
      } else {
        ringsOmitted += 1;
      }
    }

    // A mirror candidate is a second answer, not a second access point: drawn
    // hollow so it cannot be counted as another radio on the street.
    if (amb) {
      const mirror = apMirror(ap);
      if (mirror && finiteNumber(mirror.lat) !== null && finiteNumber(mirror.lon) !== null) {
        mirrorsDrawn += 1;
        points.push({
          type: 'Feature',
          properties: { ambiguous: true, mirror: true, sev, shape, twin: true },
          geometry: { type: 'Point', coordinates: [mirror.lon, mirror.lat] },
        });
      }
    }
  }

  /*
    One line per piece of track, never one line for everything.

    Each archive is its own track, and each track is already split at its GPS
    dropouts, so a line is drawn only between fixes that were recorded in
    sequence. A single fix cannot make a line and is left to the framing.
  */
  const routeLines = (tracks || []).flatMap(t => t.segments).filter(s => s.length > 1);
  const routeFixes = (tracks || []).flatMap(t => t.segments.flat());

  return { points, rings, routeLines, routeFixes, ambiguous, ringsOmitted, counts, shapes, unresolvedCount, mirrorsDrawn, moving, apart };
}

/** The radius of a mark on the figure, in canvas pixels. */
const MARK_SIZE_PX = 5.5;

/**
 * The hex form of a severity, for MapLibre, taken from the one print table.
 *
 * Not a second palette. `SEVERITY_RGB` is already tuned for ink on white and
 * this figure now prints on white, so the figure and the tables beside it name
 * a given severity with the same colour.
 */
function sevHex(level: string): string {
  const [r, g, b] = severityRgb(level);
  return `#${[r, g, b].map(n => n.toString(16).padStart(2, '0')).join('')}`;
}

/**
 * `match` input for a per-severity paint property.
 *
 * 'NONE' is included as a case of its own rather than left to the fallback: a
 * radio that raised no finding has to be visibly distinct from one this tool
 * assessed as INFO, and relying on the fallback would make that distinction
 * depend on nothing else ever reaching it.
 */
function bySeverity(fallback: string): any {
  const levels = [...SEVERITY_LEVELS, 'NONE'];
  return ['match', ['get', 'sev'], ...levels.flatMap(l => [l, sevHex(l)]), fallback];
}

/**
 * Render the survey to a bitmap.
 *
 * The basemap is `REPORT_MAP_STYLE` and the operator's own map preference does
 * not apply — see the note on that constant for why a report figure is light
 * when the application is dark. If it does not load, the installed offline
 * archive is used under a light theme, and the grid only when there is none;
 * the result says which one the reader got. With no connection the online
 * basemap is not asked for at all: the figure starts on the archive, as both
 * maps do, and a connection lost while it loads ends the wait for it.
 *
 * `severityFor` resolves a radio to the verdict already printed for it, and
 * `shapeFor` to the kind of its worst finding; pass the report's own resolvers
 * so the figure and the tables cannot disagree.
 */
export async function captureSurveyMap(
  aps: any[],
  tracks: SurveyTrack[],
  opts?: {
    severityFor?: (ap: any) => string;
    shapeFor?: (ap: any) => ApShape;
    width?: number; height?: number; timeoutMs?: number;
  },
): Promise<SurveyMapResult> {
  const W = opts?.width ?? 1600;
  const H = opts?.height ?? 1100;
  const TIMEOUT = opts?.timeoutMs ?? 20000;

  const severityFor = opts?.severityFor ?? (() => 'INFO');
  const { points, rings, routeLines, routeFixes, ambiguous, ringsOmitted, counts, shapes, unresolvedCount, mirrorsDrawn, moving, apart } =
    featuresFor(aps, tracks, severityFor, opts?.shapeFor);
  const route = routeSummary(tracks);
  if (points.length === 0 && routeFixes.length === 0) {
    return { ...EMPTY, moving, apart, reason: 'no positioned access points and no recorded route' };
  }

  const host = document.createElement('div');
  host.style.cssText =
    `position:fixed;left:-10000px;top:0;width:${W}px;height:${H}px;pointer-events:none;`;
  document.body.appendChild(host);

  let map: maplibregl.Map | null = null;
  let basemap: SurveyBasemap = 'cartography';
  let basemapCover: { covered: number; total: number } | undefined;

  const cleanup = () => {
    try { map?.remove(); } catch { /* already gone */ }
    try { host.remove(); } catch { /* already gone */ }
  };

  const readArchive = () => offlineArchiveForReport(
    (name, handler) => maplibregl.addProtocol(name, handler as any),
  ).catch(() => null);
  const coverOf = (bounds: [number, number, number, number]) => surveysCovered(bounds, [
    ...points.map(f => f.geometry.coordinates as [number, number]),
    ...routeFixes,
  ].map(([lon, lat]) => ({ lat, lon })));
  /*
    With no connection, the online basemap is not asked for: a request that
    cannot be answered only delays the figure, and the maps on screen start
    on the installed archive the same way. Online, `noNetwork` turns true if
    the connection goes while the online style loads.
  */
  const startedOffline = typeof navigator !== 'undefined' && navigator.onLine === false;
  let noNetwork = startedOffline;
  const early = startedOffline ? await readArchive() : null;

  try {
    map = new maplibregl.Map({
      container: host,
      style: (startedOffline ? (early?.style ?? REPORT_MAP_OFFLINE_STYLE) : REPORT_MAP_STYLE) as any,
      center: [0, 0],
      zoom: 2,
      attributionControl: false,
      interactive: false,
      /*
        Without this the capture is silently blank — see the header.

        Note it is nested under `canvasContextAttributes` in this version of
        MapLibre, not a top-level option. Passing it at the top level type-checks
        as an excess property and is dropped, which produces exactly the blank
        image this is here to prevent; `tsc` caught that on the way in.
      */
      canvasContextAttributes: { preserveDrawingBuffer: true },
      fadeDuration: 0,
    });

    // A style that will not load is a fallback, not a failure — but the caller
    // has to be told which one the reader is looking at.
    const styleReady = await new Promise<boolean>((resolve) => {
      const follow = !startedOffline && typeof window !== 'undefined';
      const done = (ok: boolean) => {
        clearTimeout(timer);
        if (follow) window.removeEventListener('offline', lost);
        resolve(ok);
      };
      const lost = () => { noNetwork = true; done(false); };
      const timer = setTimeout(() => done(false), Math.min(TIMEOUT, 12000));
      map!.once('load', () => done(true));
      map!.once('error', () => done(false));
      if (follow) window.addEventListener('offline', lost);
    });

    /**
     * Swap the style and wait for it: true when it is ready, false on error or
     * timeout. Ready is `load` while the map has not loaded a style yet; once
     * it has, MapLibre fires `load` no more and `style.load` for each new style.
     */
    const swapTo = (style: unknown, ms: number, ready: 'load' | 'style.load' = 'load') => new Promise<boolean>((resolve) => {
      const done = (ok: boolean) => { clearTimeout(timer); resolve(ok); };
      const timer = setTimeout(() => done(false), ms);
      map!.once(ready, () => done(true));
      map!.once('error', () => done(false));
      map!.setStyle(style as any);
    });

    /** An archive was read, and the map drawn from it would not load: the grid's note says so. */
    let archiveFailed = false;

    if (startedOffline) {
      // Built on the archive, or on the grid when none could be read.
      if (early && styleReady) {
        basemap = 'offline-archive';
        basemapCover = coverOf(early.bounds);
      } else {
        basemap = 'offline-grid';
        if (early) {
          archiveFailed = true;
          await swapTo(REPORT_MAP_OFFLINE_STYLE, 4000);
        }
      }
    } else if (!styleReady) {
      /*
        The installed archive before the grid.

        The figure went from the online cartography straight to the flat grid
        and printed "BASEMAP UNAVAILABLE" on a machine with an offline basemap
        installed -- the case the archive exists for. It is tried first, under
        a light theme, and the grid only if it cannot be read or will not load.
      */
      const archive = await readArchive();
      if (archive && await swapTo(archive.style, 8000)) {
        basemap = 'offline-archive';
        basemapCover = coverOf(archive.bounds);
      } else {
        basemap = 'offline-grid';
        archiveFailed = archive !== null;
        await swapTo(REPORT_MAP_OFFLINE_STYLE, 4000);
      }
    }

    /** The survey on the current style; a style swap drops it, so it is drawn again after one. */
    const drawData = () => {
      const m = map!;
      m.addSource('survey-rings', { type: 'geojson', data: { type: 'FeatureCollection', features: rings } as any });
      m.addSource('survey-route', {
        type: 'geojson',
        // A MultiLineString: one line per archive and per stretch between
        // dropouts, so nothing is drawn between two of them.
        data: { type: 'Feature', properties: {}, geometry: { type: 'MultiLineString', coordinates: routeLines } } as any,
      });
      m.addSource('survey-aps', { type: 'geojson', data: { type: 'FeatureCollection', features: points } as any });

      /*
        Outlines only. A filled ring cannot work here at any opacity — see the
        comment on RING_LIMIT_M — so the radius is carried by its edge.
      */
      m.addLayer({
        id: 'survey-rings-line', type: 'line', source: 'survey-rings',
        paint: {
          'line-color': bySeverity('#64748b'),
          'line-width': 0.8, 'line-opacity': 0.3, 'line-dasharray': [2, 2],
        },
      });
      /*
        Dark green, not the screen's `#22c55e`.

        The route is drawn under the dots on a light basemap now. At green-500 it
        washed out against pale road fill to the point where the track was hard to
        follow; green-700 holds its line, and it is the same hue the application's
        own route uses.
      */
      m.addLayer({
        id: 'survey-route-line', type: 'line', source: 'survey-route',
        paint: { 'line-color': '#15803d', 'line-width': 2.2, 'line-opacity': 0.85 },
      });
      /*
        The marks, as on the application's maps: a symbol per access point, its
        shape from `shape` and its colour from `sev`, drawn from the same
        distance-field images (`src/lib/map/markIcons.ts`).

        Hollow means "this is the same radio's other candidate position", or no
        position at all. Fill carries certainty, shape the kind of problem and hue
        severity, so none of the three competes for another's channel. The mirror
        keeps its own shape and severity colour in the outline, which is what ties
        the pair together without needing a line drawn between them.

        Larger than the 3.4 px dot it replaces: at that size a triangle and a
        circle are the same speck on paper, and telling them apart is the point.
      */
      addMarkImages(m);
      m.addLayer({
        id: 'survey-aps-dot', type: 'symbol', source: 'survey-aps',
        layout: {
          'icon-image': [
            'case', ['==', ['get', 'mirror'], true], markIconExpression(true), markIconExpression(false),
          ],
          'icon-size': MARK_SIZE_PX / MARK_ICON_RADIUS,
          'icon-allow-overlap': true,
          'icon-ignore-placement': true,
        },
        paint: {
          'icon-color': bySeverity('#64748b'),
          'icon-opacity': ['case', ['==', ['get', 'mirror'], true], 1, 0.92],
          // White around every mark so dense clusters still separate on the
          // light basemap. A distance-field halo, with no blur: an edge, not a glow.
          'icon-halo-color': '#ffffff',
          'icon-halo-width': 0.9,
          'icon-halo-blur': 0,
        },
      });
    };
    drawData();

    /*
      The online basemap's tiles for the framed view, as they arrive or fail.

      The style's own failure is watched above, but only until it loads, at
      zoom 2. A style that loads (from the WebView2 cache, or just before the
      connection drops) and then gets no tiles for the survey's area was
      captured as the online map with the area blank, and no BASEMAP note
      (review of v2.1.2). Counted from the framing on, by the rule the maps on
      screen use for a basemap tile (`isBasemapSource`).
    */
    const tiles = { failed: 0, loaded: 0 };
    /** Asked for, with no answer yet. */
    const open = new Set<unknown>();
    const tileAsked = (e: any) => { if (e?.tile && isBasemapSource(e)) open.add(e.tile); };
    const tileDropped = (e: any) => { open.delete(e?.tile); };
    const tileFailed = (e: any) => { if (isBasemapSource(e)) { tiles.failed += 1; open.delete(e.tile); } };
    const tileLoaded = (e: any) => { if (e?.tile && isBasemapSource(e)) { tiles.loaded += 1; open.delete(e.tile); } };
    if (basemap === 'cartography') {
      map.on('sourcedataloading', tileAsked);
      map.on('sourcedataabort', tileDropped);
      map.on('error', tileFailed);
      map.on('sourcedata', tileLoaded);
    }

    // Framed by the data, never by the UI.
    const bounds = new maplibregl.LngLatBounds();
    for (const f of points) bounds.extend(f.geometry.coordinates as [number, number]);
    for (const c of routeFixes) bounds.extend(c as [number, number]);
    if (!bounds.isEmpty()) {
      /*
        maxZoom 18, not 17. At 17 a survey confined to a few streets - which is
        what a stationary or short survey produces - sat in the middle of the
        frame with most of the page given to cartography nobody drove through.
      */
      map.fitBounds(bounds, { padding: 50, duration: 0, maxZoom: 18 });
    }

    /**
     * `idle` means every tile and layer for the current view has finished.
     * True when it came, false when the wait ran out first.
     */
    const viewSettled = () => new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(false), TIMEOUT);
      map!.once('idle', () => { clearTimeout(timer); resolve(true); });
    });
    const settled = await viewSettled();
    map.off('sourcedataloading', tileAsked);
    map.off('sourcedataabort', tileDropped);
    map.off('error', tileFailed);
    map.off('sourcedata', tileLoaded);
    const missing = tiles.failed + open.size;
    let basemapIncomplete: { missing: number; total: number } | undefined;

    /*
      Most of the view's basemap tiles failed, or some had neither loaded nor
      failed when the wait ran out: the backdrop is blank where the survey is,
      so it is replaced as a style that would not load is, by the archive or
      else the grid, and the note under the figure says so. A few failed tiles
      among many that loaded change nothing.

      The wait's end counts as well as the failures (review of v2.1.3). A tile
      request with no answer fails on Windows only after about 21 s, past the
      20 s wait, and the failures that came after it were not counted: tiles
      that hung, or one that loaded with the rest still pending, left the
      online map with the survey's area blank and no note. An online figure
      whose tiles arrive reaches `idle` well inside the wait, so nothing
      changes for it.

      With no archive to swap to, a wait that ran out keeps the online map when
      more of its tiles loaded than did not, and the note says it may be
      incomplete (review of v2.1.4). On a slow connection one tile of twelve
      still on its way replaced a nearly complete street map with the grid, and
      the note said the map could not be fetched. Tiles that hang are not
      loaded, so an area left blank by them still becomes the grid.
    */
    if (basemap === 'cartography' && (!settled || tiles.failed > tiles.loaded)) {
      if (typeof navigator !== 'undefined' && navigator.onLine === false) noNetwork = true;
      const archive = await readArchive();
      if (!archive && !settled && tiles.loaded > missing) {
        basemapIncomplete = { missing, total: tiles.loaded + missing };
      } else {
        if (archive && await swapTo(archive.style, 8000, 'style.load')) {
          basemap = 'offline-archive';
          basemapCover = coverOf(archive.bounds);
        } else {
          basemap = 'offline-grid';
          archiveFailed = archive !== null;
          await swapTo(REPORT_MAP_OFFLINE_STYLE, 4000, 'style.load');
        }
        drawData();
        await viewSettled();
      }
    }
    // One more frame, because `idle` can fire fractionally before the last paint.
    await new Promise(r => requestAnimationFrame(() => setTimeout(r, 250)));

    const canvas = map.getCanvas();
    const image = canvas.toDataURL('image/jpeg', 0.85);

    // Verified rather than assumed: a blank capture is the failure this whole
    // module is arranged to avoid, and it does not announce itself.
    if (!image || image.length < 5000) {
      return { ...EMPTY, reason: 'the map produced an empty image', plotted: plottedCount(points), failed: true };
    }

    return {
      image,
      width: canvas.width,
      height: canvas.height,
      plotted: plottedCount(points),
      ambiguous,
      ringsOmitted,
      unresolved: unresolvedCount,
      mirrorsDrawn,
      moving,
      apart,
      hasRoute: route.moving > 0,
      routeSpanM: route.maxSpanM,
      routeFixes: route.fixes,
      route,
      basemap,
      basemapCover,
      ...(noNetwork && basemap !== 'cartography' ? { basemapNoNetwork: true } : {}),
      ...(archiveFailed && basemap === 'offline-grid' ? { basemapArchiveFailed: true } : {}),
      ...(basemapIncomplete ? { basemapIncomplete } : {}),
      counts,
      shapes,
    };
  } catch (err: any) {
    return { ...EMPTY, reason: `map capture failed: ${err?.message ?? err}`, failed: true };
  } finally {
    cleanup();
  }
}
