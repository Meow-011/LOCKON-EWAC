/**
 * The layers both maps draw, defined once.
 *
 * Why this exists.
 *
 * There are two MapLibre maps in this application: the live tactical map on the
 * dashboard and the interactive survey map in the Reports page. They draw the
 * same track, the same access-point dots and the same heatmap from sources with
 * the same names, and until now they did it with two sets of definitions three
 * thousand lines apart.
 *
 * That cost something three times, and `npm run check:map` exists because of it:
 *
 *   * the heatmap weighted an access point with **no reading** at the top of its
 *     scale, because `interpolate` clamps outside its domain and `['get','rssi']`
 *     yields null for a radio whose signal was never recorded. Fixed on the live
 *     map; the report's map kept it for six phases, in the figure that goes into
 *     the document;
 *   * the same heatmap was inserted *over* the uncertainty rings rather than
 *     under them, so switching it on erased the overlay. Same fix, same gap;
 *   * the track line drifted to `line-opacity` 0.9 on one map and 0.8 on the
 *     other **inside a single change**, because one edit touched both files by
 *     hand.
 *
 * What is here and what is not.
 *
 * This owns the sources and layers that are genuinely the same question: the
 * track, the access-point dots, the heatmap and the terrain. It does not own the
 * uncertainty overlay, which is the one place the two maps legitimately differ --
 * both carry the same OFF / HOVER / ALL control, but the live map leaves radii
 * over `RING_LIMIT_M` out and draws an outline only, while the report draws every
 * radius and can afford a fill. Nor does it
 * own interaction: filters, auto-follow, the vehicle, fitBounds and the popups
 * belong to whichever map has them. The one exception is what focus on a single
 * access point does to the dots and the readings layer, below, because the two
 * maps must fade and restore those identically.
 *
 * Every call is idempotent. A style swap silently drops every source a map owns,
 * both maps re-register on `styledata`, and `addSource` re-fires it -- so these
 * are written to be safe to call again rather than guarded at each call site,
 * which is how one of the two maps ended up with `if (!map.getSource(...))` on
 * every line and the other with none.
 */
import type * as maplibregl from 'maplibre-gl';

import { MAP_TERRAIN_TILES } from '../constants';
import { AP_MARK_COLOURS, MARK_NEUTRAL_HEX } from '../apMarks';
import { addMarkImages, markIconExpression, MARK_ICON_RADIUS } from './markIcons';
import { trackGeoJson, type DrawnTrack } from '../track';
import type { TrackLines } from './trackSplit';

/**
 * Where the dots sit relative to everything else, by layer id.
 *
 * Still split by `isHighRisk`, as when they were red and green circles: the
 * RISK filter, the replay's narrowing and the click and hover handlers are all
 * keyed on these two ids, and the split still does work -- HIGH and CRITICAL
 * marks are drawn larger and on top.
 */
export const AP_LAYERS = ['aps-low-risk', 'aps-high-risk'] as const;

/**
 * A mark's colour: the severity of its access point's worst finding, in the
 * badges' palette, and the neutral for none. See `src/lib/apMarks.ts`.
 */
export const MARK_COLOR: maplibregl.ExpressionSpecification = [
  'match', ['get', 'severity'],
  ...AP_MARK_COLOURS.filter(c => c.severity !== 'INFO').flatMap(c => [c.severity, c.hex]),
  MARK_NEUTRAL_HEX,
] as unknown as maplibregl.ExpressionSpecification;

/** Worse on top, among marks that overlap. */
const SEVERITY_RANK: maplibregl.ExpressionSpecification =
  ['match', ['get', 'severity'], 'CRITICAL', 4, 'HIGH', 3, 'MEDIUM', 2, 'LOW', 1, 0];

/** The dark edge every filled mark has, so it separates from the basemap and its neighbours. */
const MARK_EDGE = '#020617';

/**
 * The hollow mark for an access point's second candidate position: its own
 * shape in its own colour, as an outline. Hollow because a filled mark of the
 * same size would be counted as a second access point. Hidden until its access
 * point is focused; `size` is the page's, since each map draws it at its own
 * scale.
 */
export function mirrorMarkLayout(size: number): Record<string, unknown> {
  return {
    visibility: 'none',
    'icon-image': markIconExpression(true),
    'icon-size': size,
    'icon-allow-overlap': true,
    'icon-ignore-placement': true,
  };
}

/** The hollow mark's paint, shared by both maps' second-candidate layers. */
export const MIRROR_MARK_PAINT: Record<string, unknown> = {
  'icon-color': MARK_COLOR,
  'icon-opacity': 0.95,
  'icon-halo-color': MARK_EDGE,
  'icon-halo-width': 0.75,
};

/**
 * The track the receiver actually travelled.
 *
 * One line. There was a 4px line with a 12px blurred copy beneath it at 0.2
 * opacity, which on a dark basemap spread the route into a soft band several
 * times its own width -- a width that means nothing, on a map whose entire
 * subject is where things are.
 */
/** The bridge's colour: slate-400, muted, so it is never read as route. */
export const BRIDGE_HEX = '#94a3b8';
/** Its dash, in line widths. The key's swatch repeats it. */
export const BRIDGE_DASH = [2, 2];

/*
  Where nothing was recorded: a GPS dropout, or a pause. The two fixes either
  side are joined, so the reader can see where the route picks up again, but
  thin, dashed and muted, under the route, with no arrows -- it is not where
  anyone was seen to go. See src/lib/track.ts.
*/
const BRIDGE_LAYOUT = { 'line-join': 'round', 'line-cap': 'butt' } as const;
const BRIDGE_PAINT = {
  'line-color': BRIDGE_HEX,
  'line-width': 1.5,
  'line-opacity': 0.7,
  'line-dasharray': BRIDGE_DASH,
};
const PATH_LAYOUT = { 'line-join': 'round', 'line-cap': 'round' } as const;
const PATH_PAINT = {
  'line-color': '#38bdf8',   // neon-400
  'line-width': 3,
  'line-opacity': 0.9,
};

/*
  The live map draws its route in two parts (src/lib/map/trackSplit.ts): the
  older part in `gps-path` / `gps-bridge`, rarely touched, and the last few
  hundred fixes in `gps-path-tail` / `gps-bridge-tail`, redrawn on every fix.
  The tail's layers are the route's own, each right above its counterpart, so
  every bridge stays under every stretch of route. The report map draws its
  route whole and leaves the tail empty.
*/
const TRACK_SOURCES = ['gps-path', 'gps-bridge', 'gps-path-tail', 'gps-bridge-tail'] as const;

export function addTrackLayers(map: maplibregl.Map): void {
  for (const id of TRACK_SOURCES) {
    if (!map.getSource(id)) {
      map.addSource(id, {
        type: 'geojson',
        data: {
          type: 'Feature',
          properties: {},
          geometry: { type: 'MultiLineString', coordinates: [] },
        },
      });
    }
  }
  if (!map.getLayer('gps-bridge-line')) {
    map.addLayer({
      id: 'gps-bridge-line',
      type: 'line',
      source: 'gps-bridge',
      layout: { ...BRIDGE_LAYOUT },
      paint: { ...BRIDGE_PAINT },
    });
  }
  if (!map.getLayer('gps-bridge-tail-line')) {
    map.addLayer({
      id: 'gps-bridge-tail-line',
      type: 'line',
      source: 'gps-bridge-tail',
      layout: { ...BRIDGE_LAYOUT },
      paint: { ...BRIDGE_PAINT },
    });
  }
  if (!map.getLayer('gps-path-line')) {
    map.addLayer({
      id: 'gps-path-line',
      type: 'line',
      source: 'gps-path',
      layout: { ...PATH_LAYOUT },
      paint: { ...PATH_PAINT },
    });
  }
  if (!map.getLayer('gps-path-tail-line')) {
    map.addLayer({
      id: 'gps-path-tail-line',
      type: 'line',
      source: 'gps-path-tail',
      layout: { ...PATH_LAYOUT },
      paint: { ...PATH_PAINT },
    });
  }
}

const EMPTY_LINES: GeoJSON.Feature = { type: 'Feature', properties: {}, geometry: { type: 'MultiLineString', coordinates: [] } };

function setLines(map: maplibregl.Map, route: string, bridges: string, lines: TrackLines | null): void {
  const geo = lines ? trackGeoJson(lines) : { route: EMPTY_LINES, bridges: EMPTY_LINES };
  (map.getSource(route) as maplibregl.GeoJSONSource | undefined)?.setData(geo.route as any);
  (map.getSource(bridges) as maplibregl.GeoJSONSource | undefined)?.setData(geo.bridges as any);
}

/**
 * Put a drawn route on a map, whole: the route in `gps-path`, the bridges
 * across what was not recorded in `gps-bridge`, and the live map's tail
 * emptied. The report map calls this, and the live map draws the same lines
 * through `setTrackParts`, so the two cannot draw the same track two ways.
 */
export function setTrackData(map: maplibregl.Map, drawn: DrawnTrack | null): void {
  setLines(map, 'gps-path', 'gps-bridge', drawn);
  setLines(map, 'gps-path-tail', 'gps-bridge-tail', null);
}

/**
 * Put the live route on a map in its two parts (`TrackSplitter`): the frozen
 * part only when it is given, the tail always. They meet at a vertex both
 * carry, so the line runs on without a break.
 */
export function setTrackParts(map: maplibregl.Map, frozen: TrackLines | undefined, tail: TrackLines): void {
  if (frozen) setLines(map, 'gps-path', 'gps-bridge', frozen);
  setLines(map, 'gps-path-tail', 'gps-bridge-tail', tail);
}

/** The access-point source. Separate because both maps fill it differently. */
export function addApSource(map: maplibregl.Map): void {
  if (!map.getSource('aps-data')) {
    map.addSource('aps-data', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });
  }
}

/**
 * The dots, which shrink out of the way when the heatmap is on.
 *
 * `beforeId` is how each map decides what the dots sit above: they are the last
 * thing registered on the live map and are inserted under the mirror layers on
 * the report's, and in both the dots must stay on top of their own rings.
 */
/*
  Mark size follows the zoom. It was a flat 5 / 7 px: at city zoom a few hundred
  radios stacked into one blot, and at street zoom, where an operator is
  deciding which building to walk to, the dots were at their smallest relative
  to the map. The two sizes meet the old values at about zoom 14.5, and the
  HIGH and CRITICAL mark stays the larger at every zoom.

  These are the radii the circles had, in pixels, divided by the radius a mark
  image is drawn at, because a symbol layer is sized as a scale of its image.
*/
const dotSize = (...stops: number[]): maplibregl.ExpressionSpecification =>
  ['interpolate', ['linear'], ['zoom'],
    ...stops.flatMap((v, i) => (i % 2 === 0 ? [v] : [v / MARK_ICON_RADIUS]))] as unknown as maplibregl.ExpressionSpecification;
const DOT_SIZE_LOW = dotSize(10, 2.5, 13, 4, 16, 6, 19, 9);
const DOT_SIZE_HIGH = dotSize(10, 3.5, 13, 5.5, 16, 8, 19, 11);

/** Which dots each layer draws. Exported so the report's replay can narrow them and put them back. */
export const AP_LAYER_FILTERS: Record<(typeof AP_LAYERS)[number], maplibregl.FilterSpecification> = {
  'aps-low-risk': ['!=', ['get', 'isHighRisk'], true],
  'aps-high-risk': ['==', ['get', 'isHighRisk'], true],
};

/*
  Focus on one access point.

  Selecting an access point on either map fades every other mark to
  `FOCUS_FADE`, outlines the selected one in white, and draws the places it was
  heard from. All of it is paint, a filter or a small source of its own: the
  access-point source, which can hold ten thousand features, is never rebuilt
  for a change of focus.

  The focused mark is no longer drawn larger. A mark's size is `icon-size`, a
  layout property of a symbol layer, and changing a layout property re-lays out
  every symbol in the layer -- the cost focus is written to avoid. The white
  outline is paint, and with everything else at 15% it is enough.

  The unfocused values below are the dots' only definition. `addApLayers` draws
  with them, and leaving focus sets them back, so "back to normal" cannot drift
  from "normal".
*/

/** How visible an access point that is not the focused one stays. */
export const FOCUS_FADE = 0.15;

/**
 * Whether a map click landed on a DOM marker (an unlocated group, the route's
 * ends, the vehicle). MapLibre puts markers in the canvas container, so their
 * clicks reach the map's own `click` too, and the map-wide handler would read
 * a click on a group circle as a click on empty map and leave focus.
 */
export function isMarkerClick(e: { originalEvent?: { target?: unknown } } | undefined): boolean {
  const target = e?.originalEvent?.target as { closest?: (s: string) => unknown } | undefined;
  return typeof target?.closest === 'function' && !!target.closest('.maplibregl-marker');
}

/** A feature whose `bssid` is this one, regardless of case. */
export function isBssid(bssid: string): maplibregl.ExpressionSpecification {
  return ['==', ['upcase', ['to-string', ['get', 'bssid']]], bssid.toUpperCase()];
}

type DotLayer = (typeof AP_LAYERS)[number];

/*
  The low layer holds MEDIUM, LOW and no finding. "No finding" recedes, at the
  opacity the old green dot had; a MEDIUM or LOW mark is a finding and is drawn
  firm enough for its colour to be read.
*/
const DOT_BASE: Record<DotLayer, { size: maplibregl.ExpressionSpecification; heatSize: number; opacity: unknown; heatOpacity: number; edge: number }> = {
  'aps-low-risk': {
    size: DOT_SIZE_LOW, heatSize: 2 / MARK_ICON_RADIUS,
    opacity: ['match', ['get', 'severity'], 'INFO', 0.6, 0.85], heatOpacity: 0.2, edge: 1,
  },
  'aps-high-risk': {
    size: DOT_SIZE_HIGH, heatSize: 3 / MARK_ICON_RADIUS,
    opacity: 0.9, heatOpacity: 0.4, edge: 1.5,
  },
};

/** Width of the white outline on the focused mark, in pixels. */
const FOCUS_EDGE = 2.5;

/**
 * The layout of one dot layer: which image, how large, and that every mark is
 * drawn -- a symbol layer otherwise hides marks that collide, which on a map
 * of access points would hide exactly the dense places.
 */
export function apDotLayout(layer: DotLayer, heatmap: boolean): Record<string, unknown> {
  const b = DOT_BASE[layer];
  return {
    'icon-image': markIconExpression(false),
    'icon-size': heatmap ? b.heatSize : b.size,
    'icon-allow-overlap': true,
    'icon-ignore-placement': true,
    'symbol-sort-key': SEVERITY_RANK,
  };
}

/**
 * The paint of one dot layer, unfocused or focused on `focus`.
 *
 * Colour is the severity on every mark, focused or not; focus changes only how
 * visible a mark is and the outline around it. The outline is the image's
 * halo: a dark edge normally, white on the focused mark, none while the heatmap
 * is on and the marks have shrunk out of its way.
 */
export function apDotPaint(layer: DotLayer, heatmap: boolean, focus: string | null = null): Record<string, unknown> {
  const b = DOT_BASE[layer];
  const edge = heatmap ? 0 : b.edge;
  const opacity = heatmap ? b.heatOpacity : b.opacity;
  if (focus === null) {
    return {
      'icon-color': MARK_COLOR,
      'icon-opacity': unlessUnheard(opacity),
      'icon-halo-color': MARK_EDGE,
      'icon-halo-width': edge,
      'icon-halo-blur': 0,
    };
  }
  const is = isBssid(focus);
  return {
    'icon-color': MARK_COLOR,
    'icon-opacity': unlessUnheard(['case', is, 1, FOCUS_FADE]),
    'icon-halo-color': ['case', is, '#f8fafc', MARK_EDGE],
    'icon-halo-width': ['case', is, FOCUS_EDGE, edge],
    'icon-halo-blur': 0,
  };
}

/**
 * Hidden while its feature state says `unheard`: the report's replay, for an
 * access point not yet heard at the moment shown.
 *
 * Feature state rather than a layer filter. A filter is layout, so each change
 * re-laid out every mark and MapLibre faded them all in again: parked or
 * crawling through a dense street, a new access point every second or so made
 * the whole map blink. State is paint, and touches only the marks it names.
 * Nothing on the live map sets it, so there it is always the base value.
 */
export const UNHEARD_STATE = 'unheard';
function unlessUnheard(value: unknown): unknown {
  return ['case', ['boolean', ['feature-state', UNHEARD_STATE], false], 0, value];
}

/** Fade every mark but `focus`, or with null put them all back. Paint only. */
export function applyApFocus(map: maplibregl.Map, focus: string | null, heatmap: boolean): void {
  for (const id of AP_LAYERS) {
    if (!map.getLayer(id)) continue;
    for (const [prop, value] of Object.entries(apDotPaint(id, heatmap, focus))) {
      map.setPaintProperty(id, prop as any, value as any);
    }
  }
}

/**
 * The marks: one symbol per access point, its shape the kind of its worst
 * finding and its colour that finding's severity. The images are registered
 * here, so whatever re-adds the layers after a style swap re-adds them too.
 */
export function addApLayers(map: maplibregl.Map, { heatmap }: { heatmap: boolean }): void {
  addMarkImages(map);
  if (!map.getLayer('aps-low-risk')) {
    map.addLayer({
      id: 'aps-low-risk',
      type: 'symbol',
      source: 'aps-data',
      filter: AP_LAYER_FILTERS['aps-low-risk'],
      layout: apDotLayout('aps-low-risk', heatmap) as any,
      paint: apDotPaint('aps-low-risk', heatmap) as any,
    });
  }
  if (!map.getLayer('aps-high-risk')) {
    map.addLayer({
      id: 'aps-high-risk',
      type: 'symbol',
      source: 'aps-data',
      filter: AP_LAYER_FILTERS['aps-high-risk'],
      layout: apDotLayout('aps-high-risk', heatmap) as any,
      paint: apDotPaint('aps-high-risk', heatmap) as any,
    });
  }
}

/** One place the focused access point was heard from, and how strongly. */
export interface FocusReading { lat: number; lon: number; rssi: number }

/**
 * Where the focused access point was heard from: a small point per place, larger
 * where the signal was stronger. Empty until something is focused.
 *
 * Under the dots, so the access point itself is never hidden by the route of
 * readings that leads to it.
 */
export function addFocusLayers(map: maplibregl.Map, beforeId: string): void {
  if (!map.getSource('ap-focus-readings')) {
    map.addSource('ap-focus-readings', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });
  }
  if (!map.getLayer('ap-focus-readings')) {
    map.addLayer({
      id: 'ap-focus-readings',
      type: 'circle',
      source: 'ap-focus-readings',
      paint: {
        'circle-color': '#f8fafc',
        'circle-radius': ['interpolate', ['linear'], ['get', 'rssi'], -100, 1.5, -40, 5],
        'circle-opacity': 0.8,
        'circle-stroke-width': 0.5,
        'circle-stroke-color': '#0f172a',
      },
    }, map.getLayer(beforeId) ? beforeId : undefined);
  }
}

/** Replace the readings drawn for the focused access point; an empty list clears them. */
export function setFocusReadings(map: maplibregl.Map, readings: readonly FocusReading[]): void {
  const source = map.getSource('ap-focus-readings') as maplibregl.GeoJSONSource | undefined;
  if (!source) return;
  source.setData({
    type: 'FeatureCollection',
    features: readings.map(r => ({
      type: 'Feature',
      properties: { rssi: r.rssi },
      geometry: { type: 'Point', coordinates: [r.lon, r.lat] },
    })),
  });
}

/**
 * Density of estimated transmitter positions, shaded by their reading.
 *
 * Two things here are corrections rather than style, and both took six phases to
 * reach the second map:
 *
 * `filter` --- the weight interpolates `rssi` over -100..-40 dBm and
 * `interpolate` clamps outside its domain, so an access point with no reading was
 * clamped to the *top* of the scale and drawn as the brightest thing on a map of
 * signal strength. Filtered rather than coalesced to -100, because substituting
 * the floor is the same invention in the other direction: a density shaded by
 * reading strength has nothing to say about a sighting that carries no reading.
 *
 * `beforeId` --- it must sit below the uncertainty overlay and not merely below
 * the dots. At `heatmap-opacity: 0.8` anything above the rings erases them, and
 * the dots survive because they are drawn higher still, so the one thing left
 * visible is the confident mark.
 */
export function addHeatmapLayer(map: maplibregl.Map, beforeId: string): void {
  if (map.getLayer('aps-heatmap')) return;
  map.addLayer({
    id: 'aps-heatmap',
    type: 'heatmap',
    source: 'aps-data',
    maxzoom: 18,
    filter: ['==', ['get', 'hasReading'], true],
    paint: {
      'heatmap-weight': ['interpolate', ['linear'], ['get', 'rssi'], -100, 0, -40, 1],
      'heatmap-intensity': ['interpolate', ['linear'], ['zoom'], 11, 1, 15, 3],
      /*
        One hue, rising in lightness. It was a rainbow ending in red, on a map
        where red already means a HIGH-risk radio and the app's own signal scale
        runs green (strong) to red (weak) -- so the strongest signal was painted
        in the colour that means both "dangerous" and "weak". Brighter now means
        only "more, and stronger". Slate rather than a brand colour, so the
        severity colours of the marks and the blue track keep their meaning on
        top of it.
      */
      'heatmap-color': ['interpolate', ['linear'], ['heatmap-density'],
        0, 'rgba(148, 163, 184, 0)', 0.2, '#334155', 0.45, '#64748b', 0.7, '#cbd5e1', 1, '#f8fafc'],
      'heatmap-radius': ['interpolate', ['linear'], ['zoom'], 11, 15, 15, 30],
      'heatmap-opacity': 0.8,
    },
  }, map.getLayer(beforeId) ? beforeId : undefined);
}

/**
 * 3D terrain, and the symbol layers it forces off.
 *
 * Skipped entirely while the basemap is degraded: the terrain tiles are remote
 * too, so requesting them when the network is already known to be unavailable
 * only produces more failed requests.
 *
 * Hiding the symbol layers is not cosmetic -- MapLibre warns "Too many glyphs"
 * and drops labels unpredictably in 3D, so they are turned off deliberately
 * rather than left to fail.
 *
 * The basemap's symbol layers only. The access-point marks are symbol layers
 * too, and they draw images rather than glyphs, so the reason above does not
 * reach them -- and hiding them would turn 3D into a map with no access points.
 */
const OWN_SOURCES = new Set(['aps-data', 'ap-uncertainty', 'ap-mirror', 'ap-focus-readings']);

export function addTerrain(map: maplibregl.Map): void {
  if (!map.getSource('terrain')) {
    map.addSource('terrain', {
      type: 'raster-dem',
      tiles: [...MAP_TERRAIN_TILES],
      encoding: 'terrarium',
      tileSize: 256,
      maxzoom: 14,
    });
  }
  map.setTerrain({ source: 'terrain', exaggeration: 1.5 });

  const style = map.getStyle();
  if (style && style.layers) {
    for (const layer of style.layers) {
      if (layer.type !== 'symbol') continue;
      if (OWN_SOURCES.has(String((layer as { source?: unknown }).source ?? ''))) continue;
      try {
        map.setLayoutProperty(layer.id, 'visibility', 'none');
      } catch {
        // Some internal layers refuse a layout property; losing one label is not
        // worth failing the whole registration for.
      }
    }
  }
}
