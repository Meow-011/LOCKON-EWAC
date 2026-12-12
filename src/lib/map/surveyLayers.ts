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
 * the live map has every ring on screen at once and leaves the widest out, while
 * the report has an OFF / HOVER / ALL control and can afford a fill. Nor does it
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

/** Where the dots sit relative to everything else, by layer id. */
export const AP_LAYERS = ['aps-low-risk', 'aps-high-risk'] as const;

/**
 * The track the receiver actually travelled.
 *
 * One line. There was a 4px line with a 12px blurred copy beneath it at 0.2
 * opacity, which on a dark basemap spread the route into a soft band several
 * times its own width -- a width that means nothing, on a map whose entire
 * subject is where things are.
 */
export function addTrackLayers(map: maplibregl.Map): void {
  if (!map.getSource('gps-path')) {
    map.addSource('gps-path', {
      type: 'geojson',
      data: {
        type: 'Feature',
        properties: {},
        geometry: { type: 'LineString', coordinates: [] },
      },
    });
  }
  if (!map.getLayer('gps-path-line')) {
    map.addLayer({
      id: 'gps-path-line',
      type: 'line',
      source: 'gps-path',
      layout: { 'line-join': 'round', 'line-cap': 'round' },
      paint: {
        'line-color': '#38bdf8',   // neon-400
        'line-width': 3,
        'line-opacity': 0.9,
      },
    });
  }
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
  Dot size follows the zoom. It was a flat 5 / 7 px: at city zoom a few hundred
  radios stacked into one blot, and at street zoom, where an operator is
  deciding which building to walk to, the dots were at their smallest relative
  to the map. The two sizes meet the old values at about zoom 14.5, and the
  high-risk dot stays the larger at every zoom.
*/
const DOT_RADIUS_LOW: maplibregl.ExpressionSpecification =
  ['interpolate', ['linear'], ['zoom'], 10, 2.5, 13, 4, 16, 6, 19, 9];
const DOT_RADIUS_HIGH: maplibregl.ExpressionSpecification =
  ['interpolate', ['linear'], ['zoom'], 10, 3.5, 13, 5.5, 16, 8, 19, 11];

/** Which dots each layer draws. Exported so the report's replay can narrow them and put them back. */
export const AP_LAYER_FILTERS: Record<(typeof AP_LAYERS)[number], maplibregl.FilterSpecification> = {
  'aps-low-risk': ['!=', ['get', 'isHighRisk'], true],
  'aps-high-risk': ['==', ['get', 'isHighRisk'], true],
};

/*
  Focus on one access point.

  Selecting an access point on either map fades every other dot to
  `FOCUS_FADE`, rings the selected one in white and draws it larger, and draws
  the places it was heard from. All of it is paint, a filter or a small source
  of its own: the access-point source, which can hold ten thousand features, is
  never rebuilt for a change of focus.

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

const DOT_BASE: Record<DotLayer, { color: string; stroke: string; radius: maplibregl.ExpressionSpecification; heatRadius: number; opacity: number; heatOpacity: number; strokeWidth: number }> = {
  'aps-low-risk': { color: '#10b981', stroke: '#064e3b', radius: DOT_RADIUS_LOW, heatRadius: 2, opacity: 0.6, heatOpacity: 0.2, strokeWidth: 1 },
  'aps-high-risk': { color: '#ef4444', stroke: '#7f1d1d', radius: DOT_RADIUS_HIGH, heatRadius: 3, opacity: 0.9, heatOpacity: 0.4, strokeWidth: 1.5 },
};

/** Pixels added to the focused dot's radius, at every zoom. */
const FOCUS_GROW = 4;

/**
 * The paint of one dot layer, unfocused or focused on `focus`.
 *
 * The radius follows the zoom, and MapLibre allows `['zoom']` only as the input
 * of a top-level `interpolate`, so the focused case goes inside each stop rather
 * than around the whole expression.
 */
export function apDotPaint(layer: DotLayer, heatmap: boolean, focus: string | null = null): Record<string, unknown> {
  const b = DOT_BASE[layer];
  const radius = heatmap ? b.heatRadius : b.radius;
  const strokeWidth = heatmap ? 0 : b.strokeWidth;
  const opacity = heatmap ? b.heatOpacity : b.opacity;
  if (focus === null) {
    return {
      'circle-color': b.color,
      'circle-radius': radius,
      'circle-opacity': opacity,
      'circle-stroke-width': strokeWidth,
      'circle-stroke-color': b.stroke,
      'circle-stroke-opacity': 1,
    };
  }
  const is = isBssid(focus);
  const grown = typeof radius === 'number'
    ? ['case', is, radius + FOCUS_GROW, radius]
    : (radius as unknown[]).map((v, i) => (i >= 3 && i % 2 === 0 ? ['case', is, (v as number) + FOCUS_GROW, v] : v));
  return {
    'circle-color': b.color,
    'circle-radius': grown,
    'circle-opacity': ['case', is, 1, FOCUS_FADE],
    'circle-stroke-width': ['case', is, 3, strokeWidth],
    'circle-stroke-color': ['case', is, '#f8fafc', b.stroke],
    'circle-stroke-opacity': ['case', is, 1, FOCUS_FADE],
  };
}

/** Fade every dot but `focus`, or with null put them all back. Paint only. */
export function applyApFocus(map: maplibregl.Map, focus: string | null, heatmap: boolean): void {
  for (const id of AP_LAYERS) {
    if (!map.getLayer(id)) continue;
    for (const [prop, value] of Object.entries(apDotPaint(id, heatmap, focus))) {
      map.setPaintProperty(id, prop as any, value as any);
    }
  }
}

export function addApLayers(map: maplibregl.Map, { heatmap }: { heatmap: boolean }): void {
  if (!map.getLayer('aps-low-risk')) {
    map.addLayer({
      id: 'aps-low-risk',
      type: 'circle',
      source: 'aps-data',
      filter: AP_LAYER_FILTERS['aps-low-risk'],
      paint: apDotPaint('aps-low-risk', heatmap) as any,
    });
  }
  if (!map.getLayer('aps-high-risk')) {
    map.addLayer({
      id: 'aps-high-risk',
      type: 'circle',
      source: 'aps-data',
      filter: AP_LAYER_FILTERS['aps-high-risk'],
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
        only "more, and stronger". Slate rather than a brand colour, so the green
        and red dots and the blue track keep their meaning on top of it.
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
 */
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
      try {
        map.setLayoutProperty(layer.id, 'visibility', 'none');
      } catch {
        // Some internal layers refuse a layout property; losing one label is not
        // worth failing the whole registration for.
      }
    }
  }
}
