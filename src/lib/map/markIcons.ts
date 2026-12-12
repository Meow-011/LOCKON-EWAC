/**
 * The four mark shapes, as images a MapLibre symbol layer can tint.
 *
 * A circle layer draws circles and nothing else, so a triangle, a diamond and a
 * square mean a symbol layer, and a symbol layer draws images. Each shape is
 * registered once per style as a **signed distance field** (`sdf: true`): one
 * grey image per shape that MapLibre colours at draw time from `icon-color`,
 * so five severities times four shapes is four images, not twenty, and the
 * colour stays a paint property a focus change can set without touching the
 * source.
 *
 * Computed into a byte array rather than drawn on a canvas. The distance to each
 * shape's edge is a closed formula, so there is nothing a canvas would add -- and
 * jsdom has no canvas context, so drawing one would have put the image code
 * beyond the reach of the component tests.
 *
 * The encoding is MapLibre's own for glyphs: the alpha channel holds
 * `0.75 - d / 8`, where `d` is the distance in pixels outside the edge (negative
 * inside). 0.75 is the edge, and the six pixels beyond it are the room a halo
 * has to be drawn in -- see `icon-halo-width` in `surveyLayers.ts`.
 */
import type * as maplibregl from 'maplibre-gl';

import { AP_SHAPES, type ApShape } from '../apMarks';

/** Width and height of every mark image, in pixels. */
export const MARK_ICON_PX = 48;
/**
 * A mark's nominal radius at `icon-size` 1, in image pixels. The layers size
 * marks as `radius / MARK_ICON_RADIUS`, so a size of 0.6 is a 6 px mark.
 */
export const MARK_ICON_RADIUS = 10;
/** Half the width of a hollow mark's outline, in image pixels. */
const HOLLOW_HALF_WIDTH = 1.5;
/** How many pixels of distance the alpha channel spans either side: MapLibre's `SDF_PX`. */
const SDF_PX = 8;

const PREFIX = 'ap-mark-';

/** The image a shape is registered under, filled or hollow. */
export function markIconName(shape: ApShape, hollow = false): string {
  return `${PREFIX}${shape}${hollow ? '-hollow' : ''}`;
}

/** `icon-image` for a feature carrying `shape`; a feature without one is a circle. */
export function markIconExpression(hollow = false): maplibregl.ExpressionSpecification {
  const shape: maplibregl.ExpressionSpecification = ['coalesce', ['get', 'shape'], 'circle'];
  return hollow ? ['concat', PREFIX, shape, '-hollow'] : ['concat', PREFIX, shape];
}

/**
 * Signed distance from (x, y) to the edge of `shape`, negative inside. y points
 * down, as in the image.
 *
 * The sizes are chosen so the four read as the same weight rather than the same
 * bounding box: a triangle as wide as a circle looks smaller than it, a square
 * as wide looks larger.
 */
export function shapeDistance(shape: ApShape, x: number, y: number, r = MARK_ICON_RADIUS): number {
  switch (shape) {
    case 'square':
      return boxDistance(x, y, r * 0.86);
    case 'diamond':
      return boxDistance((x + y) / Math.SQRT2, (x - y) / Math.SQRT2, r * 0.86);
    case 'triangle': {
      // Inigo Quilez's equilateral triangle, centred on its centroid and
      // pointing up. `h` is half the side.
      const k = Math.sqrt(3);
      const h = r * 1.25;
      let px = Math.abs(x) - h;
      let py = -y + h / k;
      if (px + k * py > 0) {
        const nx = (px - k * py) / 2;
        const ny = (-k * px - py) / 2;
        px = nx;
        py = ny;
      }
      px -= Math.min(Math.max(px, -2 * h), 0);
      return -Math.hypot(px, py) * Math.sign(py);
    }
    default:
      return Math.hypot(x, y) - r;
  }
}

function boxDistance(x: number, y: number, half: number): number {
  const qx = Math.abs(x) - half;
  const qy = Math.abs(y) - half;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0);
}

export interface MarkImage { width: number; height: number; data: Uint8Array }

const cache = new Map<string, MarkImage>();

/** One shape's distance field, as RGBA bytes with the field in alpha. */
export function markSdf(shape: ApShape, hollow = false): MarkImage {
  const name = markIconName(shape, hollow);
  const hit = cache.get(name);
  if (hit) return hit;
  const n = MARK_ICON_PX;
  const data = new Uint8Array(n * n * 4);
  const half = n / 2;
  for (let row = 0; row < n; row++) {
    for (let col = 0; col < n; col++) {
      const d0 = shapeDistance(shape, col + 0.5 - half, row + 0.5 - half);
      // A hollow mark is the band either side of the filled one's edge.
      const d = hollow ? Math.abs(d0) - HOLLOW_HALF_WIDTH : d0;
      const a = Math.min(1, Math.max(0, 0.75 - d / SDF_PX));
      const i = (row * n + col) * 4;
      data[i] = 255;
      data[i + 1] = 255;
      data[i + 2] = 255;
      data[i + 3] = Math.round(a * 255);
    }
  }
  const image = { width: n, height: n, data };
  cache.set(name, image);
  return image;
}

/** Maps already listening for a mark image they lost. */
const watched = new WeakSet<object>();

/**
 * Register every mark image on `map`, filled and hollow, if it is not there.
 *
 * Idempotent, like everything `surveyLayers.ts` calls: a style swap -- a
 * basemap switch, the offline fallback -- drops the images with the layers, and
 * both maps re-register on `styledata`, so this runs again from `addApLayers`.
 * `styleimagemissing` is the second net, for a style that comes back with the
 * layers but not the images.
 */
export function addMarkImages(map: maplibregl.Map): void {
  for (const { shape } of AP_SHAPES) {
    for (const hollow of [false, true]) {
      const name = markIconName(shape, hollow);
      if (!map.hasImage(name)) map.addImage(name, markSdf(shape, hollow), { sdf: true, pixelRatio: 1 });
    }
  }
  if (watched.has(map)) return;
  watched.add(map);
  map.on('styleimagemissing', (e: { id?: unknown }) => {
    const id = typeof e?.id === 'string' ? e.id : '';
    if (!id.startsWith(PREFIX)) return;
    const hollow = id.endsWith('-hollow');
    const shape = id.slice(PREFIX.length, hollow ? -'-hollow'.length : undefined) as ApShape;
    if (!AP_SHAPES.some(r => r.shape === shape) || map.hasImage(id)) return;
    map.addImage(id, markSdf(shape, hollow), { sdf: true, pixelRatio: 1 });
  });
}
