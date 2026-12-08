/**
 * Send a GeoJSON source only what changed.
 *
 * The live map rebuilt both of its sources from every access point on every
 * batch and handed the whole lot to MapLibre's worker with `setData`. The
 * building is cheap; the hand-over is not. Each uncertainty ring is a ~48-vertex
 * polygon, so at 5,000 access points one batch was 12 MB of GeoJSON cloned to
 * the worker and re-tiled there, and at 10,000 it was 24 MB -- every few
 * seconds, for a survey in which most radios had not moved since the last one.
 * Measured at ~80 ms and ~150 ms of main-thread serialisation alone.
 *
 * `GeoJSONSource.updateData` takes a diff instead. This keeps one signature per
 * feature id and turns the next full set into the smallest diff that produces
 * it: features whose signature changed or that are new go in `add` (the worker
 * replaces a feature whose id it already holds), and ids that disappeared go in
 * `remove`. Past `FULL_REPLACE_SHARE` changed, one `setData` is cheaper than a
 * diff and is used instead.
 *
 * `updateData` requires every feature in the source to carry a unique id. The
 * caller provides them; a duplicate makes this fall back to full replacement for
 * that source for good, because a diff against duplicated ids is undefined.
 */
import type { GeoJSONSourceDiff } from 'maplibre-gl';
import type { Feature as GeoFeature, FeatureCollection } from 'geojson';

type Feature = GeoFeature;
type Id = string | number;

export type SourcePlan =
  | { kind: 'full'; data: FeatureCollection }
  | { kind: 'diff'; diff: GeoJSONSourceDiff; changed: number }
  | { kind: 'none' };

/** Past this share of features changed, one replacement is cheaper than a diff. */
export const FULL_REPLACE_SHARE = 0.5;

const point = (c: number[]) => `${c[0]},${c[1]}`;

/**
 * What a feature looks like, cheaply. Properties in full (they are small); for a
 * polygon, its vertex count and two vertices, which for a ring generated from a
 * centre and a radius identify both -- the full outline would cost as much to
 * stringify as the hand-over this exists to avoid.
 */
export function featureSignature(f: Feature): string {
  const g = f.geometry as any;
  let geometry: string;
  switch (g?.type) {
    case 'Point':
      geometry = point(g.coordinates);
      break;
    case 'LineString':
      geometry = g.coordinates.map(point).join(';');
      break;
    case 'Polygon': {
      const ring: number[][] = g.coordinates?.[0] ?? [];
      geometry = ring.length
        ? `${ring.length}:${point(ring[0])}:${point(ring[Math.floor(ring.length / 4)])}`
        : 'empty';
      break;
    }
    default:
      geometry = JSON.stringify(g ?? null);
  }
  return `${geometry}|${JSON.stringify(f.properties ?? null)}`;
}

const collection = (features: Feature[]): FeatureCollection =>
  ({ type: 'FeatureCollection', features });

export class FeatureLedger {
  private sigs = new Map<Id, string>();
  private owner: unknown = null;
  private diffable = true;

  /**
   * Plan the update that turns what `owner` (the source) last received into
   * `features`. A different owner -- the source was recreated, e.g. by a style
   * switch -- always gets a full replacement.
   */
  plan(owner: unknown, features: Feature[]): SourcePlan {
    const next = new Map<Id, string>();
    let duplicate = false;
    for (const f of features) {
      const id = f.id;
      if (id === undefined || id === null || next.has(id)) {
        duplicate = true;
        break;
      }
      next.set(id, featureSignature(f));
    }

    if (owner !== this.owner) {
      this.owner = owner;
      this.diffable = !duplicate;
      this.sigs = duplicate ? new Map() : next;
      return { kind: 'full', data: collection(features) };
    }
    if (duplicate || !this.diffable) {
      this.diffable = false;
      this.sigs = new Map();
      return { kind: 'full', data: collection(features) };
    }

    const add: Feature[] = [];
    for (const f of features) {
      if (this.sigs.get(f.id as Id) !== next.get(f.id as Id)) add.push(f);
    }
    const remove: Id[] = [];
    for (const id of this.sigs.keys()) if (!next.has(id)) remove.push(id);
    this.sigs = next;

    const changed = add.length + remove.length;
    if (changed === 0) return { kind: 'none' };
    if (changed > Math.max(1, features.length) * FULL_REPLACE_SHARE) {
      return { kind: 'full', data: collection(features) };
    }
    return { kind: 'diff', diff: { remove, add }, changed };
  }

  /** Forget everything, so the next plan is a full replacement. */
  reset(): void {
    this.owner = null;
    this.sigs = new Map();
    this.diffable = true;
  }
}
