/**
 * The access-point fields a location estimate fills, in one place.
 *
 * A survey reaches an archive two ways: live, from `missionStore`, and replayed
 * from SQLite by `wardrivingDB.getMissionData`. Each used to copy the fields off
 * the estimate by hand, and the two lists drifted three times: first
 * `location_mode_error_m` and the mirror candidate, then `location_resolved`,
 * then `location_notes` and the along/cross-track spread, which only the replay
 * set. Each time one mission produced two different documents depending on
 * which way it was read. A live archive printed no position caveats at all
 * ("only 2 sightings", "this position is a lower bound") because the notes never
 * left the estimate.
 *
 * Both paths now spread this, so a field added here reaches both.
 */
import type { LocationEstimate } from './localization';

export interface EstimateFields {
  location_method: LocationEstimate['method'] | undefined;
  location_resolved: boolean;
  /**
   * True when the transmitter travelled with the receiver (`detectMovingWithRig`),
   * or was heard at places too far apart for one fixed transmitter
   * (`detectHeardApart`, with `location_apart`).
   */
  location_moving: boolean;
  /** True when it was heard at places too far apart for one fixed transmitter. */
  location_apart: boolean;
  /**
   * True when it was placed, but heard strongly at two groups of places whose
   * readings each point to a transmitter of their own (`detectTwoGroups`).
   */
  location_two_groups: boolean;
  /** True when the position pooled every network of this one's device (`resolveDevices`). */
  location_pooled: boolean;
  location_confidence: number | null;
  location_error_m: number | null;
  location_mode_error_m: number | null;
  location_mirror_lat: number | null;
  location_mirror_lon: number | null;
  location_mirror_distance_m: number | null;
  geometry_cross_track_m: number | null;
  geometry_along_track_m: number | null;
  geometry_ambiguous: 0 | 1;
  location_notes: string | null;
}

/**
 * The fields for `estimate`, or the "never estimated" values for null.
 *
 * Null is an access point with no positioned sighting yet: nothing was
 * estimated, so nothing is claimed unresolved either.
 */
export function estimateFields(estimate: LocationEstimate | null): EstimateFields {
  return {
    location_method: estimate?.method ?? undefined,
    // False only when the geometry could not constrain a position at all. The
    // map and the report draw those differently rather than letting an
    // unconstrained guess sit among measured positions looking like them.
    location_resolved: estimate ? estimate.resolved !== false : true,
    // A hotspot in the car: no position at all, and said so by name rather than
    // left to read as a survey that did not move far enough.
    location_moving: estimate?.moving === true,
    // Said differently from the hotspot in the car: it was not in the car.
    location_apart: estimate?.apart === true,
    // Placed, and said to be in doubt: it may be two radios with one address.
    location_two_groups: estimate?.twoGroups === true,
    // Placed from the readings of every network its device broadcasts, not its
    // own alone. False whenever its own estimate is applied, so a live update
    // after an archive-time pooling cannot keep a stale flag.
    location_pooled: typeof estimate?.pooledWith === 'number',
    location_confidence: estimate?.confidence ?? null,
    location_error_m: estimate?.errorRadiusM ?? null,
    location_mode_error_m: estimate?.modeRadiusM ?? null,
    location_mirror_lat: estimate?.mirrorCandidate?.lat ?? null,
    location_mirror_lon: estimate?.mirrorCandidate?.lon ?? null,
    location_mirror_distance_m: estimate?.mirrorDistanceM ?? null,
    geometry_cross_track_m: estimate?.geometry.crossTrackM ?? null,
    geometry_along_track_m: estimate?.geometry.alongTrackM ?? null,
    geometry_ambiguous: estimate?.geometry.mirrorAmbiguous ? 1 : 0,
    location_notes: estimate ? JSON.stringify(estimate.notes) : null,
  };
}
