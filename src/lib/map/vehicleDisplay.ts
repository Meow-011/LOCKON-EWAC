/**
 * Where the live map draws the vehicle, which way it points, and how the map
 * zooms while it follows it.
 *
 * Display only. Nothing here decides what is recorded: the track, `gps_logs` and
 * the localizer's baseline are fed from the engine's fixes in
 * `src/lib/engineEvents/survey.ts`, and none of this reaches them. What it
 * decides is what the operator sees while standing still, which was a car that
 * hopped, span and slid under a zoom.
 *
 * Three causes, one symptom ("zooming in or out makes the car move while I'm
 * parked"):
 *
 *   * The accepted position (`engineStore.setGpsFix`, gated by `gpsStepFloorM`)
 *     still steps past the floor now and then on a parked receiver -- the floor
 *     is one sigma of the fix's stated error, and scatter crosses one sigma
 *     routinely. Each of those was a hop.
 *   * The heading came with every accepted step, and an NMEA RMC sentence with
 *     no course is read as 0 -- so a hop also turned the car to face north.
 *   * MapLibre zooms a scroll wheel at the pointer, which moves the car off the
 *     centre, and the next fix eased the map back under it: a slide.
 *
 * The first two are the pure rules below. The third is `applyFollowZoom`.
 */
import { metresBetween } from '../localization';

export type LonLat = [number, number];

/**
 * Below this, the receiver's course over ground is not believed.
 *
 * Course over ground is the direction of the last second's movement, and at a
 * standstill that is the direction of the receiver's own noise. 5 km/h is a
 * brisk walk: anything slower than that is either parked, creeping in traffic or
 * walking, and in all three the last heading from real movement is the better
 * statement of where the vehicle points. Also the speed that releases the
 * stationary hold below, so "moving" is one number.
 */
export const HEADING_MIN_SPEED_KMH = 5;

/** Under this, a fix's speed says the vehicle is stopped. */
export const STILL_SPEED_KMH = 2;

/**
 * How long the speed has to stay under `STILL_SPEED_KMH` before the displayed
 * position is held.
 *
 * Three fixes at the receiver's 1 Hz. A vehicle that is really moving does not
 * report under 2 km/h three times running, and one slow reading at a junction
 * or a noisy dip does not start a hold. It is also short enough that the hops,
 * which come every few seconds on a mediocre fix, are caught almost at once.
 */
export const STILL_AFTER_MS = 3_000;

/**
 * How far the accepted position has to be from the held one, in floors, before
 * the hold lets go without a speed reading to say so.
 *
 * The floor (`gpsStepFloorM`) is one sigma of the fix's error, which is why a
 * parked receiver crosses it every few fixes. Twice that is well outside the
 * scatter of a stopped receiver on the same fix quality, and still small enough
 * -- 10 m on a good fix -- that a vehicle rolled forward with its speed reading
 * stuck low shows up within a car length or two.
 */
export const HOLD_RELEASE_FLOORS = 2;

const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);

/**
 * The heading to draw: the reported one while moving, otherwise the last drawn.
 *
 * `reported` is the store's accepted heading, which already changes only on a
 * step past the floor -- but a parked receiver crosses the floor, and that step
 * came with a course over ground that was noise (or 0, for a sentence with no
 * course). With no speed reported at all the accepted heading is taken as it
 * is, because holding it then would freeze the icon for the whole drive on a
 * receiver that never says how fast it is going.
 *
 * Null until something worth drawing has been seen; the marker draws that as
 * north, which is what it did before.
 */
export function displayHeading(
  reported: number | null | undefined,
  speedKmh: number | null | undefined,
  previous: number | null,
): number | null {
  if (!finite(reported)) return previous;
  if (finite(speedKmh) && speedKmh < HEADING_MIN_SPEED_KMH) return previous;
  return ((reported % 360) + 360) % 360;
}

/** The hold's state between fixes. */
export interface VehicleHold {
  /** Where the vehicle is drawn, or null with no fix. */
  shown: LonLat | null;
  /** Whether `shown` is being held against a stopped vehicle's scatter. */
  held: boolean;
  /** When the speed went under `STILL_SPEED_KMH` and stayed there (ms), or null. */
  slowSince: number | null;
}

export const VEHICLE_HOLD_START: VehicleHold = { shown: null, held: false, slowSince: null };

/**
 * One step of the stationary hold: where to draw the vehicle after this fix.
 *
 * Driven by changes, not by a timer. It is run whenever the accepted position,
 * the speed or the HDOP changes, and `now` is the wall clock at that moment. A
 * speed that stays under the threshold without changing produces no step, but
 * then nothing that could move the car has changed either; the next change --
 * the hop this exists to stop -- is measured against the time the slow speed
 * began, which is still correct.
 *
 * Entering the hold keeps the position the vehicle was drawn at while it slowed,
 * not the one in hand: the step that starts the hold is usually the hop.
 *
 * Released by a speed of `HEADING_MIN_SPEED_KMH` or more, or by the accepted
 * position moving `HOLD_RELEASE_FLOORS` floors from the held one. A receiver
 * that reports no speed never enters the hold -- there is no evidence it has
 * stopped -- and the accepted-position floor is all that applies to it, as
 * before.
 */
export function stepVehicleHold(
  prev: VehicleHold,
  input: { at: LonLat | null; speedKmh: number | null | undefined; floorM: number; now: number },
): VehicleHold {
  const { at, speedKmh, floorM, now } = input;
  if (!at) return VEHICLE_HOLD_START;
  const speed = finite(speedKmh) ? speedKmh : null;
  const slow = speed !== null && speed < STILL_SPEED_KMH;
  const slowSince = slow ? (prev.slowSince ?? now) : null;
  const holding = prev.shown !== null
    && (prev.held || (slow && now - (slowSince as number) >= STILL_AFTER_MS));
  if (holding) {
    const held = prev.shown as LonLat;
    const fast = speed !== null && speed >= HEADING_MIN_SPEED_KMH;
    const far = metresBetween(held[0], held[1], at[0], at[1]) >= HOLD_RELEASE_FLOORS * floorM;
    if (!fast && !far) return { shown: held, held: true, slowSince };
  }
  return { shown: at, held: false, slowSince };
}

/** The three handlers `applyFollowZoom` sets, as MapLibre's map carries them. */
export interface FollowZoomTarget {
  scrollZoom: { enable(options?: { around: 'center' }): void; disable(): void };
  touchZoomRotate: { enable(options?: { around: 'center' }): void; disable(): void };
  doubleClickZoom: { enable(): void; disable(): void };
}

/**
 * Zoom around the vehicle while following it, at the pointer otherwise.
 *
 * While following, the vehicle is the centre of the map, so a zoom around the
 * centre is a zoom around the vehicle and it stays put. MapLibre's default is to
 * zoom at the pointer, which moved the car off the centre until the next fix
 * eased the map back -- the slide.
 *
 * Disabled first: `ScrollZoomHandler.enable` returns at once when the handler is
 * already enabled, so `enable({ around: 'center' })` on its own would change
 * nothing. The double-click handler has no such option and always zooms at the
 * point clicked, so while following it is switched off and MapView zooms on
 * `dblclick` itself (`followDoubleClickZoom`).
 */
export function applyFollowZoom(map: FollowZoomTarget, following: boolean): void {
  map.scrollZoom.disable();
  map.touchZoomRotate.disable();
  if (following) {
    map.scrollZoom.enable({ around: 'center' });
    map.touchZoomRotate.enable({ around: 'center' });
    map.doubleClickZoom.disable();
  } else {
    map.scrollZoom.enable();
    map.touchZoomRotate.enable();
    map.doubleClickZoom.enable();
  }
}

/** The zoom a double click asks for, as MapLibre's own handler does: in, or out with Shift. */
export function followDoubleClickZoom(zoom: number, shiftKey: boolean): number {
  return zoom + (shiftKey ? -1 : 1);
}

/** Whether two drawn positions are the same point. */
export function sameLonLat(a: LonLat | null, b: LonLat | null): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return a[0] === b[0] && a[1] === b[1];
}
