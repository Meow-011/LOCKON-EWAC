/**
 * Where to draw the access points of one unlocated group when it is spread out.
 *
 * A survey taken without moving cannot place anything: every estimate collapses
 * onto the receiver, so the live map groups those radios into one counted marker
 * per spot. SPREAD fans a group out so each radio can be clicked -- but its
 * position is still unknown, so the dots are laid out on rings at fixed *pixel*
 * distances around the spot, never at map coordinates. However far the map is
 * zoomed they stay the same distance apart, which is the visual statement that
 * the arrangement means nothing geographically.
 *
 * Rings fill from the inside out, starting at the top and going clockwise; each
 * ring holds as many dots as fit at `SPACING_PX` along its circumference, and the
 * last one spaces its remainder evenly.
 */
export const FIRST_RING_PX = 34;
export const RING_STEP_PX = 24;
export const SPACING_PX = 22;

export interface Offset { x: number; y: number }

export function spreadOffsets(count: number): Offset[] {
  const out: Offset[] = [];
  let ring = 0;
  while (out.length < count) {
    const radius = FIRST_RING_PX + ring * RING_STEP_PX;
    const capacity = Math.max(6, Math.floor((2 * Math.PI * radius) / SPACING_PX));
    const here = Math.min(capacity, count - out.length);
    for (let i = 0; i < here; i++) {
      const angle = -Math.PI / 2 + (2 * Math.PI * i) / here;
      out.push({
        x: Math.round(radius * Math.cos(angle) * 10) / 10,
        y: Math.round(radius * Math.sin(angle) * 10) / 10,
      });
    }
    ring += 1;
  }
  return out;
}

/** The radius, in pixels, that a spread group of `count` dots reaches. */
export function spreadRadius(count: number): number {
  const offsets = spreadOffsets(count);
  return offsets.reduce((r, o) => Math.max(r, Math.hypot(o.x, o.y)), 0);
}
