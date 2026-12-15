/**
 * Bundle entry for the route's drawing rules and the GPS settling gate.
 *
 * Together because the gate restarts on the same dropout threshold the line is
 * broken by (`GAP_THRESHOLD_SECONDS` in `track.ts`), and a test of one should
 * see the copy the other uses rather than a second one that could disagree.
 */
export * from '../../src/lib/track';
export * from '../../src/lib/gpsSettling';
export { trackArrows } from '../../src/lib/map/trackDecor';
export { metresBetween } from '../../src/lib/localization';
export { redrawThrottle } from '../../src/lib/map/redrawThrottle';
