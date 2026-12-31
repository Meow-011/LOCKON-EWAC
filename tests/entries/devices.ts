/**
 * Bundle entry for networks and devices.
 *
 * `devices.ts` pools readings through the localizer, and the tests build those
 * readings with the localizer's own radio model and check the result with its
 * estimator, so both come from this one bundle: the copy that pools is the copy
 * that checks.
 */
export * from '../../src/lib/devices';
export {
  estimateLocation,
  expectedRssi,
  historyFromReadings,
  mPerDegLon,
  M_PER_DEG_LAT,
  DEVICE_GATE_FLOOR_M,
  DEVICE_LA_LAST_OCTET_WINDOW,
  DEVICE_PREFIX_OCTETS,
  LOCALIZATION_VERSION,
  describeLocalizationMethodology,
} from '../../src/lib/localization';
export { estimateFields } from '../../src/lib/estimateFields';
export { positionCodes } from '../../src/lib/report/positionCodes';
export { apPopupFacts, apPopupHtml } from '../../src/lib/map/popups';
export { routeAdvice } from '../../src/lib/routeAdvice';
export { groupUnresolved, mergeNearbyGroups, unresolvedGroupTitle } from '../../src/lib/map/unresolvedGroups';
