/**
 * The popups both survey maps open on an access point.
 *
 * Four copies of one popup lived in two components: the dashboard's hover and
 * selection popups, and the Reports map's hover and focus popups. They drifted
 * the way copies do. The Reports popup printed " dBm" for a missing reading
 * until it was fixed there by hand, stated an ambiguity without the distance
 * that says what it costs, and never said that an unresolved position was not
 * a position at all; the dashboard's selection popup once said less than its
 * hover popup about the same radio.
 *
 * One builder now, fed the same facts from a record or from a map feature.
 * Everything interpolated goes through `escapeHtml`: MapLibre's `setHTML`
 * assigns to innerHTML, and an SSID is chosen by whoever owns the access point.
 */
import { escapeHtml, HIDDEN_SSID_LABEL, visibleText } from '../html';
import { finiteNumber } from '../numbers';
import { isHighRiskAp } from '../apRisk';
import { severityClasses } from '../severityStyle';
import {
  apMirror,
  formatCoord,
  formatErrorRadius,
  formatMetres,
  isHeardApart,
  isHeardAtTwoGroups,
  isHeardFromTwoPlaces,
  isMirrorAmbiguous,
  isMovingWithRig,
  locationMethodLabel,
} from '../position';
import { deviceShareLabel, hiddenSiblingLabel, isPlacedWithDevice, PLACED_WITH_DEVICE_LABEL } from '../devices';

/**
 * What a popup says about one access point.
 *
 * Also the property names a map feature carries, so a hover handler can pass
 * `feature.properties` straight in. MapLibre serialises feature properties
 * through the style: an absent key and a null one look the same on the way out,
 * and a boolean can come back as the string "true".
 */
export interface ApPopupFacts {
  ssid?: unknown;
  bssid?: unknown;
  rssi?: unknown;
  vendor?: unknown;
  encryption?: unknown;
  isHighRisk?: unknown;
  /** The rule set's worst severity, where the map has it. */
  severity?: unknown;
  locationMethod?: unknown;
  locationErrorM?: unknown;
  ambiguous?: unknown;
  mirrorDistanceM?: unknown;
  /** Placed, but heard at two groups of places that may be two radios (`isHeardAtTwoGroups`). */
  twoGroups?: unknown;
  resolved?: unknown;
  /** Unresolved, and heard from only two places (`isHeardFromTwoPlaces`): marked at the middle of them. */
  twoPlaces?: unknown;
  /** Travelled with the receiver (`isMovingWithRig`): no position at all. */
  moving?: unknown;
  /** With `moving`: heard at places too far apart for one fixed transmitter (`isHeardApart`). */
  apart?: unknown;
  /** "1 of 3 networks on this device" (`deviceShareLabel`), or null. */
  deviceShare?: unknown;
  /** "hidden network on the same device as <SSID>" (`hiddenSiblingLabel`), or null. */
  hiddenSibling?: unknown;
  /** Placed from its device's readings (`isPlacedWithDevice`). With `twoGroups`, from the other networks' alone. */
  pooled?: unknown;
  /**
   * The widest ring this map draws, where it has a limit (the live map's
   * `RING_LIMIT_M`). A radius over it is said to be too wide to draw, so an
   * access point with no ring under the cursor is not read as a precise one.
   * Absent on the report's map, which draws every radius it is asked for.
   */
  ringLimitM?: unknown;
}

const truthy = (v: unknown) => v === true || v === 'true';

/** The facts for an archived or live AP record. */
export function apPopupFacts(ap: any, simulated: boolean, severity?: string): ApPopupFacts {
  return {
    ssid: ap?.ssid,
    bssid: ap?.bssid,
    rssi: ap?.rssi,
    vendor: ap?.vendor,
    encryption: ap?.encryption,
    isHighRisk: isHighRiskAp(ap, simulated),
    severity,
    locationMethod: ap?.location_method ?? null,
    locationErrorM: finiteNumber(ap?.location_error_m),
    ambiguous: isMirrorAmbiguous(ap),
    mirrorDistanceM: apMirror(ap)?.distanceM ?? null,
    twoGroups: isHeardAtTwoGroups(ap),
    resolved: ap?.location_resolved !== false,
    twoPlaces: isHeardFromTwoPlaces(ap),
    moving: isMovingWithRig(ap),
    apart: isHeardApart(ap),
    ...apDeviceFacts(ap),
  };
}

/**
 * The device facts alone, for a map feature that builds its other properties
 * itself. `?? null` for the same reason as the rest: MapLibre cannot tell an
 * absent key from a null one.
 */
export function apDeviceFacts(ap: any): Pick<ApPopupFacts, 'deviceShare' | 'hiddenSibling' | 'pooled'> {
  return {
    deviceShare: deviceShareLabel(ap) ?? null,
    hiddenSibling: hiddenSiblingLabel(ap) ?? null,
    pooled: isPlacedWithDevice(ap),
  };
}

/**
 * The estimator, the radius and the ambiguity, or the statement that there is no
 * position.
 *
 * A missing radius is printed as such: `formatErrorRadius` returns "no stated
 * radius" for null, which must not be rendered as a tight number or as a gap.
 */
export function positionQualifier(props: ApPopupFacts): string {
  /*
    An access point no estimator could place. Its coordinate is the receiver's
    own position, so a popup that looked like any other asserted a position the
    tool had refused to state.
  */
  /*
    A transmitter that travelled with the receiver: a hotspot in the car. Its
    mark is where it was heard best, which is wherever the car was; "drive past
    it to resolve" would be advice that can never work.
  */
  if (truthy(props.apart)) {
    return `
      <div class="mt-1.5 pt-1.5 border-t border-space-500/30 text-[9px] font-mono leading-snug">
        <div class="text-amber-400/90">HEARD TOO FAR APART (does not fit one fixed transmitter)</div>
        <div class="text-gray-400 mt-0.5">
          Heard at places too far apart, at the strengths read there, for one fixed
          access point of up to 1 W: a radio carried between the places, two radios
          with this address, or a long-range or elevated access point. Not placed;
          this mark is where it was heard best. Its findings stand.
        </div>
      </div>
    `;
  }
  if (truthy(props.moving)) {
    return `
      <div class="mt-1.5 pt-1.5 border-t border-space-500/30 text-[9px] font-mono leading-snug">
        <div class="text-amber-400/90">MOBILE DEVICE (moved with the survey vehicle)</div>
        <div class="text-gray-400 mt-0.5">
          Heard strongly from places too far apart for a fixed transmitter: a phone
          hotspot or a device in the vehicle. Not placed; this mark is where it was
          heard best. Its findings stand.
        </div>
      </div>
    `;
  }
  if (props.resolved === false || props.resolved === 'false') {
    return `
      <div class="mt-1.5 pt-1.5 border-t border-space-500/30 text-[9px] font-mono leading-snug">
        <div class="text-amber-400/90">POSITION UNRESOLVED</div>
        <div class="text-gray-400 mt-0.5">${truthy(props.twoPlaces)
          ? `
          Heard from only two places, too few for any estimator to run. This mark is
          the middle of the two, not where it is. Pass it again to resolve.`
          : `
          The receiver did not travel far enough for any estimator to run. This mark is
          where it was heard from, not where it is. Drive or walk past it to resolve.`}
        </div>
      </div>
    `;
  }

  const method = props.locationMethod
    ? `<span class="text-gray-500">${escapeHtml(locationMethodLabel(String(props.locationMethod)))}</span>`
    : '<span class="text-gray-500">estimator not recorded</span>';
  const radiusM = typeof props.locationErrorM === 'number' ? props.locationErrorM : null;
  const tooWide = radiusM !== null && typeof props.ringLimitM === 'number' && radiusM > props.ringLimitM;
  const radius = escapeHtml(formatErrorRadius(radiusM)) + (tooWide ? ', too wide to draw' : '');

  return `
    <div class="mt-1.5 pt-1.5 border-t border-space-500/30 text-[9px] font-mono leading-snug">
      <div class="flex items-center justify-between gap-2">
        ${method}
        <span class="${radiusM !== null && !tooWide ? 'text-gray-300' : 'text-amber-400/90'}">${radius}</span>
      </div>
      ${truthy(props.twoGroups) ? `<div class="text-amber-400/90 mt-0.5">heard at two groups of places: may be two radios with this address, or one that was carried</div>` : ''}
      ${truthy(props.ambiguous) ? `<div class="text-amber-400/90 mt-0.5">1 of 2 positions that fit${
        typeof props.mirrorDistanceM === 'number'
          ? `, ${escapeHtml(formatMetres(props.mirrorDistanceM))} apart`
          : ''
      }</div>` : ''}
      ${truthy(props.pooled) ? `<div class="text-gray-400 mt-0.5">${PLACED_WITH_DEVICE_LABEL}: ${
        // Marked G, its own readings were left out (`resolveDevices`).
        truthy(props.twoGroups) ? "the position of the device's other networks" : 'pooled from its networks'}</div>` : ''}
      <div class="text-gray-500 mt-0.5">estimated position, not a surveyed one</div>
    </div>
  `;
}

/**
 * Which device the network belongs to, under its address: a hidden network
 * named by its sibling, otherwise its share of the device. Empty for a network
 * that is its device's only one, and for an archive from before devices.
 */
function deviceLine(props: ApPopupFacts): string {
  const text = typeof props.hiddenSibling === 'string' && props.hiddenSibling
    ? props.hiddenSibling + (typeof props.deviceShare === 'string' && props.deviceShare ? ` (${props.deviceShare})` : '')
    : typeof props.deviceShare === 'string' ? props.deviceShare : '';
  return text ? `<div data-testid="popup-device" class="text-[9px] font-mono text-gray-400 mt-1">${escapeHtml(text)}</div>` : '';
}

/** The popup for one access point's mark. */
export function apPopupHtml(props: ApPopupFacts): string {
  const isHighRisk = truthy(props.isHighRisk);
  /*
    "n/r" when there is no reading. It was `props.rssi || -90` once, which drew
    a reading that does not exist as the bottom of the scale.
  */
  const rssi = props.rssi === undefined || props.rssi === null || props.rssi === ''
    ? 'n/r'
    : `${escapeHtml(props.rssi)} dBm`;
  // In the colour of its mark, so the word and the mark under the cursor agree;
  // no finding stays grey, as its mark is.
  const level = typeof props.severity === 'string' ? props.severity.toUpperCase() : '';
  const severity = level
    ? `<span class="text-[9px] font-tactical ${level === 'INFO' ? 'text-gray-400' : severityClasses(level).text}">${escapeHtml(props.severity)}</span>`
    : '';
  return `
    <div class="px-3 py-2 min-w-[160px] pointer-events-none">
      <div class="text-xs font-bold text-white mb-0.5 truncate max-w-[200px]">${escapeHtml(visibleText(props.ssid) || HIDDEN_SSID_LABEL)}</div>
      <div class="flex items-center justify-between mt-1.5 border-b border-space-500/30 pb-1.5">
        <span class="text-[10px] text-gray-400 font-mono">${escapeHtml(props.bssid)}</span>
        <span class="text-[11px] font-mono font-bold ${isHighRisk ? 'text-risk-critical' : 'text-signal-strong'}">${rssi}</span>
      </div>
      ${deviceLine(props)}
      <div class="flex items-center justify-between gap-2 mt-1.5">
        <span class="text-[9px] text-gray-500 font-tactical uppercase tracking-wider">${escapeHtml(props.vendor || 'UNKNOWN')}</span>
        ${severity}
        <span class="text-[9px] font-mono uppercase bg-space-800 px-1 rounded ${isHighRisk ? 'text-risk-high' : 'text-gray-400'}">${escapeHtml(props.encryption)}</span>
      </div>
      ${positionQualifier(props)}
    </div>
  `;
}

/**
 * The popup for the hollow second-candidate mark.
 *
 * Unlabelled, a hollow mark some metres from a filled one reads as another
 * access point, which is the opposite of the truth: it is the same transmitter,
 * in the place the survey geometry cannot rule out.
 */
export function mirrorPopupHtml(props: {
  ssid?: unknown;
  bssid?: unknown;
  distanceM?: unknown;
  primaryLat?: unknown;
  primaryLon?: unknown;
}): string {
  const other = typeof props.primaryLat === 'number' && typeof props.primaryLon === 'number'
    ? `the filled mark at ${escapeHtml(formatCoord(props.primaryLat, props.primaryLon))}`
    : 'the filled mark';
  return `
    <div class="px-3 py-2 max-w-[240px] pointer-events-none">
      <div class="text-[10px] font-tactical tracking-widest text-amber-400">SECOND CANDIDATE</div>
      <div class="text-xs font-bold text-white mt-0.5 truncate">${escapeHtml(visibleText(props.ssid) || HIDDEN_SSID_LABEL)}</div>
      <div class="text-[10px] font-mono text-gray-400">${escapeHtml(props.bssid)}</div>
      <div class="text-[10px] font-mono text-gray-300 mt-1.5 leading-snug">
        The same transmitter. This position and ${other} fit the
        measurements equally well${
          typeof props.distanceM === 'number'
            ? `, and they are ${escapeHtml(formatMetres(props.distanceM))} apart`
            : ''
        }. The route was effectively straight; drive one with a turn in it to rule one out.
      </div>
    </div>
  `;
}
