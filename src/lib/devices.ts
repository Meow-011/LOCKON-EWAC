/**
 * LOCKON EWAC — Networks and the devices that broadcast them
 *
 * A survey records BSSIDs, and a BSSID is one network, not one device. A home
 * router broadcasting a 2.4 GHz and a 5 GHz network, each with a guest SSID,
 * is four BSSIDs; an enterprise access point can be twenty. On the 510-network
 * field survey the BSSIDs came from about 233 devices, and each was placed from
 * its own readings as if it were a separate transmitter: 41 of the 88
 * multi-network devices had any network placed, and the networks a device
 * broadcasts were placed apart from each other, or not at all, from the same
 * drive past the same box.
 *
 * This file decides which networks are one device and, for a device, pools
 * their readings into one position. Findings are not touched: each network's
 * security is its own, and every finding stays per BSSID.
 *
 * The rule, in order:
 *
 *  1. Structure. Networks whose MAC addresses share the first five octets
 *     (`DEVICE_PREFIX_OCTETS`) are candidates for one device. A locally
 *     administered address (bit 0x02 of the first octet) is randomised or
 *     assigned, so its leading octets are not a vendor prefix; it is a
 *     candidate only when it is a sibling's address with the local bit set
 *     (octets two to five equal, the last within `DEVICE_LA_LAST_OCTET_WINDOW`),
 *     or when it shares all five leading octets with another local address,
 *     which forty shared bits do not do by chance.
 *  2. Co-location. Structure says two addresses came off one production line,
 *     not that they are one box: an office's access points have consecutive
 *     addresses. Candidates are one device only where their strongest readings
 *     are close enough to be one transmitter (`coLocated`). A candidate group
 *     that fails stays split.
 *  3. Motion. A network that moves with the rig, or was heard at places too
 *     far apart for one fixed transmitter, is never pooled into a fixed
 *     device; such siblings form a device of their own, with no position.
 *  4. Doubt. A network marked heard at two groups of places (code G) stays on
 *     its device, but its readings are not pooled: some may be another radio's
 *     (`resolveDevices`).
 *
 * No last-octet window applies to globally administered siblings. On the
 * 510-network drive, pairs 32 or more apart were never heard from the same
 * place, but on the two larger drives half of such pairs were, because vendors
 * space radios differently (16, 32, 64 apart). The co-location gate separates
 * the ones that are separate devices; a window would also split the rest.
 */
import {
  DEVICE_GATE_FLOOR_M,
  DEVICE_LA_LAST_OCTET_WINDOW,
  DEVICE_PREFIX_OCTETS,
  HISTORY_CAP,
  SHADOWING_SIGMA_DB,
  estimateLocation,
  historyFromReadings,
  metresBetween,
  readingCount,
  repeatBiasDb,
  rssiToDistanceM,
  selectDiverse,
  type LocationEstimate,
  type LocationMethod,
  type Observation,
} from './localization';
import { TWO_GROUPS_NOTE } from './position';

// ── Structure ───────────────────────────────────────────────────────────────

/** The six octets of a MAC address, or null when it is not one. */
export function macOctets(bssid: unknown): number[] | null {
  if (typeof bssid !== 'string') return null;
  const parts = bssid.trim().split(/[:-]/);
  if (parts.length !== 6 || !parts.every(p => /^[0-9a-fA-F]{2}$/.test(p))) return null;
  return parts.map(p => parseInt(p, 16));
}

/** Bit 0x02 of the first octet: an address assigned locally, often randomised. */
export function isLocallyAdministered(octets: readonly number[]): boolean {
  return (octets[0] & 0x02) !== 0;
}

const hex = (o: readonly number[]) => o.map(x => x.toString(16).padStart(2, '0')).join(':');

/**
 * The structural candidate key of each BSSID: networks with the same key may be
 * one device, subject to the co-location gate. A BSSID that is not a MAC
 * address gets a key of its own.
 */
export function structuralKeys(bssids: readonly string[]): Map<string, string> {
  const keys = new Map<string, string>();
  const parsed = bssids.map(b => ({ b, o: macOctets(b) }));
  // Globally administered addresses by octets two to five, for the local rule.
  const globalsByMiddle = new Map<string, { b: string; o: number[] }[]>();
  for (const p of parsed) {
    if (!p.o || isLocallyAdministered(p.o)) continue;
    const mid = hex(p.o.slice(1, 5));
    const list = globalsByMiddle.get(mid);
    if (list) list.push(p as { b: string; o: number[] }); else globalsByMiddle.set(mid, [p as { b: string; o: number[] }]);
  }
  for (const { b, o } of parsed) {
    if (!o) { keys.set(b, `?${b}`); continue; }
    if (!isLocallyAdministered(o)) { keys.set(b, hex(o.slice(0, DEVICE_PREFIX_OCTETS))); continue; }
    // The device's own address with the local bit set: nearest last octet wins,
    // then the lower address, so the choice does not depend on input order.
    const near = (globalsByMiddle.get(hex(o.slice(1, 5))) ?? [])
      .map(g => ({ g, gap: Math.abs(g.o[5] - o[5]) }))
      .filter(x => x.gap < DEVICE_LA_LAST_OCTET_WINDOW)
      .sort((x, y) => x.gap - y.gap || (x.g.b < y.g.b ? -1 : x.g.b > y.g.b ? 1 : 0));
    keys.set(b, near.length
      ? hex(near[0].g.o.slice(0, DEVICE_PREFIX_OCTETS))
      : `la:${hex(o.slice(0, DEVICE_PREFIX_OCTETS))}`);
  }
  return keys;
}

// ── Co-location ─────────────────────────────────────────────────────────────

/** Where a network was heard loudest, and how sharply that spot is defined. */
export interface Footprint {
  lat: number;
  lon: number;
  /**
   * How far from the strongest reading the transmitter could reasonably be, in
   * metres: the larger of two distances.
   *
   *  - The farthest place where this network still read within
   *    `SHADOWING_SIGMA_DB` of its strongest. With 6 dB of shadowing between
   *    places, any of those could have been the one nearest the transmitter;
   *    the strongest is only the luckiest. This is what a well-sampled network
   *    is limited by.
   *  - The range the strongest reading implies (`rssiToDistanceM`, after the
   *    best-of-k correction for a repeated cell). A network heard once or twice
   *    has no near-peak spread at all, and its one reading says only that the
   *    transmitter is about that far from where it was taken. Without this, two
   *    networks of one router, each heard once at -80 dBm from places 60 m
   *    apart, were called two devices: 14 of the 54 two-network candidates on
   *    the 510-network drive split that way, nearly all of them heard at one or
   *    two places, with addresses 1 to 4 apart.
   */
  spreadM: number;
}

export function footprintOf(history: readonly Observation[]): Footprint | null {
  if (history.length === 0) return null;
  const countOf = (o: Observation) => (typeof o.count === 'number' && o.count > 0 ? o.count : 1);
  let peak = history[0];
  for (const o of history) {
    if (o.rssi > peak.rssi || (o.rssi === peak.rssi && countOf(o) > countOf(peak))) peak = o;
  }
  let spreadM = rssiToDistanceM(peak.rssi - repeatBiasDb(countOf(peak)), peak.frequency);
  for (const o of history) {
    if (o.rssi < peak.rssi - SHADOWING_SIGMA_DB) continue;
    const d = metresBetween(peak.lon, peak.lat, o.lon, o.lat);
    if (d > spreadM) spreadM = d;
  }
  return { lat: peak.lat, lon: peak.lon, spreadM };
}

/**
 * Whether two networks' readings are consistent with one transmitter: their
 * strongest readings no farther apart than their two spreads together, and
 * never less than `DEVICE_GATE_FLOOR_M`.
 */
export function coLocated(a: Footprint, b: Footprint): boolean {
  const d = metresBetween(a.lon, a.lat, b.lon, b.lat);
  return d <= Math.max(DEVICE_GATE_FLOOR_M, a.spreadM + b.spreadM);
}

// ── Grouping ────────────────────────────────────────────────────────────────

export interface DeviceMember {
  bssid: string;
  history: readonly Observation[];
  /**
   * Moves with the rig (`detectMovingWithRig`), or was heard too far apart
   * (`detectHeardApart`, which sets `moving` too): no fixed position to pool.
   */
  moving: boolean;
}

export interface DeviceGrouping {
  /** Every device, as its member BSSIDs in ascending order. Singles included. */
  devices: string[][];
  /** Structural candidate groups with two or more networks. */
  candidateGroups: number;
  /**
   * Candidate groups whose fixed, positioned networks failed the co-location
   * gate and were split into more than one device.
   */
  failedGate: number;
}

const byAddress = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Networks grouped into devices.
 *
 * Within a candidate group, fixed networks are taken best-measured first and
 * each joins the first device whose every member it is co-located with
 * (complete linkage). Single linkage would chain: A beside B and B beside C
 * would make one device of A and C however far apart they are, and a row of
 * office access points with consecutive addresses is exactly that chain.
 *
 * A network with no positioned reading cannot be gated and stays a device of
 * its own.
 */
export function groupDevices(members: readonly DeviceMember[]): DeviceGrouping {
  const keys = structuralKeys(members.map(m => m.bssid));
  const buckets = new Map<string, DeviceMember[]>();
  for (const m of members) {
    const k = keys.get(m.bssid)!;
    const list = buckets.get(k);
    if (list) list.push(m); else buckets.set(k, [m]);
  }

  const devices: string[][] = [];
  let candidateGroups = 0;
  let failedGate = 0;
  for (const bucket of buckets.values()) {
    if (bucket.length >= 2) candidateGroups++;
    const moving = bucket.filter(m => m.moving);
    if (moving.length) devices.push(moving.map(m => m.bssid).sort(byAddress));

    const fixed: { m: DeviceMember; f: Footprint; n: number }[] = [];
    for (const m of bucket) {
      if (m.moving) continue;
      const f = footprintOf(m.history);
      if (!f) { devices.push([m.bssid]); continue; }
      fixed.push({ m, f, n: readingCount(m.history as Observation[]) });
    }
    fixed.sort((x, y) => y.n - x.n || byAddress(x.m.bssid, y.m.bssid));
    const clusters: (typeof fixed)[] = [];
    for (const entry of fixed) {
      const home = clusters.find(c => c.every(other => coLocated(entry.f, other.f)));
      if (home) home.push(entry); else clusters.push([entry]);
    }
    if (clusters.length > 1) failedGate++;
    for (const c of clusters) devices.push(c.map(e => e.m.bssid).sort(byAddress));
  }
  devices.sort((a, b) => byAddress(a[0], b[0]));
  return { devices, candidateGroups, failedGate };
}

// ── Pooled readings ─────────────────────────────────────────────────────────

/** 2.4, 5 or 6 GHz, from a frequency in MHz or kHz; '?' when not known. */
export function bandOf(frequency: number | null | undefined): string {
  if (typeof frequency !== 'number' || !Number.isFinite(frequency) || frequency <= 0) return '?';
  const mhz = frequency > 10000 ? frequency / 1000 : frequency;
  return mhz < 3000 ? '2.4' : mhz < 5925 ? '5' : '6';
}

/**
 * One history from the histories of a device's networks.
 *
 * Merged into ~2 m cells per band, then thinned once. Networks on one band of
 * one device share a radio, an antenna and the path to the receiver, so their
 * readings at one spot are repeats of one measurement, not independent ones:
 * kept as separate points they would count that spot's shadowing two or ten
 * times over and narrow the radius for nothing. Merged, the cell holds the
 * strongest reading and the count of all of them, and the likelihood takes the
 * best-of-k back out as it does for any repeated cell.
 *
 * Bands are kept apart. Each reading carries its own frequency, so the band
 * correction (`referencePowerDbm`) is the per-band offset between a device's
 * 2.4 and 5 GHz networks: a 5 GHz reading at the same range is about 6.5 dB
 * weaker, and is modelled so.
 */
export function pooledHistory(histories: readonly (readonly Observation[])[], cap = HISTORY_CAP): Observation[] {
  const byBand = new Map<string, Observation[]>();
  for (const h of histories) {
    for (const o of h) {
      const band = bandOf(o.frequency);
      const list = byBand.get(band);
      if (list) list.push(o); else byBand.set(band, [o]);
    }
  }
  const cells: Observation[] = [];
  for (const band of [...byBand.keys()].sort()) {
    cells.push(...historyFromReadings(byBand.get(band)!, Number.POSITIVE_INFINITY));
  }
  return selectDiverse(cells, cap);
}

// ── Devices, resolved ───────────────────────────────────────────────────────

/** The fields a device puts on each of its networks. */
export interface DeviceFields {
  /** The device's lowest BSSID: one value per device in this survey. */
  device_id: string;
  /** Networks this device broadcast in this survey, this one included. */
  device_networks: number;
  /** This network's place among them, 1-based, by BSSID. */
  device_index: number;
  /**
   * For a hidden network, the name of a network on the same device: the most
   * common one, then the first alphabetically. Null otherwise.
   */
  device_named_ssid: string | null;
}

export interface DeviceInput {
  bssid: string;
  ssid?: string | null;
  history: readonly Observation[];
  /** This network's own estimate, or null when it has no positioned reading. */
  estimate: LocationEstimate | null;
}

export interface DeviceOutcome {
  fields: DeviceFields;
  /**
   * The device's pooled estimate, when this network takes it; null keeps the
   * network's own. Carries `pooledWith`, so `estimateFields` marks it.
   */
  estimate: LocationEstimate | null;
}

export interface DeviceSummary {
  networks: number;
  devices: number;
  /** Devices broadcasting more than one network. */
  multiNetworkDevices: number;
  candidateGroups: number;
  failedGate: number;
  /** Networks resolved from their own readings. */
  resolvedAlone: number;
  /** Networks with a resolved position once devices are pooled. */
  resolvedAfter: number;
  /** Multi-network devices with any network resolved, before and after. */
  devicesPlacedBefore: number;
  devicesPlacedAfter: number;
  /** Networks that had no position alone and are placed with their device. */
  placedWithDevice: number;
  /** Networks resolved alone that took the device's tighter estimate. */
  tightenedByDevice: number;
  /** Networks marked heard at two groups of places (G) that took the position of their device's other networks. */
  markedTookDevice: number;
  /** Networks resolved alone that kept their own estimate. */
  keptOwn: number;
  /** Of those, how many because the device's estimate disagreed with theirs. */
  keptOwnInconsistent: number;
  /** Devices whose pooled readings looked like a moving transmitter, so nothing was pooled. */
  refusedMoving: number;
  /** Hidden networks on a device that also broadcasts a named one. */
  hiddenAttributed: number;
}

export const isHiddenSsid = (ssid: unknown) =>
  typeof ssid !== 'string' || /^[\s\u0000]*$/.test(ssid);

const resolvedOf = (e: LocationEstimate | null) => !!e && e.resolved !== false;

function namedSibling(members: readonly DeviceInput[]): string | null {
  const counts = new Map<string, number>();
  for (const m of members) {
    if (isHiddenSsid(m.ssid)) continue;
    const name = String(m.ssid);
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  let best: string | null = null;
  for (const [name, n] of counts) {
    if (best === null || n > counts.get(best)! || (n === counts.get(best)! && name < best)) best = name;
  }
  return best;
}

/**
 * Group a survey's networks into devices and place each device once.
 *
 * Which estimate a network keeps, and why:
 *
 *  - Not resolved alone (the receiver never moved far enough past it) and the
 *    device resolves: it takes the device's estimate, flagged "placed with its
 *    device". This is the case pooling exists for: the networks of one box,
 *    heard from different stretches of the route, give it the baseline none of
 *    them had alone.
 *  - Resolved alone: it keeps its own estimate unless the device's has a
 *    smaller 95% radius and agrees with it (the two positions within the sum
 *    of their radii). A device estimate that disagrees means the grouping is
 *    suspect for that network, and a network's own measured position is not
 *    replaced by a suspect one.
 *  - Marked heard at two groups of places (`twoGroups`, code G): its own
 *    readings are left out of the pool, for part of them may be another radio's,
 *    and its own position is the mix of the two that the mark doubts. So it
 *    takes the position of the device's other networks wherever those resolve,
 *    agreeing or not, and keeps its mark and its note. A device's other
 *    networks can be one, whose own estimate is then the device's.
 *  - The device does not resolve: every network keeps its own.
 *
 * Until v2.1.5 a marked network was pooled like any other, and lost the mark
 * whenever the pooled estimate was tighter and agreed: the pool holds the
 * genuine radio's other networks, so it seldom reads as two radios (review of
 * v2.1.4). See AP_LOCATION_METHODS.md §4f for what each choice measured.
 *
 * A device whose pooled readings trip `detectMovingWithRig` -- strong readings
 * from places too far apart for one fixed transmitter -- is not one fixed
 * device, so nothing is pooled for it.
 *
 * Yields to the event loop as it goes: a pooled fit costs as much as any other,
 * and a large survey has hundreds of devices.
 */
export async function resolveDevices(
  inputs: readonly DeviceInput[],
  method: LocationMethod,
): Promise<{ outcomes: Map<string, DeviceOutcome>; summary: DeviceSummary }> {
  const byBssid = new Map(inputs.map(i => [i.bssid, i]));
  const grouping = groupDevices(inputs.map(i => ({
    bssid: i.bssid,
    history: i.history,
    moving: i.estimate?.moving === true,
  })));

  const outcomes = new Map<string, DeviceOutcome>();
  const summary: DeviceSummary = {
    networks: inputs.length,
    devices: grouping.devices.length,
    multiNetworkDevices: 0,
    candidateGroups: grouping.candidateGroups,
    failedGate: grouping.failedGate,
    resolvedAlone: inputs.filter(i => resolvedOf(i.estimate)).length,
    resolvedAfter: 0,
    devicesPlacedBefore: 0,
    devicesPlacedAfter: 0,
    placedWithDevice: 0,
    tightenedByDevice: 0,
    keptOwn: 0,
    keptOwnInconsistent: 0,
    refusedMoving: 0,
    markedTookDevice: 0,
    hiddenAttributed: 0,
  };

  let sinceYield = performance.now();
  for (const bssids of grouping.devices) {
    const members = bssids.map(b => byBssid.get(b)!);
    const named = namedSibling(members);
    const multi = members.length > 1;
    if (multi) summary.multiNetworkDevices++;

    let pooled: LocationEstimate | null = null;
    const fixed = multi && members.every(m => m.estimate?.moving !== true);
    // Readings that may be another radio's place no one else (rule 4 above).
    const pool = members.filter(m => m.estimate?.twoGroups !== true);
    if (fixed && pool.length > 0) {
      const estimate = pool.length === 1
        ? pool[0].estimate
        : estimateLocation(pooledHistory(pool.map(m => m.history)), method);
      if (estimate?.moving) {
        summary.refusedMoving++;
      } else if (estimate && estimate.resolved !== false) {
        pooled = estimate;
      }
      if (performance.now() - sinceYield > 30) {
        await new Promise<void>(resolve => setTimeout(resolve, 0));
        sinceYield = performance.now();
      }
    }

    let placedBefore = false;
    let placedAfter = false;
    members.forEach((m, i) => {
      const own = m.estimate;
      const ownResolved = resolvedOf(own);
      placedBefore ||= ownResolved;
      let take: LocationEstimate | null = null;
      if (pooled && own?.twoGroups === true) {
        take = withMarkOf(own, withDeviceNote(pooled, members, pool, m));
      } else if (pooled && pool.length > 1) {
        if (!ownResolved) {
          if (own?.moving !== true) take = withDeviceNote(pooled, members, pool, m);
        } else {
          const apart = metresBetween(own!.lon, own!.lat, pooled.lon, pooled.lat);
          const agree = own!.errorRadiusM != null && pooled.errorRadiusM != null
            && apart <= own!.errorRadiusM + pooled.errorRadiusM;
          const tighter = pooled.errorRadiusM != null
            && (own!.errorRadiusM == null || pooled.errorRadiusM < own!.errorRadiusM);
          if (agree && tighter) take = withDeviceNote(pooled, members, pool, m);
          else if (!agree) summary.keptOwnInconsistent++;
        }
      }
      if (take) {
        if (own?.twoGroups === true) summary.markedTookDevice++;
        else if (ownResolved) summary.tightenedByDevice++;
        else summary.placedWithDevice++;
      } else if (ownResolved && multi) {
        summary.keptOwn++;
      }
      const resolvedNow = take ? true : ownResolved;
      if (resolvedNow) summary.resolvedAfter++;
      placedAfter ||= resolvedNow;

      const hidden = isHiddenSsid(m.ssid);
      if (hidden && named !== null) summary.hiddenAttributed++;
      outcomes.set(m.bssid, {
        fields: {
          device_id: bssids[0],
          device_networks: members.length,
          device_index: i + 1,
          device_named_ssid: hidden ? named : null,
        },
        estimate: take,
      });
    });
    if (multi) {
      if (placedBefore) summary.devicesPlacedBefore++;
      if (placedAfter) summary.devicesPlacedAfter++;
    }
  }
  return { outcomes, summary };
}

/**
 * The device's estimate as one of its networks takes it: `pool` are the
 * networks it was placed from, which `taker` is one of unless it is marked G.
 */
function withDeviceNote(
  estimate: LocationEstimate,
  members: readonly DeviceInput[],
  pool: readonly DeviceInput[],
  taker: DeviceInput,
): LocationEstimate {
  const footprints = members.map(m => footprintOf(m.history)).filter((f): f is Footprint => f !== null);
  let apart = 0;
  for (let i = 0; i < footprints.length; i++) {
    for (let j = i + 1; j < footprints.length; j++) {
      apart = Math.max(apart, metresBetween(footprints[i].lon, footprints[i].lat, footprints[j].lon, footprints[j].lat));
    }
  }
  const left = members.length - pool.length;
  const from = !pool.includes(taker)
    ? `the position is that of the ${pool.length === 1 ? 'other network' : `${pool.length} other networks`} this device broadcasts${
      pool.length === 1 ? '' : ', their readings pooled'}. This network's own readings were left out, because part of them may be another radio's. `
    : left > 0
      ? `the readings of ${pool.length} of the ${members.length} networks this device broadcasts were pooled into one position; `
        + `${left === 1 ? 'the other was' : `the other ${left} were`} heard at two groups of places, and left out, because part of ${left === 1 ? 'its' : 'their'} readings may be another radio's. `
      : `the readings of all ${members.length} networks this device broadcasts were pooled into one position. `;
  const bands = [...new Set(pool.flatMap(m => m.history.map(o => bandOf(o.frequency))))]
    .filter(b => b !== '?').sort();
  return {
    ...estimate,
    pooledWith: pool.length,
    notes: [
      `Placed with its device: ${from}The device's BSSIDs share the first ${DEVICE_PREFIX_OCTETS} octets and their `
      + `strongest readings are at most ${Math.round(apart)} m apart`
      + (bands.length > 1 ? `; ${bands.join(' and ')} GHz readings were each modelled at their own band.` : '.'),
      ...estimate.notes,
    ],
  };
}

/**
 * The device's estimate for a network marked heard at two groups of places,
 * with that network's mark and its note, first as `withTwoGroups` puts it: the
 * position is the device's, and the doubt about this address is its own.
 */
function withMarkOf(own: LocationEstimate, estimate: LocationEstimate): LocationEstimate {
  const isMark = (note: string) => TWO_GROUPS_NOTE.test(note);
  return {
    ...estimate,
    twoGroups: true,
    notes: [...own.notes.filter(isMark), ...estimate.notes.filter(n => !isMark(n))],
  };
}

// ── Counting ────────────────────────────────────────────────────────────────

/**
 * Networks and devices in a set of archived access points, or null when any of
 * them predates device grouping (no `device_networks`): an older archive is
 * counted in networks only, rather than as if every network were its own
 * device. Every network of a grouped survey carries the field, a device of one
 * included.
 */
export function deviceCount(aps: Iterable<any>): { networks: number; devices: number } | null {
  let networks = 0;
  let grouped = true;
  const ids = new Set<string>();
  for (const ap of aps) {
    networks++;
    if (typeof ap?.device_networks !== 'number') grouped = false;
    const id = typeof ap?.device_id === 'string' && ap.device_id ? ap.device_id : String(ap?.bssid ?? `#${networks}`);
    ids.add(id.toUpperCase());
  }
  return grouped && networks > 0 ? { networks, devices: ids.size } : null;
}

/** "510 networks (BSSIDs) from about 233 devices". */
export function networksFromDevices(networks: number, devices: number | null): string {
  const n = `${networks} network${networks === 1 ? '' : 's'} (BSSID${networks === 1 ? '' : 's'})`;
  if (devices === null) return n;
  return `${n} from about ${devices} device${devices === 1 ? '' : 's'}`;
}

/** "1 of 3 networks on this device", or null for a device with one network. */
export function deviceShareLabel(ap: any): string | null {
  const n = ap?.device_networks;
  const i = ap?.device_index;
  if (typeof n !== 'number' || n < 2 || typeof i !== 'number') return null;
  return `${i} of ${n} networks on this device`;
}

/** "hidden network on the same device as <SSID>", or null. */
export function hiddenSiblingLabel(ap: any): string | null {
  if (!isHiddenSsid(ap?.ssid)) return null;
  const name = ap?.device_named_ssid;
  return typeof name === 'string' && name.trim() ? `hidden network on the same device as ${name}` : null;
}

/** Whether this network's position was pooled with the rest of its device. */
export function isPlacedWithDevice(ap: any): boolean {
  return ap?.location_pooled === true && ap?.location_resolved !== false;
}

export const PLACED_WITH_DEVICE_LABEL = 'placed with its device';
