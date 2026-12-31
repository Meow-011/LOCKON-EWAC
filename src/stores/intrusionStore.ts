import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import { useEngineStore } from './engineStore';
import { safeSessionStorage } from './sessionPersist';
import type { CveInfo, SweepTarget } from '../types/engine';

export interface DiscoveredHost {
  ip: string;
  hostname: string;
  os: string;
  mac?: string;
  vendor?: string;
  open_ports: { 
    port: number; 
    protocol?: string; // 'UDP' | 'TCP'
    service: string; 
    banner?: string;
    server_header?: string;
    service_name?: string;
    service_version?: string;
    cves?: { cve: string, severity: string, description: string }[];
  }[];
  timestamp: number;
  isGateway: boolean;
  /** The computer that ran the sweep; shown as THIS MACHINE and not assessed. */
  isSelf?: boolean;
  ssl_cert?: any;
  /** SMB signing and SMBv1 as a DEEP sweep read them (v2.1.0 on); see `HostInput.smb`. */
  smb?: any;
  /**
   * SNMP community strings and factory logins a sweep found accepted. Only
   * hosts recorded before v2.0.7 carry these: the sweep no longer tries
   * either. Kept so an older archive still reports what it found. Logins are
   * a list; older archives may hold a single object, which is why readers go
   * through `defaultCredsOf` rather than this field directly.
   */
  snmp_communities?: any[];
  default_creds?: { username: string; password?: string; port?: number; service?: string }[]
    | { username: string; password?: string };
}

/**
 * How much of a subnet a sweep actually put a probe on.
 *
 * The engine has always emitted this as `intrusion_scope`, carrying the caveat
 * "absence here is not evidence that nothing is there" — and nothing in the app
 * subscribed to it, so the one thing that separates "swept the subnet and found
 * six hosts" from "probed the six addresses that answered ARP within half a
 * second" was dropped on the floor.
 *
 * The ARP pre-filter routinely reduces a /24 to a handful of addresses, and it
 * also comes back empty when the ARP read *failed* rather than the network being
 * quiet. Without these numbers a narrow sweep is indistinguishable from a clean
 * one in the UI and in the report.
 */
export interface SweepScope {
  subnet: string;
  /*
    The three address counts are null when the engine never sent them. They
    were read as `Number(x) || 0`, so a figure nobody measured was stored as a
    measured 0 and the report could not say "not recorded". A real 0 stays 0.
  */
  addressesInRange: number | null;
  addressesProbed: number | null;
  skippedByArpFilter: number;
  /**
   * Addresses the ARP-populating sweep never contacted at all.
   *
   * Distinct from `skippedByArpFilter`, and the distinction matters: an address
   * that was asked and stayed silent is a (weak) observation, while one that was
   * never asked is not an observation of anything. The sweep is capped per
   * subnet to avoid flooding the segment with ARP broadcasts, so on a range
   * larger than that cap this is where the uncovered addresses are counted.
   */
  addressesNeverSwept: number | null;
  /**
   * On a stopped subnet: how many addresses the sweep had planned to probe, and
   * how many of those it never reached (planned - probed). Null when the engine
   * did not send them, which is every subnet of a sweep that ran to its end.
   */
  addressesPlanned?: number | null;
  addressesNotReached?: number | null;
  /**
   * Addresses whose probe failed with an error (`addresses_failed`), and the
   * first twenty of them with the error (`failed_hosts`). They are counted in
   * `addressesNotReached`: tried, but nothing is known about them.
   */
  addressesFailed?: number | null;
  failedHosts?: { ip: string; error: string }[];
  /**
   * Why the ARP table could not be read, when it could not.
   *
   * The pre-filter that decides which addresses get probed is built from that
   * table, so a failed read narrows the sweep to a fallback sample of two
   * addresses while the run completes normally. Without this the report cannot
   * tell a quiet subnet from one it never really looked at.
   */
  arpReadError: string | null;
  scanMode: string;
  discovery: string;
  caveat: string;
  /**
   * The sweep this subnet belongs to was stopped before it finished: the
   * operator pressed HALT, or the engine's completion said `aborted: true`.
   * Absent for a sweep that ran to its end. The figures above then describe
   * what was reached, not the subnet: on the stop `addressesProbed` (until then
   * the plan) becomes not recorded, and is filled again only by the engine's
   * restated scope for the subnet or, for the primary subnet, by the aborted
   * completion's `scanned_count` (or the last progress count on a disconnect).
   */
  aborted?: boolean;
  /**
   * The engine said this subnet probed every address it planned
   * (`finished: true`). Its figures are final: a later stop of the sweep does
   * not touch them, and the subnet is not counted among those stopped.
   */
  finished?: boolean;
}

/** The address counts, which are null until an event measures them. */
const COUNTS = new Set([
  'addressesInRange', 'addressesProbed', 'addressesNeverSwept', 'addressesPlanned', 'addressesNotReached',
  'addressesFailed',
]);

/** One scope event's worth of a subnet's record: only the fields it carried. */
export type SweepScopeUpdate = Partial<SweepScope> & { subnet: string };

/**
 * Whether a subnet record, or an update to one, describes what a stopped sweep
 * actually reached: the engine's restatement after a stop carries
 * `addresses_not_reached` (and `aborted`, unless it stopped on an error), and
 * the aborted completion's figure is recorded with `aborted: true`.
 */
function describesTheStop(s: Partial<SweepScope>): boolean {
  return s.aborted === true || (s.addressesNotReached !== null && s.addressesNotReached !== undefined);
}

/**
 * A subnet record once its sweep has been stopped.
 *
 * Until the engine restates a subnet after a stop, its `addressesProbed` is the
 * plan from the first scope event -- every address the sweep meant to probe.
 * Kept as it was, a DEEP sweep halted ten addresses in was archived as "Probed
 * 200 / 79%" under a callout saying the figures were what had been probed
 * before the stop. The plan moves to `addressesPlanned` and the probed figure
 * becomes not recorded, until a restated scope or the aborted completion says
 * what was reached. A record the engine has already restated keeps its figure,
 * and a planned 0 cannot overstate anything. A subnet that had finished before
 * the stop is left as it is: it was not stopped.
 */
export function stoppedScope(s: SweepScope): SweepScope {
  if (s.finished === true) return s;
  if (describesTheStop(s) || s.addressesProbed === null || s.addressesProbed === 0) {
    return { ...s, aborted: true };
  }
  return {
    ...s,
    aborted: true,
    addressesPlanned: s.addressesPlanned ?? s.addressesProbed,
    addressesProbed: null,
  };
}

interface IntrusionState {
  isActive: boolean;
  progress: number;
  scannedCount: number;
  totalCount: number;
  /**
   * Once the primary subnet has drained, the run waits for its additional
   * subnets and reports progress across all of them. Kept apart from the three
   * figures above, which stay the primary's: written into them, the bar fell
   * from 100% back to 12%, and a disconnect then recorded the all-subnet count
   * as the primary's probed figure. Null when no such progress has arrived.
   */
  allSubnetsProgress: { scanned: number; total: number } | null;
  setAllSubnetsProgress: (scanned: number, total: number) => void;
  /** Per-subnet sweep coverage, keyed by subnet. */
  sweepScopes: Record<string, SweepScope>;
  targetSubnet: string | null;
  activeSsid: string | null;
  /**
   * The SSID each subnet of the current sweep was reached through, read when it
   * started (null for a wired network). One SSID was shown for the whole sweep,
   * the first connected radio's, so with two adapters the second network's
   * subnet was labelled with the first network's name.
   */
  subnetSsids: Record<string, string | null>;
  currentSessionId: string | null;
  currentScanMode: string;
  hosts: Record<string, DiscoveredHost>;
  subnets: string[];
  /**
   * The subnets this machine could sweep, as the engine last listed them
   * (`list_sweep_targets`), for the Sweep Configurator to offer. Null until the
   * first answer. Not persisted: adapters change between sessions.
   */
  sweepTargets: SweepTarget[] | null;
  /** Why the list could not be read, when it could not. */
  sweepTargetsError: string | null;
  newDevices: string[];
  /**
   * Hosts that responded in a previous sweep and no longer do. The engine has
   * always reported these; the UI used to drop them. On a retest they are how you
   * show something was taken off the network.
   */
  disappearedDevices: string[];
  hasScanned: boolean;
  /**
   * The sweep was still running when the page reloaded. A reload restarts the
   * engine, which stops the sweep, so the hosts shown are what it had found by
   * then -- the page says so instead of presenting them as a complete sweep.
   */
  interrupted: boolean;
  /**
   * The current sweep was stopped before it finished (HALT, or an aborted
   * completion). Kept beside `interrupted`, which is the reload case; both
   * mean the hosts shown are partial.
   */
  sweepAborted: boolean;
  /**
   * The CVE data in force when the current sweep started, which its archive
   * records. An update during the sweep changes the data for the hosts still to
   * come, so this is the older of the two: what every host was matched against
   * at least. Null when the engine had not said (`cve_info` fills it then).
   */
  sweepCveData: CveInfo | null;

  // Actions
  startIntrusion: (subnet?: string, scanMode?: string, subnetSsids?: Record<string, string | null>) => void;
  stopIntrusion: () => void;
  setProgress: (progress: number, scanned: number, total: number) => void;
  recordSweepScope: (scope: SweepScopeUpdate) => void;
  /** Mark the current sweep, and every subnet record of it, as stopped before it finished. */
  markSweepAborted: () => void;
  addHost: (host: DiscoveredHost) => void;
  setSubnets: (subnets: string[]) => void;
  setNewDevices: (devices: string[]) => void;
  setDisappearedDevices: (devices: string[]) => void;
  reset: () => void;
}

/*
  Kept in sessionStorage, so a reload no longer empties the LAN audit. The hosts
  were always written to SQLite as they were found, but the page started from an
  empty store after a reload and the sweep could only be found again through the
  History. Progress counters are not kept: they describe a run that a reload has
  ended.
*/
export const useIntrusionStore = create<IntrusionState>()(persist((set) => ({
  isActive: false,
  interrupted: false,
  sweepAborted: false,
  sweepCveData: null,
  progress: 0,
  scannedCount: 0,
  totalCount: 0,
  allSubnetsProgress: null,
  sweepScopes: {},
  targetSubnet: null,
  activeSsid: null,
  subnetSsids: {},
  currentSessionId: null,
  currentScanMode: 'QUICK',
  hosts: {},
  subnets: [],
  sweepTargets: null,
  sweepTargetsError: null,
  newDevices: [],
  disappearedDevices: [],
  hasScanned: false,

  startIntrusion: (subnet, scanMode, subnetSsids) => set((state) => {
    return {
      isActive: true,
      progress: 0,
      scannedCount: 0,
      totalCount: 0,
      allSubnetsProgress: null,
      // Coverage belongs to one run; a previous run's figures must never be
      // read as describing this one.
      sweepScopes: {},
      // The NEW / gone markers describe one comparison; a new sweep starts a new one.
      newDevices: [],
      disappearedDevices: [],
      targetSubnet: subnet || state.targetSubnet,
      subnetSsids: subnetSsids ?? {},
      currentSessionId: `SCAN-${Date.now()}`,
      currentScanMode: scanMode || 'QUICK',
      /*
        Every sweep starts with no hosts.

        They were cleared only when a *different* subnet was passed in, and the
        page's only call passes none -- so every host ever found stayed, and
        SAVE INTEL archived site A's hosts under site B's subnet and session.
        Each sweep is its own session and its own archive; the History keeps
        the earlier ones, and the engine's NEW / gone diff is what compares them.
      */
      hosts: {},
      hasScanned: true,
      interrupted: false,
      sweepAborted: false,
      sweepCveData: useEngineStore.getState().cveInfo,
    };
  }),
  stopIntrusion: () => set({ isActive: false }),
  setProgress: (progress, scanned, total) => set({ progress, scannedCount: scanned, totalCount: total }),
  setAllSubnetsProgress: (scanned, total) => set({ allSubnetsProgress: { scanned, total } }),
  /*
    Merged into the subnet's record, not put in its place.

    A secondary subnet whose sweep was cut short says so in a second scope
    event carrying only what changed -- the addresses it actually probed and a
    new caveat. Replacing the record with that wiped `addressesInRange`, the
    ARP figures and the discovery method, so the report read "0 of 0".
    Fields the event did not carry keep their values; a subnet seen for the
    first time starts from zeroes, as it always did.
  */
  recordSweepScope: (update) => set((state) => {
    // A subnet that finished is final: the stopped sweep's completion or a
    // disconnect has nothing to add to it.
    if (state.sweepScopes[update.subnet]?.finished === true) return {};
    const prev: SweepScope = state.sweepScopes[update.subnet] ?? {
      subnet: update.subnet, addressesInRange: null, addressesProbed: null, skippedByArpFilter: 0,
      addressesNeverSwept: null, addressesPlanned: null, addressesNotReached: null,
      arpReadError: null, scanMode: '', discovery: '', caveat: '',
    };
    const next: SweepScope = { ...prev };
    for (const [k, v] of Object.entries(update)) {
      if (v === undefined) continue;
      // A count the event did not have never erases one an earlier event measured.
      if (v === null && COUNTS.has(k)) continue;
      (next as unknown as Record<string, unknown>)[k] = v;
    }
    // A notice arriving after the stop belongs to the stopped sweep -- and a
    // probed figure in one that does not describe the stop is still a plan --
    // unless it is the subnet saying it had finished, which is authoritative.
    if (update.finished === true) {
      delete next.aborted;
    } else if (state.sweepAborted) {
      if (!describesTheStop(update) && typeof update.addressesProbed === 'number' && update.addressesProbed > 0) {
        next.addressesPlanned = prev.addressesPlanned ?? update.addressesProbed;
        next.addressesProbed = prev.addressesProbed;
      }
      next.aborted = true;
    }
    return { sweepScopes: { ...state.sweepScopes, [update.subnet]: next } };
  }),
  markSweepAborted: () => set((state) => ({
    sweepAborted: true,
    sweepScopes: Object.fromEntries(
      Object.entries(state.sweepScopes).map(([k, v]) => [k, stoppedScope(v)])),
  })),
  addHost: (host) => set((state) => ({ 
    hosts: { ...state.hosts, [host.ip]: host } 
  })),
  setSubnets: (subnets) => set({ subnets }),
  /*
    Merged within a sweep (a multi-subnet sweep reports one diff per subnet), and
    an empty list clears: that is how the router says "no comparison was
    possible". Merging an empty list used to be a no-op, so a NEW badge from an
    earlier sweep survived a failed comparison and every sweep after it.
  */
  setNewDevices: (devices) => set((state) => ({
    newDevices: devices.length ? [...new Set([...state.newDevices, ...devices])] : [],
  })),
  setDisappearedDevices: (devices) => set((state) => ({
    disappearedDevices: devices.length ? [...new Set([...state.disappearedDevices, ...devices])] : [],
  })),
  reset: () => set({
    isActive: false,
    progress: 0,
    scannedCount: 0,
    totalCount: 0,
    allSubnetsProgress: null,
    sweepScopes: {},
    targetSubnet: null,
    // The audited network's name is collected data too; it outlived a purge in
    // sessionStorage. The page sets it again from the engine's net context.
    activeSsid: null,
    subnetSsids: {},
    currentSessionId: null,
    currentScanMode: 'QUICK',
    hosts: {},
    subnets: [],
    newDevices: [],
    disappearedDevices: [],
    hasScanned: false,
    interrupted: false,
    sweepAborted: false,
    sweepCveData: null,
  })
}), {
  name: 'lockon-lan-audit',
  storage: safeSessionStorage,
  partialize: (s) => ({
    hosts: s.hosts, sweepScopes: s.sweepScopes, targetSubnet: s.targetSubnet,
    activeSsid: s.activeSsid, subnetSsids: s.subnetSsids, currentSessionId: s.currentSessionId,
    currentScanMode: s.currentScanMode, subnets: s.subnets, newDevices: s.newDevices,
    disappearedDevices: s.disappearedDevices, hasScanned: s.hasScanned,
    // Kept only to tell, on the way back in, whether a sweep was cut short.
    isActive: s.isActive, interrupted: s.interrupted,
    // So a stopped sweep still reads as stopped after a reload.
    sweepAborted: s.sweepAborted,
    // A sweep saved after a reload was matched against the same data as before it.
    sweepCveData: s.sweepCveData,
  }),
  merge: (persisted, current) => {
    const p = (persisted ?? {}) as Partial<IntrusionState>;
    // A sweep that was running when the page reloaded did not finish: its
    // coverage is what was probed before, as for one the operator stopped.
    const cut = !!p.isActive;
    return {
      ...current,
      ...p,
      ...(cut ? {
        sweepAborted: true,
        sweepScopes: Object.fromEntries(Object.entries(p.sweepScopes ?? {})
          .map(([k, v]) => [k, stoppedScope(v as SweepScope)])),
      } : {}),
      isActive: false,
      progress: 0,
      scannedCount: 0,
      totalCount: 0,
      allSubnetsProgress: null,
      interrupted: !!p.isActive || !!p.interrupted,
    };
  },
}));
