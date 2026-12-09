import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import { safeSessionStorage } from './sessionPersist';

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
  ssl_cert?: any;
  snmp_communities?: any[];
  /**
   * Factory logins accepted during an opt-in DEEP sweep, one per service. The
   * engine sends a list; older archives may hold a single object, which is why
   * readers go through `defaultCredsOf` rather than this field directly.
   */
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
  addressesInRange: number;
  addressesProbed: number;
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
  addressesNeverSwept: number;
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
}

interface IntrusionState {
  isActive: boolean;
  progress: number;
  scannedCount: number;
  totalCount: number;
  /** Per-subnet sweep coverage, keyed by subnet. */
  sweepScopes: Record<string, SweepScope>;
  targetSubnet: string | null;
  activeSsid: string | null;
  currentSessionId: string | null;
  currentScanMode: string;
  /**
   * Whether this sweep was asked to try factory logins. The archive records it
   * so the report can say which authentication was attempted, rather than
   * guessing from whether any login happened to succeed.
   */
  currentDefaultCredentialCheck: boolean;
  hosts: Record<string, DiscoveredHost>;
  subnets: string[];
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

  // Actions
  startIntrusion: (subnet?: string, scanMode?: string, defaultCredentialCheck?: boolean) => void;
  stopIntrusion: () => void;
  setProgress: (progress: number, scanned: number, total: number) => void;
  recordSweepScope: (scope: SweepScope) => void;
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
  progress: 0,
  scannedCount: 0,
  totalCount: 0,
  sweepScopes: {},
  targetSubnet: null,
  activeSsid: null,
  currentSessionId: null,
  currentScanMode: 'QUICK',
  currentDefaultCredentialCheck: false,
  hosts: {},
  subnets: [],
  newDevices: [],
  disappearedDevices: [],
  hasScanned: false,

  startIntrusion: (subnet, scanMode, defaultCredentialCheck) => set((state) => {
    return {
      isActive: true,
      progress: 0,
      scannedCount: 0,
      totalCount: 0,
      // Coverage belongs to one run; a previous run's figures must never be
      // read as describing this one.
      sweepScopes: {},
      // The NEW / gone markers describe one comparison; a new sweep starts a new one.
      newDevices: [],
      disappearedDevices: [],
      targetSubnet: subnet || state.targetSubnet,
      currentSessionId: `SCAN-${Date.now()}`,
      currentScanMode: scanMode || 'QUICK',
      // The engine runs the check only in DEEP, whatever was ticked.
      currentDefaultCredentialCheck: scanMode === 'DEEP' && defaultCredentialCheck === true,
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
    };
  }),
  stopIntrusion: () => set({ isActive: false }),
  setProgress: (progress, scanned, total) => set({ progress, scannedCount: scanned, totalCount: total }),
  recordSweepScope: (scope) => set((state) => ({
    sweepScopes: { ...state.sweepScopes, [scope.subnet]: scope },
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
    sweepScopes: {},
    targetSubnet: null,
    // The audited network's name is collected data too; it outlived a purge in
    // sessionStorage. The page sets it again from the engine's net context.
    activeSsid: null,
    currentSessionId: null,
    currentScanMode: 'QUICK',
    currentDefaultCredentialCheck: false,
    hosts: {},
    subnets: [],
    newDevices: [],
    disappearedDevices: [],
    hasScanned: false,
    interrupted: false,
  })
}), {
  name: 'lockon-lan-audit',
  storage: safeSessionStorage,
  partialize: (s) => ({
    hosts: s.hosts, sweepScopes: s.sweepScopes, targetSubnet: s.targetSubnet,
    activeSsid: s.activeSsid, currentSessionId: s.currentSessionId,
    currentScanMode: s.currentScanMode, currentDefaultCredentialCheck: s.currentDefaultCredentialCheck, subnets: s.subnets, newDevices: s.newDevices,
    disappearedDevices: s.disappearedDevices, hasScanned: s.hasScanned,
    // Kept only to tell, on the way back in, whether a sweep was cut short.
    isActive: s.isActive, interrupted: s.interrupted,
  }),
  merge: (persisted, current) => {
    const p = (persisted ?? {}) as Partial<IntrusionState>;
    return {
      ...current,
      ...p,
      isActive: false,
      progress: 0,
      scannedCount: 0,
      totalCount: 0,
      interrupted: !!p.isActive || !!p.interrupted,
    };
  },
}));
