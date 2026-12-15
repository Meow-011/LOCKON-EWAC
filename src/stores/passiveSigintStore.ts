/** LOCKON EWAC — Passive LAN discovery state (session-persistent across navigation) */
import { create } from 'zustand';

/**
 * Mirrors what the engine emits on `passive_host`.
 *
 * `source` (ARP / DHCP / DNS) and `detail` are the engine's real fields;
 * `timestamp` is an ISO string, not epoch millis. An older copy of this type
 * declared `vendor`, `os` and `protocol`, none of which the engine sends, and
 * the panel showed "Unknown" for every one of them.
 *
 * Written from `src/lib/engineEvents/passive.ts`, so it fills while the panel
 * is not on screen.
 */
export interface PassiveHost {
  ip: string;
  mac: string;
  hostname: string | null;
  source: string;
  detail?: string | null;
  is_new?: boolean;
  timestamp: string;
}

/**
 * What the live feed could not tell us, from the engine's own summary.
 *
 * The feed is rate limited per host, so the engine's `passive_summary` is the
 * authoritative record of how busy the segment is. Without it a still list on a
 * chattering link reads like a quiet network.
 */
export interface FeedStats {
  suppressed_repeat_events: number;
  min_interval_seconds: number;
}

/** Distinct (IP, MAC) rows kept from one capture. */
export const MAX_PASSIVE_HOSTS = 4096;

interface PassiveSigintState {
  isActive: boolean;
  passiveHosts: PassiveHost[];
  /** Rows pushed out past MAX_PASSIVE_HOSTS since the capture began. */
  droppedHosts: number;
  startTime: number | null;
  feedStats: FeedStats | null;
  /** When the authoritative counts were last read, so the panel can say. */
  lastSummaryAt: number | null;
  /**
   * The interface the engine says it is listening on (`passive_started`), and
   * the address on the audited network it was found by. Null until it says.
   */
  listening: { interface: string | null; address: string | null } | null;

  setActive: (v: boolean) => void;
  addPassiveHost: (host: PassiveHost) => void;
  clearHosts: () => void;
  setStartTime: (t: number | null) => void;
  applyPassiveSummary: (feed: FeedStats | null) => void;
  setListening: (l: { interface: string | null; address: string | null } | null) => void;
  reset: () => void;
}

export const usePassiveSigintStore = create<PassiveSigintState>((set) => ({
  isActive: false,
  passiveHosts: [],
  droppedHosts: 0,
  startTime: null,
  feedStats: null,
  lastSummaryAt: null,
  listening: null,

  setActive: (isActive) => set({ isActive }),
  addPassiveHost: (host) => set((state) => {
    const exists = state.passiveHosts.findIndex(p => p.mac === host.mac && p.ip === host.ip);
    if (exists >= 0) {
      const next = [...state.passiveHosts];
      // Keep the engine's own timestamp rather than the moment the UI saw it.
      next[exists] = { ...next[exists], ...host };
      return { passiveHosts: next };
    }
    /*
      Capped, and the cap is counted. It was 50 with nothing said: the 51st
      host pushed the oldest out of a list the panel describes as complete, and
      a busy segment's early hosts were simply gone. Every row is now kept up to
      a size no LAN in this tool's reach comes near, and past it the panel says
      how many were dropped.
    */
    const next = [host, ...state.passiveHosts];
    const over = Math.max(0, next.length - MAX_PASSIVE_HOSTS);
    return {
      passiveHosts: over ? next.slice(0, MAX_PASSIVE_HOSTS) : next,
      droppedHosts: state.droppedHosts + over,
    };
  }),
  clearHosts: () => set({ passiveHosts: [], droppedHosts: 0 }),
  setStartTime: (startTime) => set({ startTime }),
  applyPassiveSummary: (feedStats) => set({ feedStats, lastSummaryAt: Date.now() }),
  setListening: (listening) => set({ listening }),
  reset: () => set({ isActive: false, passiveHosts: [], droppedHosts: 0, startTime: null, feedStats: null, lastSummaryAt: null, listening: null }),
}));
