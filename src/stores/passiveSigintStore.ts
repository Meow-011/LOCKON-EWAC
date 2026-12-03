/** LOCKON EWAC — Passive LAN discovery state (session-persistent across navigation) */
import { create } from 'zustand';

/**
 * Mirrors what the engine emits on `passive_host`.
 *
 * `source` (ARP / DHCP / DNS) and `detail` are the engine's real fields;
 * `timestamp` is an ISO string, not epoch millis.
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

interface PassiveSigintState {
  isActive: boolean;
  passiveHosts: PassiveHost[];
  startTime: number | null;
  feedStats: FeedStats | null;
  /** When the authoritative counts were last read, so the panel can say. */
  lastSummaryAt: number | null;

  setActive: (v: boolean) => void;
  addPassiveHost: (host: PassiveHost) => void;
  clearHosts: () => void;
  setStartTime: (t: number | null) => void;
  applyPassiveSummary: (feed: FeedStats | null) => void;
  reset: () => void;
}

export const usePassiveSigintStore = create<PassiveSigintState>((set) => ({
  isActive: false,
  passiveHosts: [],
  startTime: null,
  feedStats: null,
  lastSummaryAt: null,

  setActive: (isActive) => set({ isActive }),
  addPassiveHost: (host) => set((state) => {
    const exists = state.passiveHosts.findIndex(p => p.mac === host.mac && p.ip === host.ip);
    if (exists >= 0) {
      const next = [...state.passiveHosts];
      // Keep the engine's own timestamp rather than the moment the UI saw it.
      next[exists] = { ...next[exists], ...host };
      return { passiveHosts: next };
    }
    return { passiveHosts: [host, ...state.passiveHosts].slice(0, 50) };
  }),
  clearHosts: () => set({ passiveHosts: [] }),
  setStartTime: (startTime) => set({ startTime }),
  applyPassiveSummary: (feedStats) => set({ feedStats, lastSummaryAt: Date.now() }),
  reset: () => set({ isActive: false, passiveHosts: [], startTime: null, feedStats: null, lastSummaryAt: null }),
}));
