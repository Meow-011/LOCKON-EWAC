/** LOCKON EWAC — UI Preferences State */
import { create } from 'zustand';
import { persist } from 'zustand/middleware';

import type { VideoQuality } from '../lib/report/replayVideo';

/** `null` means the normal split view: map beside feed, KPI row below. */
export type DashboardFocus = 'map' | 'feed' | null;

/**
 * What INTEL ARCHIVE should show when it next opens, set by the panels that
 * send the operator there after saving: one archive selected, several ticked
 * under MULTI for a merge, and whether to start the PDF straight away. Read and
 * cleared by the page as it mounts.
 */
export interface ReportsIntent {
  select: string[];
  exportPdf?: boolean;
}

interface UIState {
  sidebarCollapsed: boolean;
  /**
   * Which dashboard panel is expanded, if any.
   *
   * One value rather than a boolean per panel: two independent flags can both
   * be true, and the dashboard then hides the map *and* the feed and renders
   * an empty grid. Making it a single focus means that state cannot be
   * represented at all.
   */
  dashboardFocus: DashboardFocus;
  showScanFeed: boolean;
  selectedBssid: string | null;
  egoVehicle: string;
  showMissionArchive: boolean;
  reportsIntent: ReportsIntent | null;
  /** SAVE VIDEO's quality, kept so the operator chooses it once. */
  videoQuality: VideoQuality;

  // Actions
  toggleSidebar: () => void;
  /** Expand a panel, or collapse it again if it is already the focused one. */
  toggleDashboardFocus: (panel: Exclude<DashboardFocus, null>) => void;
  clearDashboardFocus: () => void;
  toggleScanFeed: () => void;
  setSelectedBssid: (bssid: string | null) => void;
  setEgoVehicle: (vehicle: string) => void;
  setShowMissionArchive: (show: boolean) => void;
  setReportsIntent: (intent: ReportsIntent | null) => void;
  setVideoQuality: (quality: VideoQuality) => void;
}

export const useUIStore = create<UIState>()(
  persist(
    (set) => ({
      sidebarCollapsed: false,
      dashboardFocus: null as DashboardFocus,
      showScanFeed: true,
      selectedBssid: null,
      egoVehicle: 'car1.svg',
      showMissionArchive: false,
      reportsIntent: null,
      videoQuality: 'high' as VideoQuality,

      toggleSidebar: () => set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),
      toggleDashboardFocus: (panel) =>
        set((s) => ({ dashboardFocus: s.dashboardFocus === panel ? null : panel })),
      clearDashboardFocus: () => set({ dashboardFocus: null }),
      toggleScanFeed: () => set((s) => ({ showScanFeed: !s.showScanFeed })),
      setSelectedBssid: (bssid) => set({ selectedBssid: bssid }),
      setEgoVehicle: (vehicle) => set({ egoVehicle: vehicle }),
      setShowMissionArchive: (show) => set({ showMissionArchive: show }),
      setReportsIntent: (intent) => set({ reportsIntent: intent }),
      setVideoQuality: (quality) => set({ videoQuality: quality }),
    }),
    {
      name: 'lockon-uistore-storage',
      partialize: (state) => ({ egoVehicle: state.egoVehicle, videoQuality: state.videoQuality }),
    }
  )
);
