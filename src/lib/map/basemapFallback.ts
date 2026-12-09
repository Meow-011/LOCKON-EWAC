/**
 * What a map does when its basemap does not arrive.
 *
 * Shared by the dashboard (`MapView`) and the Reports page (`ReportMap`). The
 * dashboard's version was the one that had been worked on: a grace period so one
 * bad tile does not drop a working basemap, a watchdog for a request that hangs,
 * and the installed offline archive in place of the flat grid. The Reports map
 * kept its own handler, which switched to the grid for good on *any* error and
 * never looked for the archive. With an offline basemap installed and no
 * network, the dashboard and the PDF figure showed streets and the Reports map
 * a black grid; with 3D on, one failed terrain tile degraded a working basemap.
 *
 * One copy now, so the two maps cannot behave differently again.
 */
import { MAP_STYLES } from '../constants';
import { offlineStyleIfReady, resolveOfflineStyle } from '../basemap';

type AddProtocol = Parameters<typeof resolveOfflineStyle>[0];

/** The part of a MapLibre map this needs. */
interface FallbackMap {
  on(type: 'error', listener: (e: any) => void): unknown;
  getSource(id: string): unknown;
  setStyle(style: any, options?: any): unknown;
}

export interface BasemapFallbackOptions {
  /** Display name of the chosen basemap, for the messages. */
  styleName: string;
  /** Whether the map was created on the offline style already. */
  startOffline: boolean;
  /** navigator.onLine when the map was created; a hint, used only in messages. */
  online: boolean;
  /** A source the caller adds with its data layers: present means "registered". */
  sentinelSource: string;
  /** Show a message about the basemap, or clear it with null. */
  onFault: (message: string | null) => void;
  addProtocol: AddProtocol;
  /** Prefix for console messages. */
  tag: string;
  /** Milliseconds a failing source gets before the style is given up on. */
  graceMs?: number;
  /** Milliseconds before a style that neither loads nor fails is given up on. */
  watchdogMs?: number;
}

export interface BasemapFallback {
  /** True once the map is on the offline style, from the start or by fallback. */
  isActive(): boolean;
  /** The caller's layers are on the style: a hang or a failure is no longer fatal. */
  layersRegistered(): void;
  dispose(): void;
}

/**
 * Start reading the installed archive now, whether or not it is needed yet.
 *
 * The expensive moment is the first tile error on a rig that has just lost its
 * connection, when the operator is already looking at a broken map. Reading the
 * header at mount means the style is usually resolved by then and the swap is
 * immediate. It is a no-op when no archive is installed.
 */
export function prefetchOfflineBasemap(addProtocol: AddProtocol): void {
  void resolveOfflineStyle(addProtocol)
    .catch(() => { /* reported by the Settings card, not by a map toast */ });
}

/**
 * The style a map should be created with, and what to say about it.
 *
 * navigator.onLine is only a hint (a captive portal still reports online), so it
 * decides only where the map starts; the error handler decides the rest.
 */
export function initialBasemap(remoteStyle: unknown, startOffline: boolean): { style: unknown; fault: string | null } {
  if (!startOffline) return { style: remoteStyle, fault: null };
  const archive = offlineStyleIfReady();
  return archive
    ? { style: archive, fault: 'No network detected at startup — using the installed offline basemap.' }
    : { style: MAP_STYLES.OFFLINE, fault: 'No network detected at startup — offline grid basemap in use.' };
}

export function attachBasemapFallback(map: FallbackMap, opts: BasemapFallbackOptions): BasemapFallback {
  const { styleName, sentinelSource, onFault, addProtocol, tag } = opts;
  const graceMs = opts.graceMs ?? 1500;
  const watchdogMs = opts.watchdogMs ?? 8000;

  let active = opts.startOffline;
  let disposed = false;
  let graceTimer: ReturnType<typeof setTimeout> | null = null;
  let watchdogTimer: ReturnType<typeof setTimeout> | null = null;

  const clearTimers = () => {
    if (graceTimer) clearTimeout(graceTimer);
    if (watchdogTimer) clearTimeout(watchdogTimer);
    graceTimer = null;
    watchdogTimer = null;
  };
  const registered = () => !!map.getSource(sentinelSource);

  /**
   * Replace the flat grid with the installed archive once its header is read.
   *
   * Needed on both roads to the offline map: a fallback, and a launch with no
   * network, which starts on the grid before the archive has been read. When it
   * lived only inside the fallback, the second road kept the grid up for the
   * whole session over an installed basemap.
   */
  const adoptArchiveWhenRead = () => {
    void resolveOfflineStyle(addProtocol)
      .then(style => {
        // Re-checked: an operator who pressed RETRY in the meantime is back on
        // the remote basemap, and swapping it out from under them would undo it.
        if (style && !disposed && active) {
          map.setStyle(style as any, { diff: false });
          onFault('No network — using the installed offline basemap.');
        }
      })
      .catch(err => console.error(`[${tag}] Offline basemap could not be loaded:`, err));
  };

  /** Swap to the offline style so the data layers still get a home. */
  const fallBack = (reason: string) => {
    if (disposed || active) return;
    active = true;
    clearTimers();
    onFault(reason);
    try {
      // The archive if it has been read, the grid now and the archive later if
      // not: reading its header is a disk read, and the map is already broken.
      const ready = offlineStyleIfReady();
      // The failed style never fired `load`; setStyle gives a fresh chance, and
      // the caller's `styledata` handler re-registers its sources.
      map.setStyle((ready ?? MAP_STYLES.OFFLINE) as any, { diff: false });
      if (!ready) adoptArchiveWhenRead();
    } catch (err) {
      console.error(`[${tag}] Offline basemap fallback failed:`, err);
    }
  };

  // Started with no network, on the grid because the archive was not read yet.
  if (opts.startOffline && !offlineStyleIfReady()) adoptArchiveWhenRead();

  // Every MapLibre error is surfaced, never swallowed.
  map.on('error', (e: any) => {
    const err = e?.error ?? e;
    console.error(`[${tag}] MapLibre error:`, err?.message ?? err, e?.sourceId ?? '');
    if (disposed) return;

    if (registered()) {
      // The layers are on the style, so this is a tile, sprite or glyph
      // failure: the basemap is patchy but the data drawn over it is intact.
      if (!active) onFault('Basemap tiles unavailable — imagery may be incomplete.');
      return;
    }

    if (!e?.sourceId) {
      // A style document, sprite or glyph failure: the style will never load,
      // so `load` never fires. Fall back now.
      fallBack(`Basemap "${styleName}" could not be loaded${opts.online ? '' : ' (no network)'} — offline grid in use.`);
      return;
    }

    // A source failure before the layers exist (an unreachable TileJSON, a
    // terrain tile) also blocks `load`. A grace period keeps one bad tile from
    // dropping a working basemap.
    if (!graceTimer) {
      graceTimer = setTimeout(() => {
        graceTimer = null;
        if (!disposed && !registered()) {
          fallBack(`Basemap sources for "${styleName}" are unreachable — offline grid in use.`);
        }
      }, graceMs);
    }
  });

  // Captive portals and dead spots can hang a request instead of failing it, in
  // which case no error arrives and `load` never fires.
  if (!opts.startOffline) {
    watchdogTimer = setTimeout(() => {
      watchdogTimer = null;
      if (!disposed && !registered()) {
        fallBack('Basemap request timed out (dead spot or captive portal) — offline grid in use.');
      }
    }, watchdogMs);
  }

  return {
    isActive: () => active,
    layersRegistered: clearTimers,
    dispose: () => {
      disposed = true;
      clearTimers();
    },
  };
}
