/**
 * Which basemap a map shows: the online one while the network answers, the
 * installed offline one when it does not, and back again by itself.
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
 *
 * **Both ways, by itself (v2.1.1).** The offline basemap used to be reached only
 * when the map started with no network or its style never loaded. A connection
 * lost once the map had loaded only raised "imagery may be incomplete", and a
 * connection that came back needed RETRY. Now the map moves:
 *
 *  - to the offline basemap (the installed archive, the grid if there is none)
 *    when the window's `offline` event holds for a moment, or when basemap
 *    tiles keep failing: `lostAfterFailures` of them over at least
 *    `lostAfterMs`, none loading in between. One bad tile is never enough.
 *  - back to the online style when the connection is back. The `online` event
 *    is a hint, and Windows also reports online a network that does not reach
 *    the internet (a phone hotspot in a dead spot), so the map first asks the
 *    online basemap's server: one HEAD request, never answered from the cache,
 *    naming no area. While that fails it asks again, each time after twice
 *    the wait, up to `maxWaitMs`; with no network at all it waits for the
 *    `online` event. The swap back has the watchdog a first load has, so a
 *    portal that answers the request and hangs the tiles cannot leave a blank map.
 *  - and a return lost again within `flapWindowMs` doubles the wait before the
 *    next one, so a link that comes and goes does not swap the map back and forth.
 *  - but a return that fails at once on the style or its sources, not on the
 *    watchdog, ends the returns until the window reports the connection again
 *    or RETRY builds a new map (v2.1.3). The check only asks whether the
 *    server answers, and any answer counts: a web filter's 403 page and a
 *    style that moved answer it too, and the map went back and forth every two
 *    minutes for as long as it was open, with a banner and the data layers
 *    rebuilt each time (review of v2.1.2). Asking with CORS and requiring a 2xx
 *    would have caught the 403 but not a style whose sources fail, and would
 *    stake every return on each provider answering a CORS HEAD request.
 *    When the window reports the connection again, the banner stops saying
 *    the map waits for it (v2.1.4).
 *  - and so does a return on which no basemap tile loads while they keep
 *    failing, if the server still answers when asked again at once (v2.1.4).
 *    SATELLITE is a style written out here, with no document to fail, and
 *    DARK's can come from WebView2's cache: behind a filter that answers the
 *    check and blocks every tile, the map went back and forth, 13 returns in
 *    20 minutes (review of v2.1.3). The error a tile gets cannot tell the
 *    filter from a dead spot (a block page with no CORS header fails as a
 *    network error does), and the tiles take four seconds or more to show
 *    either, long enough for a dead spot to begin after the return. Asked
 *    again, a dead spot does not answer: the connection went, and the returns
 *    go on. A style fails within moments of the first check's answer, so
 *    that path keeps v2.1.3's rule.
 *  - A burst of failed tiles too short to count, on a basemap with no tile
 *    drawn since its style was set, gets `lostAfterMs` for one to load before
 *    the map moves (v2.1.4). A view asks for its tiles at once and a parked
 *    rig asks for no more, so the failures stopped short of the count's time
 *    and the map stayed blank online over an installed archive.
 *
 * The data layers ride every swap: the caller re-registers them on `styledata`.
 * RETRY stays, for an operator who wants the online map tried now.
 */
import { MAP_STYLES } from '../constants';
import { offlineStyleIfReady, resolveOfflineStyle } from '../basemap';

type AddProtocol = Parameters<typeof resolveOfflineStyle>[0];

/** The part of a MapLibre map this needs. */
interface FallbackMap {
  on(type: 'error' | 'sourcedata', listener: (e: any) => void): unknown;
  getSource(id: string): unknown;
  setStyle(style: any, options?: any): unknown;
}

export interface BasemapFallbackOptions {
  /** Display name of the chosen basemap, for the messages. */
  styleName: string;
  /**
   * The online style the map was built for, which it returns to when the
   * connection does. Null for a basemap that needs no network (the flat grid):
   * then nothing is switched on the connection's account.
   */
  remoteStyle: unknown;
  /** Whether the map was created on the offline style already. */
  startOffline: boolean;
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
  /** True while the map is on the offline style, from the start or by a switch. */
  isActive(): boolean;
  /**
   * False while the map waits for the connection to change before it tries the
   * online style again: the last time the map went back to it, its server
   * answered and the style, or every tile of it, failed. The message says so;
   * a caller that adds its own line about coming back by itself should leave
   * it out then. The message is sent again when the connection changes.
   */
  returnsByItself(): boolean;
  /** The caller's layers are on the style: a hang or a failure is no longer fatal. */
  layersRegistered(): void;
  dispose(): void;
}

/** How the map decides the connection has gone, or come back. */
export const CONNECTION_TIMING = {
  /** Basemap tile failures in a row, none loading between, that mean the connection has gone... */
  lostAfterFailures: 6,
  /**
   * ...and the least time from the first of them to the last, in milliseconds.
   * On a basemap with no tile drawn since its style was set, this long from the
   * first of them with none loading is enough: a parked rig asks for no more
   * tiles once a view's have failed.
   */
  lostAfterMs: 4000,
  /** How long the window's `offline` must hold: a roam between access points does not. */
  offlineGraceMs: 2000,
  /** The wait before the first check that the online basemap answers again. */
  settleMs: 3000,
  /** The longest wait between two checks. */
  maxWaitMs: 120_000,
  /** A return lost again within this long was a flap: the next one waits twice as long. */
  flapWindowMs: 60_000,
  /** How long one check may take. */
  probeTimeoutMs: 10_000,
} as const;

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
 * decides only where the map starts; the events and the error handler decide the rest.
 */
export function initialBasemap(remoteStyle: unknown, startOffline: boolean): { style: unknown; fault: string | null } {
  if (!startOffline) return { style: remoteStyle, fault: null };
  const archive = offlineStyleIfReady();
  return archive
    ? { style: archive, fault: `${NO_NETWORK_AT_START}${ON_ARCHIVE}` }
    : { style: MAP_STYLES.OFFLINE, fault: `${NO_NETWORK_AT_START}${ON_GRID}` };
}

const NO_NETWORK_AT_START = 'No network detected at startup';
const ON_ARCHIVE = ' — using the installed offline basemap.';
const ON_GRID = ' — offline grid in use.';
const TILES_STOPPED = 'Basemap tiles stopped arriving';
/** After a return that failed while the server answered: why the map does not go back again by itself. */
const UNTIL_THE_CONNECTION_CHANGES =
  ' Its server answers, but the online basemap does not load, so the map keeps this one until the connection changes.';

/**
 * What to ask to learn whether the online basemap answers: its style document,
 * or for a style written out here, its first source's TileJSON or its tile at
 * zoom 0, which is the whole world and so names no area. Only HTTPS.
 */
export function probeUrlFor(style: unknown): string | null {
  const https = (u: unknown): u is string => typeof u === 'string' && /^https:\/\//i.test(u);
  if (typeof style === 'string') return https(style) ? style : null;
  for (const source of Object.values((style as any)?.sources ?? {})) {
    const s = source as any;
    if (https(s?.url)) return s.url;
    const tile = Array.isArray(s?.tiles) ? s.tiles[0] : null;
    if (https(tile)) return tile.replace('{z}', '0').replace('{x}', '0').replace('{y}', '0');
  }
  return null;
}

/**
 * Whether a request to `url` gets an answer now. Any answer counts, an error
 * page included: the question is whether the network carries the request, and
 * a portal that cannot show a certificate for the provider fails it.
 */
async function answers(url: string, timeoutMs: number): Promise<boolean> {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), timeoutMs);
  try {
    await fetch(url, {
      method: 'HEAD',
      // An opaque answer is enough, and the HTTP cache must not stand in for the network.
      mode: 'no-cors',
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      signal: abort.signal,
    });
    return true;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

/** A tile of the 3D ground (`addTerrain`). It comes from another host than the basemap's. */
const isTerrainSource = (e: any) => e?.source?.type === 'raster-dem';

/**
 * A basemap tile, by the source it came from: the application's own sources are
 * GeoJSON, and the 3D ground's is elevation. The report figure counts its tiles
 * by the same rule.
 *
 * Elevation counted as the basemap until v2.1.5. With 3D on behind a filter
 * that blocks the imagery, every elevation tile that loaded ended the run of
 * failures, and the map stayed blank online over an installed archive (review
 * of v2.1.4); and with only the elevation blocked, its failures could take a
 * good basemap away.
 */
export const isBasemapSource = (e: any) => !!e?.sourceId && e?.source?.type !== 'geojson' && !isTerrainSource(e);

const onlineNow = () => typeof navigator === 'undefined' || navigator.onLine !== false;

export function attachBasemapFallback(map: FallbackMap, opts: BasemapFallbackOptions): BasemapFallback {
  const { styleName, sentinelSource, onFault, addProtocol, tag, remoteStyle } = opts;
  const graceMs = opts.graceMs ?? 1500;
  const watchdogMs = opts.watchdogMs ?? 8000;
  const T = CONNECTION_TIMING;
  const probeUrl = probeUrlFor(remoteStyle);

  let active = opts.startOffline;
  let disposed = false;
  /** Back on the online style, and its layers not registered yet. */
  let returning = false;
  /**
   * The last return failed while the server answered (the style or its sources
   * at once, or every tile of it): no more returns until the window's next
   * `online` event. RETRY builds a new map.
   */
  let refused = false;
  /** Counts the moves to the offline style, so a late archive read cannot act on an earlier one. */
  let offlineMove = 0;
  let graceTimer: ReturnType<typeof setTimeout> | null = null;
  let watchdogTimer: ReturnType<typeof setTimeout> | null = null;
  let offlineTimer: ReturnType<typeof setTimeout> | null = null;
  let returnTimer: ReturnType<typeof setTimeout> | null = null;
  /** Bumped to cancel a check in flight: its answer is then ignored. */
  let returnTicket = 0;
  /** Basemap tile failures since the last one that loaded: how many, and since when. */
  let streak: { failures: number; since: number } | null = null;
  /**
   * A tile of the online basemap has loaded since its style was last set. A
   * return on which none has, while they kept failing, did not work.
   */
  let tileLoaded = false;
  /** Looks again at a burst of failures too short to count, on a basemap with nothing drawn. */
  let burstTimer: ReturnType<typeof setTimeout> | null = null;
  /** When the map last went back online by itself, and how long the next return waits. */
  let returnedAt: number | null = null;
  let holdOff: number = T.settleMs;
  /** What the banner says about the offline style, before why it stays there. */
  let offlineText = '';

  const clearTimers = () => {
    if (graceTimer) clearTimeout(graceTimer);
    if (watchdogTimer) clearTimeout(watchdogTimer);
    graceTimer = null;
    watchdogTimer = null;
  };
  // Not in clearTimers: the caller's layers going on the style is not a tile loading.
  const clearBurst = () => {
    if (burstTimer) clearTimeout(burstTimer);
    burstTimer = null;
  };
  /** The banner for the offline style, and while the map waits for a new connection, why. */
  const showOffline = () => onFault(`${offlineText}${refused ? UNTIL_THE_CONNECTION_CHANGES : ''}`);
  const cancelReturn = () => {
    returnTicket += 1;
    if (returnTimer) clearTimeout(returnTimer);
    returnTimer = null;
  };
  const cancelLost = () => {
    if (offlineTimer) clearTimeout(offlineTimer);
    offlineTimer = null;
  };
  const registered = () => !!map.getSource(sentinelSource);

  /**
   * Replace the flat grid with the installed archive once its header is read.
   *
   * Needed on every road to the offline map: a switch, and a launch with no
   * network, which starts on the grid before the archive has been read. When it
   * lived only inside the fallback, the second road kept the grid up for the
   * whole session over an installed basemap.
   */
  const adoptArchiveWhenRead = (cause: string) => {
    const move = offlineMove;
    void resolveOfflineStyle(addProtocol)
      .then(style => {
        // Re-checked: a map that went back online in the meantime would have
        // the online map taken away from under it.
        if (style && !disposed && active && move === offlineMove) {
          map.setStyle(style as any, { diff: false });
          offlineText = `${cause}${ON_ARCHIVE}`;
          showOffline();
        }
      })
      .catch(err => console.error(`[${tag}] Offline basemap could not be loaded:`, err));
  };

  /** Arm the watchdog for a style that hangs: no error arrives and `load` never fires. */
  const armWatchdog = () => {
    watchdogTimer = setTimeout(() => {
      watchdogTimer = null;
      if (!disposed && !registered()) {
        goOffline('Basemap request timed out (dead spot or captive portal)');
      }
    }, watchdogMs);
  };

  /**
   * Check that the online basemap answers after `ms`, and go back to it if it
   * does; if not, check again after twice the wait. With no network at all
   * there is nothing to check: the `online` event starts this again.
   */
  const tryReturnIn = (ms: number) => {
    cancelReturn();
    if (disposed || !active || remoteStyle == null || !onlineNow()) return;
    const ticket = returnTicket;
    returnTimer = setTimeout(() => {
      returnTimer = null;
      if (!onlineNow()) return;
      void (probeUrl ? answers(probeUrl, T.probeTimeoutMs) : Promise.resolve(true)).then(ok => {
        if (ticket !== returnTicket || disposed || !active) return;
        if (ok && onlineNow()) goOnline();
        else tryReturnIn(Math.min(ms * 2, T.maxWaitMs));
      });
    }, ms);
  };

  /**
   * After a return on which no basemap tile loaded while they kept failing.
   * Either the server answers and its tiles do not load (a web filter's block
   * page, a portal's login page), or the connection went again just after the
   * return (a dead spot). Asked once more, now: an answer means the first, and
   * the map stays put until the connection changes; none means the second, and
   * the returns go on as after any lost connection.
   */
  const refuseIfServerAnswers = () => {
    cancelReturn();
    if (disposed || !active || remoteStyle == null || !onlineNow()) {
      tryReturnIn(holdOff);
      return;
    }
    const ticket = returnTicket;
    void (probeUrl ? answers(probeUrl, T.probeTimeoutMs) : Promise.resolve(true)).then(ok => {
      if (ticket !== returnTicket || disposed || !active) return;
      if (ok && onlineNow()) {
        refused = true;
        showOffline();
      } else {
        tryReturnIn(holdOff);
      }
    });
  };

  /**
   * Swap to the offline style so the data layers still get a home.
   *
   * `why`, when it is not the connection going or the watchdog running out:
   *  - 'failed': the style or its sources failed at once. On the way back to
   *    the online style that means the server answers and the style will not
   *    load, so asking again would only repeat it: the map stays put until the
   *    connection changes.
   *  - 'tiles': its tiles stopped arriving. On a return on which none loaded,
   *    that is the same, if the server still answers: `refuseIfServerAnswers`.
   */
  function goOffline(cause: string, why: 'lost' | 'failed' | 'tiles' = 'lost') {
    if (disposed || active) return;
    if (why === 'failed' && returning) refused = true;
    // Read before the return is forgotten below.
    const returnDrewNothing = why === 'tiles' && returnedAt !== null && !tileLoaded;
    active = true;
    returning = false;
    offlineMove += 1;
    clearTimers();
    clearBurst();
    streak = null;
    // A return that did not last: wait longer before the next one.
    if (returnedAt !== null) {
      holdOff = Date.now() - returnedAt < T.flapWindowMs ? Math.min(holdOff * 2, T.maxWaitMs) : T.settleMs;
      returnedAt = null;
    }
    try {
      // The archive if it has been read, the grid now and the archive later if
      // not: reading its header is a disk read, and the map is already broken.
      const ready = offlineStyleIfReady();
      offlineText = `${cause}${ready ? ON_ARCHIVE : ON_GRID}`;
      showOffline();
      // The failed style never fired `load`; setStyle gives a fresh chance, and
      // the caller's `styledata` handler re-registers its sources.
      map.setStyle((ready ?? MAP_STYLES.OFFLINE) as any, { diff: false });
      if (!ready) adoptArchiveWhenRead(cause);
    } catch (err) {
      console.error(`[${tag}] Offline basemap fallback failed:`, err);
    }
    if (refused) return;
    if (returnDrewNothing) refuseIfServerAnswers();
    else tryReturnIn(holdOff);
  }

  /** Back to the online style, under the watchdog a first load has. */
  function goOnline() {
    if (disposed || !active || remoteStyle == null) return;
    active = false;
    returning = true;
    clearTimers();
    clearBurst();
    streak = null;
    tileLoaded = false;
    returnedAt = Date.now();
    onFault('Connection back — loading the online basemap.');
    try {
      map.setStyle(remoteStyle as any, { diff: false });
    } catch (err) {
      console.error(`[${tag}] Online basemap could not be restored:`, err);
    }
    armWatchdog();
  }

  // Started with no network, on the grid because the archive was not read yet.
  if (opts.startOffline && !offlineStyleIfReady()) adoptArchiveWhenRead(NO_NETWORK_AT_START);

  // Every MapLibre error is surfaced, never swallowed.
  map.on('error', (e: any) => {
    const err = e?.error ?? e;
    console.error(`[${tag}] MapLibre error:`, err?.message ?? err, e?.sourceId ?? '');
    if (disposed) return;

    if (registered()) {
      // The layers are on the style, so this is a tile, sprite or glyph
      // failure: the basemap is patchy but the data drawn over it is intact.
      if (active) return;
      if (isBasemapSource(e)) {
        // One tile is a tile. Failures without a break, for a while, are the connection.
        const now = Date.now();
        if (!streak) streak = { failures: 0, since: now };
        streak.failures += 1;
        if (streak.failures >= T.lostAfterFailures) {
          if (now - streak.since >= T.lostAfterMs) {
            goOffline(TILES_STOPPED, 'tiles');
            return;
          }
          // A view asks for its tiles at once and a parked rig asks for no
          // more, so the failures can stop short of lostAfterMs. A blip on a
          // basemap that has drawn is not worth leaving it for; one with
          // nothing drawn is blank. Look again once lostAfterMs have passed.
          if (!tileLoaded && !burstTimer) {
            burstTimer = setTimeout(() => {
              burstTimer = null;
              if (!disposed && !active && !tileLoaded) goOffline(TILES_STOPPED, 'tiles');
            }, streak.since + T.lostAfterMs - now);
          }
        }
      }
      // Its own words: the basemap may be whole.
      onFault(isTerrainSource(e)
        ? '3D terrain tiles unavailable — the ground may be flat in places.'
        : 'Basemap tiles unavailable — imagery may be incomplete.');
      return;
    }

    if (!e?.sourceId) {
      // A style document, sprite or glyph failure: the style will never load,
      // so `load` never fires. Fall back now.
      goOffline(`Basemap "${styleName}" could not be loaded${onlineNow() ? '' : ' (no network)'}`, 'failed');
      return;
    }

    // A source failure before the layers exist (an unreachable TileJSON, a
    // terrain tile) also blocks `load`. A grace period keeps one bad tile from
    // dropping a working basemap.
    if (!graceTimer) {
      graceTimer = setTimeout(() => {
        graceTimer = null;
        if (!disposed && !registered()) {
          goOffline(`Basemap sources for "${styleName}" are unreachable`, 'failed');
        }
      }, graceMs);
    }
  });

  // A basemap tile that loaded ends a run of failures: the network carried it.
  // MapLibre reports a 404 this way too, which is the server answering.
  map.on('sourcedata', (e: any) => {
    if (!e?.tile || !isBasemapSource(e)) return;
    streak = null;
    clearBurst();
    if (!active) tileLoaded = true;
  });

  // The window's word on the connection, for a basemap that needs one.
  const lost = () => {
    cancelReturn();
    if (offlineTimer) return;
    offlineTimer = setTimeout(() => {
      offlineTimer = null;
      if (!onlineNow()) goOffline('Connection lost');
    }, T.offlineGraceMs);
  };
  const back = () => {
    cancelLost();
    // A new connection may reach what the last one could not: try once more,
    // and stop saying the map waits for one. The Reports map takes its own
    // line about coming back by itself from the same call (review of v2.1.3).
    if (refused) {
      refused = false;
      if (active) showOffline();
    }
    if (active) tryReturnIn(holdOff);
  };
  const follow = remoteStyle != null && typeof window !== 'undefined';
  if (follow) {
    window.addEventListener('offline', lost);
    window.addEventListener('online', back);
  }

  // Captive portals and dead spots can hang a request instead of failing it, in
  // which case no error arrives and `load` never fires.
  if (!opts.startOffline) armWatchdog();

  return {
    isActive: () => active,
    returnsByItself: () => !refused,
    layersRegistered: () => {
      clearTimers();
      if (returning) {
        returning = false;
        onFault(null);
      }
    },
    dispose: () => {
      disposed = true;
      clearTimers();
      clearBurst();
      cancelLost();
      cancelReturn();
      if (follow) {
        window.removeEventListener('offline', lost);
        window.removeEventListener('online', back);
      }
    },
  };
}
