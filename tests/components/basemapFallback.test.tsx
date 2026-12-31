/**
 * What the map does when the basemap does not arrive.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * Four paths lead to a degraded basemap and none of them had a test: a start with
 * no network, a style-level failure, a source-level failure with a grace period,
 * and a watchdog for a request that hangs instead of failing. They are the paths
 * taken in exactly the conditions this tool is built for — a rig in a dead spot,
 * a captive portal, no connection at all — and they were verified by opening the
 * application somewhere with bad signal.
 *
 * They were untestable because they are driven by MapLibre events that never
 * arrive in jsdom and by timers. With a stub that records calls and lets a test
 * fire `error` by hand, and vitest's fake clock, they are ordinary assertions.
 *
 * The property that matters most is the one in the banner's second line:
 * **a degraded basemap must never imply the scan has failed.** The map is the
 * only thing that broke; the contacts, the track and the recording are untouched.
 * An operator who reads "BASEMAP DEGRADED" and stops surveying has been misled by
 * this application, which is the specific harm these paths exist to avoid.
 *
 * Since v2.1.1 the map also moves by itself mid-session: to the offline basemap
 * when the connection goes, back to the online one when it answers again. Those
 * tests are at the end. The check that the online basemap answers is a `fetch`,
 * which `setup.ts` answers here: no test reaches another machine.
 */
import { describe, expect, test, beforeEach, afterEach, vi } from 'vitest';
import { act, cleanup, render, screen } from '@testing-library/react';

import { MapView } from '../../src/components/dashboard/MapView';
import { useMissionStore } from '../../src/stores/missionStore';
import { useUIStore } from '../../src/stores/uiStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { MAP_STYLES, REPORT_MAP_OFFLINE_STYLE, REPORT_MAP_STYLE } from '../../src/lib/constants';
import { CONNECTION_TIMING as T } from '../../src/lib/map/basemapFallback';
import { basemapNote, captureSurveyMap } from '../../src/lib/report/surveyMap';
import { instances, markers, resetMapStub } from './stubs/maplibre-gl';
import { whenInvoke } from './stubs/api-core';
import { net } from './setup';

/*
  The installed archive, when a test wants one. Reading a real PMTiles header is
  `tests/basemap.test.mjs`'s business; here only *when* the style arrives
  matters, so `resolveOfflineStyle` hands back a fixed style after the map
  exists. Every other test leaves this null and gets the real module.
*/
const archive = vi.hoisted(() => ({ style: null as unknown }));
vi.mock('../../src/lib/basemap', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/lib/basemap')>();
  return {
    ...real,
    resolveOfflineStyle: (async (...a: Parameters<typeof real.resolveOfflineStyle>) =>
      archive.style ?? real.resolveOfflineStyle(...a)) as typeof real.resolveOfflineStyle,
  };
});

function mount() {
  render(<MapView />);
  return instances[0];
}

/** The style the map is currently showing, as the stub recorded it. */
const currentStyle = (map: any) => map.record.styles[map.record.styles.length - 1];

beforeEach(() => {
  archive.style = null;
  resetMapStub();
  whenInvoke('basemap_status', () => ({ installed: false, path: 'x', size_bytes: 0 }));
  useMissionStore.setState({ accessPoints: new Map(), pathCoords: [] } as any);
  // `navigator.onLine` is a hint the component reads for its starting choice.
  Object.defineProperty(window.navigator, 'onLine', { value: true, configurable: true });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('a style that will never load', () => {
  test('an error with no sourceId falls back immediately', () => {
    /*
      No `sourceId` means the failure is the style document, the sprite or the
      glyphs — the style will never load, so `load` will never fire, so waiting
      achieves nothing. This is the one path that must not be given a grace
      period: the operator would stare at a blank panel for it.
    */
    const map = mount();
    const before = map.record.styles.length;
    act(() => { map.emit('error', { error: new Error('style 404') }); });

    expect(map.record.styles.length).toBeGreaterThan(before);
    expect(screen.getByText(/BASEMAP DEGRADED/)).toBeTruthy();
  });

  test('the banner states that the survey is unaffected', () => {
    // The whole point of the banner. A degraded basemap is a broken picture, not
    // a broken scan, and an operator who stops surveying has been misled.
    const map = mount();
    act(() => { map.emit('error', { error: new Error('style 404') }); });

    expect(screen.getByText(/Scanning, GPS logging and recording are UNAFFECTED/)).toBeTruthy();
  });

  test('the data layers are registered onto the replacement style', () => {
    /*
      The reason the registration lives in a named function rather than inside a
      `load` handler: a style swap drops every source the application owns, and
      the failed style never fired `load` in the first place. Trapping it in
      `load` left the operator with a working grid and no track or contacts on it.
    */
    const map = mount();
    act(() => { map.emit('error', { error: new Error('style 404') }); });
    act(() => { map.emit('styledata'); });

    expect(map.record.sources.has('aps-data')).toBe(true);
    expect(map.record.sources.has('gps-path')).toBe(true);
  });
});

describe('a start with no network', () => {
  test('the installed archive replaces the grid once it has been read', async () => {
    /*
      How a rig is opened in the field: no signal at launch. The map starts on
      the flat grid because reading the archive's header is a disk read it does
      not wait for. The swap to the archive used to exist only on the
      lost-the-network-later path, and a cold start marks that path taken before
      the header is read, so the grid stayed up over an installed basemap for the
      whole session. Found by check:map:onscreen on the built application.
    */
    Object.defineProperty(window.navigator, 'onLine', { value: false, configurable: true });
    archive.style = { version: 8, name: 'installed archive', sources: {}, layers: [] };

    const map = mount();
    expect(currentStyle(map)).not.toBe(archive.style);   // the grid, first

    await act(async () => { await Promise.resolve(); await Promise.resolve(); });

    expect(currentStyle(map)).toBe(archive.style);
    expect(screen.getByText(/using the installed offline basemap/i)).toBeTruthy();
  });
});

/** The smallest PMTiles v3 archive the reader accepts, as the host returns it. */
function tinyArchiveBase64(
  bounds: [number, number, number, number] = [100.3, 13.5, 100.9, 14.0],
  maxZoom = 12,
): string {
  const bytes = new Uint8Array(128);
  const v = new DataView(bytes.buffer);
  'PMTiles'.split('').forEach((c, i) => { bytes[i] = c.charCodeAt(0); });
  bytes[7] = 3;
  const u64 = (at: number, n: number) => v.setBigUint64(at, BigInt(n), true);
  u64(8, 127); u64(16, 1); u64(24, 128); u64(32, 0); u64(40, 128); u64(48, 0);
  u64(56, 128); u64(64, 0); u64(72, 0); u64(80, 0); u64(88, 0);
  bytes[96] = 1; bytes[97] = 1; bytes[98] = 1; bytes[99] = 1; bytes[100] = 0; bytes[101] = maxZoom;
  bounds.forEach((deg, i) => v.setInt32(102 + 4 * i, Math.round(deg * 1e7), true));
  return btoa(String.fromCharCode(...bytes));
}

describe('an archive installed while the application runs', () => {
  test('RETRY after installing it falls back to the archive, not the grid', async () => {
    /*
      `resolveOfflineStyle` cached "nothing installed" for the life of the
      process. The Settings card tells the operator to copy the archive in; the
      map never looked again, and every later fallback drew the flat grid over
      an installed basemap until the application was restarted.
    */
    const { resetOfflineStyle } = await import('../../src/lib/basemap');
    resetOfflineStyle();
    const first = mount();
    act(() => { first.emit('error', { error: new Error('style 404') }); });
    await act(async () => { await new Promise(r => setTimeout(r, 0)); });
    expect(currentStyle(first).sources?.protomaps).toBeUndefined();   // the grid: nothing installed

    // The operator installs the archive and presses RETRY.
    const b64 = tinyArchiveBase64();
    whenInvoke('basemap_status', () => ({ installed: true, path: 'x', size_bytes: 128 }));
    whenInvoke('read_basemap_range', () => b64);
    act(() => { screen.getByText('RETRY').click(); });
    await act(async () => { await new Promise(r => setTimeout(r, 0)); });

    const second = instances[instances.length - 1];
    expect(second).not.toBe(first);
    act(() => { second.emit('error', { error: new Error('style 404') }); });
    // The header read and the style module load are a few turns of the loop.
    await act(async () => { for (let i = 0; i < 20 && !currentStyle(second).sources?.protomaps; i++) await new Promise(r => setTimeout(r, 10)); });

    const style = currentStyle(second);
    expect(Object.keys(style.sources ?? {})).toContain('protomaps');
    expect(style.sources.protomaps.maxzoom).toBe(12);
    resetOfflineStyle();
  });
});

describe('the vehicle after RETRY', () => {
  test('the rebuilt marker keeps its skin and the scanning ring', () => {
    /*
      RETRY rebuilds the map while the view stays mounted, and every rebuild
      makes a new vehicle element. The skin and the scanning ring were applied
      by effects keyed only on the skin and on `scanning`, so neither ran again:
      the new vehicle had no image at all and the ring was gone.
    */
    act(() => {
      useUIStore.setState({ egoVehicle: 'car_blue' } as any);
      useEngineStore.setState({ scanning: true } as any);
    });
    const first = mount();
    act(() => { first.emit('error', { error: new Error('style 404') }); });
    act(() => { screen.getByText('RETRY').click(); });
    expect(instances[instances.length - 1]).not.toBe(first);

    const egos = markers.filter(m => m.element?.dataset.testid === 'ego-vehicle');
    const el = egos[egos.length - 1].element as HTMLElement;
    const car = el.querySelector<HTMLElement>('.z-10')!;
    const ring = el.querySelector<HTMLElement>('.rounded-full')!;
    expect(car.style.backgroundImage).toContain('car_blue');
    expect(ring.classList.contains('opacity-100')).toBe(true);
    act(() => { useEngineStore.setState({ scanning: false } as any); });
  });
});

describe('a source that fails', () => {
  test('one bad tile does not drop a working basemap', () => {
    /*
      A source-level error before the layers exist gets 1.5 seconds, because a
      single unreachable tile is not a reason to abandon a basemap that is
      otherwise fine.
    */
    vi.useFakeTimers();
    const map = mount();
    const before = map.record.styles.length;

    act(() => { map.emit('error', { sourceId: 'carto', error: new Error('tile 503') }); });
    act(() => { vi.advanceTimersByTime(1000); });
    expect(map.record.styles.length).toBe(before);

    // And if the style comes good inside the grace period, nothing is swapped.
    act(() => { map.emit('load'); });
    act(() => { vi.advanceTimersByTime(2000); });
    expect(map.record.styles.length).toBe(before);
  });

  test('a source that is still failing after the grace period is given up on', () => {
    vi.useFakeTimers();
    const map = mount();
    const before = map.record.styles.length;

    act(() => { map.emit('error', { sourceId: 'carto', error: new Error('tile 503') }); });
    act(() => { vi.advanceTimersByTime(2000); });

    expect(map.record.styles.length).toBeGreaterThan(before);
  });
});

describe('a request that hangs', () => {
  test('the watchdog fires when nothing fails and nothing loads', () => {
    /*
      A captive portal answers the request and never completes it, so no `error`
      arrives and `load` never fires. Without the watchdog the panel stays blank
      for ever, which looks like the application has crashed.
    */
    vi.useFakeTimers();
    const map = mount();
    const before = map.record.styles.length;

    act(() => { vi.advanceTimersByTime(9000); });

    expect(map.record.styles.length).toBeGreaterThan(before);
    expect(screen.getByText(/BASEMAP DEGRADED/)).toBeTruthy();
  });

  test('a map that loaded in time is not taken away from the operator', () => {
    vi.useFakeTimers();
    const map = mount();
    act(() => { map.emit('load'); });
    const after = map.record.styles.length;

    act(() => { vi.advanceTimersByTime(9000); });

    expect(map.record.styles.length).toBe(after);
    expect(screen.queryByText(/BASEMAP DEGRADED/)).toBeNull();
  });
});

describe('once the layers exist', () => {
  test('a later tile error is reported without swapping the style', () => {
    /*
      After registration, a tile error means patchy imagery over a basemap that is
      otherwise working. Swapping to the offline grid at that point would take a
      better map away from the operator to tell them about a worse problem.
    */
    const map = mount();
    act(() => { map.emit('load'); });
    const after = map.record.styles.length;

    act(() => { map.emit('error', { sourceId: 'carto', error: new Error('tile 503') }); });

    expect(map.record.styles.length).toBe(after);
    expect(screen.getByText(/imagery may be incomplete/i)).toBeTruthy();
  });
});

/*
  The connection, mid-session (review of v2.1.0, item 2).

  The offline basemap was reached only at startup or when the style never
  loaded. A connection lost once the map had loaded left the online style up
  with holes in it and a line saying "imagery may be incomplete", and one that
  came back needed RETRY. The owner's design: online, the online map; no
  connection, the installed offline one; and between the two by itself.
*/
const setOnline = (on: boolean) =>
  Object.defineProperty(window.navigator, 'onLine', { value: on, configurable: true });
const goesOffline = () => act(() => { setOnline(false); window.dispatchEvent(new Event('offline')); });
const comesBack = () => act(() => { setOnline(true); window.dispatchEvent(new Event('online')); });
/** Run the fake clock forward, and the promises its timers start. */
const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
/** Let promises already started settle: an archive read, a check's answer. */
const settle = () => act(async () => { for (let i = 0; i < 10; i++) await Promise.resolve(); });
/** A basemap tile, failed or loaded, as MapLibre reports one: its source comes with it. */
const tileFails = (map: any) => map.emit('error', {
  sourceId: 'carto', source: { type: 'vector' }, tile: {}, error: new Error('Failed to fetch'),
});
const tileLoads = (map: any, type = 'vector') => map.emit('sourcedata', {
  sourceId: type === 'geojson' ? 'aps-data' : 'carto', source: { type }, tile: {}, dataType: 'source',
});

describe('a connection lost once the map has loaded', () => {
  test('the map moves to the installed archive, and the contacts and track go with it', async () => {
    vi.useFakeTimers();
    archive.style = { version: 8, name: 'installed archive', sources: {}, layers: [] };
    const map = mount();
    act(() => { map.emit('load'); });
    const online = currentStyle(map);

    goesOffline();
    await wait(T.offlineGraceMs - 500);
    expect(currentStyle(map)).toBe(online);   // not yet: a roam between access points is shorter

    await wait(500);
    await settle();
    expect(currentStyle(map)).toBe(archive.style);
    expect(screen.getByText(/Connection lost — using the installed offline basemap/)).toBeTruthy();
    expect(screen.getByText(/Scanning, GPS logging and recording are UNAFFECTED/)).toBeTruthy();

    // The swap dropped every source the application owns; the next styledata puts them back.
    expect(map.record.sources.has('aps-data')).toBe(false);
    act(() => { map.emit('styledata'); });
    expect(map.record.sources.has('aps-data')).toBe(true);
    expect(map.record.sources.has('gps-path')).toBe(true);
    // With no network there is nothing to ask.
    await wait(T.maxWaitMs);
    expect(net.requests).toHaveLength(0);
  });

  test('a connection that drops for a moment does not touch the map', async () => {
    vi.useFakeTimers();
    const map = mount();
    act(() => { map.emit('load'); });
    const before = map.record.styles.length;

    goesOffline();
    await wait(1000);
    comesBack();
    await wait(T.offlineGraceMs * 5);

    expect(map.record.styles.length).toBe(before);
    expect(screen.queryByText(/BASEMAP DEGRADED/)).toBeNull();
    expect(net.requests).toHaveLength(0);
  });

  test('tiles that keep failing move the map offline; one burst of failures does not', async () => {
    /*
      Windows keeps calling a network connected when it no longer reaches the
      internet (a phone hotspot in a dead spot), so the `offline` event never
      comes. Tiles that keep failing, with none loading in between, are then the
      only sign. One burst is not, on a basemap that has drawn: a view needs
      many tiles, and a blip fails them all at once. (With nothing drawn, the
      burst is a blank map: see "a parked rig" below.)
    */
    vi.useFakeTimers();
    const map = mount();
    act(() => { map.emit('load'); });
    act(() => { tileLoads(map); });
    const online = currentStyle(map);

    act(() => { for (let i = 0; i < T.lostAfterFailures * 2; i++) tileFails(map); });
    await wait(T.lostAfterMs * 3);
    expect(currentStyle(map)).toBe(online);
    expect(screen.getByText(/imagery may be incomplete/i)).toBeTruthy();

    // Still failing, long after the first: the connection has gone.
    act(() => { tileFails(map); });
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);   // nothing installed: the grid
    expect(screen.getByText(/Basemap tiles stopped arriving — offline grid in use/)).toBeTruthy();
  });

  test('a basemap tile that loads in between is the network working; the map\'s own data is not', async () => {
    vi.useFakeTimers();
    const map = mount();
    act(() => { map.emit('load'); });
    act(() => { tileLoads(map); });   // a basemap that has drawn
    const online = currentStyle(map);

    act(() => { for (let i = 0; i < T.lostAfterFailures; i++) tileFails(map); });
    await wait(T.lostAfterMs);
    act(() => { tileLoads(map); });
    await wait(1000);
    act(() => { tileFails(map); });
    expect(currentStyle(map)).toBe(online);

    // The contacts' and track's own GeoJSON say nothing about the basemap's server.
    act(() => { for (let i = 0; i < T.lostAfterFailures; i++) tileFails(map); });
    await wait(T.lostAfterMs);
    act(() => { tileLoads(map, 'geojson'); });
    act(() => { tileFails(map); });
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);
  });

  /*
    A parked rig (review of v2.1.3, positions-map-engine finding 1). A view asks
    for its tiles at once, and a rig that does not move asks for no more, so the
    failures stopped short of lostAfterMs and the map stayed online and blank,
    saying only that imagery may be incomplete, over an installed archive.
  */
  test('a parked rig whose view\'s tiles all failed at once gets the installed archive, not a blank online map', async () => {
    vi.useFakeTimers();
    archive.style = { version: 8, name: 'installed archive', sources: {}, layers: [] };
    const map = mount();
    act(() => { map.emit('load'); });
    const online = currentStyle(map);

    act(() => { for (let i = 0; i < T.lostAfterFailures; i++) tileFails(map); });
    await wait(T.lostAfterMs - 1);
    expect(currentStyle(map)).toBe(online);   // a tile may yet load
    await wait(1);
    await settle();
    expect(currentStyle(map)).toBe(archive.style);
    expect(screen.getByText(/Basemap tiles stopped arriving — using the installed offline basemap/)).toBeTruthy();
  });

  /*
    3D on (review of v2.1.4, retest-report LOW 5). The ground's elevation tiles
    come from another host than the imagery, and counted as basemap tiles: each
    one that loaded ended the run of failures, so behind a filter that blocks
    the imagery alone the map stayed blank online for as long as it was open.
  */
  const terrainTile = { sourceId: 'terrain', source: { type: 'raster-dem' }, tile: {} };
  const terrainLoads = (map: any) => map.emit('sourcedata', { ...terrainTile, dataType: 'source' });
  const terrainFails = (map: any) => map.emit('error', { ...terrainTile, error: new Error('403') });

  test('with 3D on, elevation tiles that load do not hide a basemap that is blocked', async () => {
    vi.useFakeTimers();
    archive.style = { version: 8, name: 'installed archive', sources: {}, layers: [] };
    const map = mount();
    act(() => { map.emit('load'); });

    for (let i = 0; i < T.lostAfterFailures; i++) {
      act(() => { tileFails(map); terrainLoads(map); });
      await wait(T.lostAfterMs / T.lostAfterFailures);
    }
    await wait(1000);
    await settle();
    expect(currentStyle(map)).toBe(archive.style);
    expect(screen.getByText(/Basemap tiles stopped arriving — using the installed offline basemap/)).toBeTruthy();
  });

  test('elevation tiles that fail do not take a good basemap away, and are not called the basemap', async () => {
    vi.useFakeTimers();
    const map = mount();
    act(() => { map.emit('load'); });
    act(() => { tileLoads(map); });
    const online = currentStyle(map);

    for (let i = 0; i < T.lostAfterFailures * 2; i++) {
      act(() => { terrainFails(map); });
      await wait(T.lostAfterMs / 2);
    }
    expect(currentStyle(map)).toBe(online);
    expect(screen.getByText(/3D terrain tiles unavailable — the ground may be flat in places/)).toBeTruthy();
    expect(screen.queryByText(/Basemap tiles unavailable|stopped arriving/)).toBeNull();
  });

  test('a parked rig whose basemap draws a tile in that time keeps the online map', async () => {
    vi.useFakeTimers();
    const map = mount();
    act(() => { map.emit('load'); });
    const online = currentStyle(map);

    act(() => { for (let i = 0; i < T.lostAfterFailures; i++) tileFails(map); });
    await wait(T.lostAfterMs / 2);
    act(() => { tileLoads(map); });
    await wait(T.lostAfterMs * 3);
    expect(currentStyle(map)).toBe(online);
    expect(screen.getByText(/imagery may be incomplete/i)).toBeTruthy();
    expect(screen.queryByText(/stopped arriving/)).toBeNull();
  });

  test('a map closed while it waits on a burst leaves no timer behind', async () => {
    vi.useFakeTimers();
    const map = mount();
    act(() => { map.emit('load'); });
    act(() => { for (let i = 0; i < T.lostAfterFailures; i++) tileFails(map); });
    const styles = map.record.styles.length;
    cleanup();

    expect(vi.getTimerCount()).toBe(0);
    await wait(T.lostAfterMs * 2);
    expect(map.record.styles).toHaveLength(styles);
  });

  test('a map that has been closed no longer follows the connection', async () => {
    vi.useFakeTimers();
    const added = vi.spyOn(window, 'addEventListener');
    const removed = vi.spyOn(window, 'removeEventListener');
    try {
      const map = mount();
      act(() => { map.emit('load'); });
      const before = map.record.styles.length;
      cleanup();

      goesOffline();
      await wait(T.offlineGraceMs * 2);
      expect(map.record.styles.length).toBe(before);
      // Nor is anything of it left listening: a style change or RETRY builds a new map each time.
      const connection = (spy: typeof added) => spy.mock.calls
        .filter(([type]) => type === 'online' || type === 'offline').map(([, listener]) => listener);
      expect(connection(added).length).toBeGreaterThan(0);
      expect(connection(removed)).toEqual(expect.arrayContaining(connection(added)));
    } finally {
      added.mockRestore();
      removed.mockRestore();
    }
  });
});

describe('a connection that comes back', () => {
  /** A map started with no network, on the grid: nothing is installed in these. */
  async function startedOffline() {
    vi.useFakeTimers();
    setOnline(false);
    const map = mount();
    await settle();
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);
    return map;
  }

  test('the map goes back to the online style once its server answers, and the banner clears', async () => {
    const map = await startedOffline();
    expect(screen.getByText(/No network detected at startup/)).toBeTruthy();
    net.reachable = true;

    comesBack();
    await wait(T.settleMs - 1);
    expect(net.requests).toHaveLength(0);
    await wait(1);
    await settle();

    // One request, to the style it returns to, that the HTTP cache cannot answer.
    expect(net.requests).toHaveLength(1);
    expect(net.requests[0].url).toBe(MAP_STYLES.DARK);
    expect(net.requests[0].init).toMatchObject({ method: 'HEAD', cache: 'no-store', credentials: 'omit' });
    expect(currentStyle(map)).toBe(MAP_STYLES.DARK);
    expect(screen.getByText(/Connection back — loading the online basemap/)).toBeTruthy();

    // The online style loads and the layers go on it: the banner has nothing left to say.
    act(() => { map.emit('styledata'); });
    expect(map.record.sources.has('aps-data')).toBe(true);
    expect(screen.queryByText(/BASEMAP DEGRADED/)).toBeNull();
  });

  test('a portal that answers the check and hangs the map is left by the watchdog, and the next try waits longer', async () => {
    const map = await startedOffline();
    net.reachable = true;
    comesBack();
    await wait(T.settleMs);
    await settle();
    expect(currentStyle(map)).toBe(MAP_STYLES.DARK);

    // Nothing loads and nothing fails: the watchdog a first load has.
    await wait(8000);
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);
    expect(screen.getByText(/timed out \(dead spot or captive portal\)/)).toBeTruthy();

    // A return that did not last: twice the wait before the next.
    const asked = net.requests.length;
    await wait(T.settleMs * 2 - 1);
    await settle();
    expect(net.requests).toHaveLength(asked);
    await wait(1);
    await settle();
    expect(net.requests).toHaveLength(asked + 1);
    expect(currentStyle(map)).toBe(MAP_STYLES.DARK);
  });

  test('while the server does not answer, it asks again after longer and longer waits, and the map stays put', async () => {
    const map = await startedOffline();
    const styles = map.record.styles.length;
    comesBack();

    await wait(T.settleMs);
    await settle();
    expect(net.requests).toHaveLength(1);
    await wait(T.settleMs * 2);
    await settle();
    expect(net.requests).toHaveLength(2);
    await wait(T.settleMs * 4 - 1);
    await settle();
    expect(net.requests).toHaveLength(2);
    await wait(1);
    await settle();
    expect(net.requests).toHaveLength(3);

    // Never more often than the longest wait, however long it goes on.
    net.requests.length = 0;
    await wait(T.maxWaitMs * 10);
    await settle();
    expect(net.requests.length).toBeLessThanOrEqual(10 + 1);
    expect(net.requests.length).toBeGreaterThanOrEqual(10 - 1);
    expect(map.record.styles.length).toBe(styles);
    expect(screen.getByText(/BASEMAP DEGRADED/)).toBeTruthy();
  });

  test('a connection lost again stops the checks until it is back', async () => {
    await startedOffline();
    comesBack();
    goesOffline();
    await wait(T.maxWaitMs);
    await settle();
    expect(net.requests).toHaveLength(0);
  });
});

/*
  A server that answers while its style will not load (review of v2.1.2,
  host-ui-diff finding 3). The check counts any answer, so a web filter's 403
  page and a style that moved pass it. The map went back to the online style,
  failed, went offline, and did it again every two minutes at most for as long
  as it was open: in the review's twenty minutes, 29 style swaps, 14 checks and
  the "Connection back" banner 14 times.
*/
describe('a server that answers while its style will not load', () => {
  const STYLE_403 = { error: new Error('style.json: 403 Forbidden') };
  const dark = (map: any) => map.record.styles.filter((s: unknown) => s === MAP_STYLES.DARK).length;

  /** A map whose online style fails at load and fails again at the one return. */
  async function refusedTwice() {
    vi.useFakeTimers();
    net.reachable = true;
    const map = mount();
    act(() => { map.emit('error', STYLE_403); });
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);

    // The first load may have met a passing fault: one return, once the server answers.
    await wait(T.settleMs);
    await settle();
    expect(net.requests).toHaveLength(1);
    expect(currentStyle(map)).toBe(MAP_STYLES.DARK);
    act(() => { map.emit('error', STYLE_403); });
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);
    return map;
  }

  test('it gets one return, not a loop, and the banner says why the map stays put', async () => {
    const map = await refusedTwice();
    expect(screen.getByText(/does not load, so the map keeps this one until the connection changes/)).toBeTruthy();
    expect(screen.getByText(/Scanning, GPS logging and recording are UNAFFECTED/)).toBeTruthy();

    const styles = map.record.styles.length;
    await wait(20 * 60_000);
    await settle();
    expect(map.record.styles).toHaveLength(styles);
    expect(net.requests).toHaveLength(1);
    expect(dark(map)).toBe(2);   // the first load and the one return
    expect(screen.queryByText(/Connection back/)).toBeNull();
  });

  test('sources that fail at once on the way back stop the returns too', async () => {
    vi.useFakeTimers();
    net.reachable = true;
    const map = mount();
    act(() => { map.emit('error', STYLE_403); });
    await wait(T.settleMs);
    await settle();
    expect(currentStyle(map)).toBe(MAP_STYLES.DARK);

    // An unreachable TileJSON: a source error, given its grace period, then given up on.
    act(() => { map.emit('error', { sourceId: 'carto', source: { type: 'vector' }, error: new Error('403') }); });
    await wait(2000);
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);
    await wait(20 * 60_000);
    await settle();
    expect(net.requests).toHaveLength(1);
    expect(dark(map)).toBe(2);
  });

  test('a connection that changes is tried again, and a style that loads then stays', async () => {
    const map = await refusedTwice();
    goesOffline();
    comesBack();
    // The wait doubled when the return failed inside the flap window.
    await wait(T.settleMs * 2);
    await settle();
    expect(net.requests).toHaveLength(2);
    expect(currentStyle(map)).toBe(MAP_STYLES.DARK);
    expect(screen.getByText(/Connection back — loading the online basemap/)).toBeTruthy();

    act(() => { map.emit('styledata'); });
    expect(map.record.sources.has('aps-data')).toBe(true);
    expect(screen.queryByText(/BASEMAP DEGRADED/)).toBeNull();
  });

  test('once the connection changes, the banner stops saying the map waits for it', async () => {
    /*
      Review of v2.1.3, positions-map-engine finding 4. The map asked again
      after the change, and the banner went on saying it would not until the
      connection changed, up to the next return.
    */
    await refusedTwice();
    expect(screen.getByText(/keeps this one until the connection changes/)).toBeTruthy();

    goesOffline();
    comesBack();
    expect(screen.queryByText(/until the connection changes/)).toBeNull();
    expect(screen.getByText(/Basemap "DARK" could not be loaded — offline grid in use\./)).toBeTruthy();
    expect(screen.getByText(/Scanning, GPS logging and recording are UNAFFECTED/)).toBeTruthy();
  });

  test('RETRY tries the online style at once', async () => {
    const first = await refusedTwice();
    act(() => { screen.getByText('RETRY').click(); });
    const second = instances[instances.length - 1];
    expect(second).not.toBe(first);
    expect(second.record.styles[0]).toBe(MAP_STYLES.DARK);
    expect(screen.queryByText(/BASEMAP DEGRADED/)).toBeNull();

    act(() => { second.emit('load'); });
    await wait(T.maxWaitMs);
    expect(currentStyle(second)).toBe(MAP_STYLES.DARK);
    expect(screen.queryByText(/BASEMAP DEGRADED/)).toBeNull();
  });
});

/*
  A server that answers while its tiles will not load (review of v2.1.3,
  positions-map-engine finding 1). SATELLITE is a style written out in
  constants.ts, with no document to fail, and DARK's style can come from
  WebView2's cache. Behind a filter that answers the check and blocks every
  tile, only the tiles fail, and v2.1.3 stopped the returns only for a style
  that failed: in the review's twenty minutes, 13 returns and 13 checks, each
  with "Connection back" and the data layers rebuilt.
*/
describe('a server that answers while its tiles will not load', () => {
  const SATELLITE_TILE = { sourceId: 'satellite', source: { type: 'raster' }, tile: {} };
  const BASEMAPS = [
    {
      name: 'SATELLITE',
      key: 'SATELLITE',
      style: MAP_STYLES.SATELLITE as unknown,
      tile: SATELLITE_TILE,
      // The tile that shows the whole world: it names no area.
      check: 'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/0/0/0',
    },
    {
      name: 'DARK with its style from the cache',
      key: 'DARK',
      style: MAP_STYLES.DARK as unknown,
      tile: { sourceId: 'carto', source: { type: 'vector' }, tile: {} },
      check: MAP_STYLES.DARK,
    },
  ];

  function mountOn(key: string) {
    useEngineStore.setState(s => ({ config: { ...s.config, mapStyle: key } }) as any);
    return mount();
  }
  afterEach(() => {
    useEngineStore.setState(s => ({ config: { ...s.config, mapStyle: 'DARK' } }) as any);
  });

  /**
   * `ms` of a survey: the view follows the vehicle, so while the online style
   * is up a tile is asked for every half second, and each gets `answer`. A
   * style swapped in loads, and the layers go back on it.
   */
  async function drive(map: any, online: unknown, tile: object, ms: number, answer = 'tile: 403 Forbidden') {
    let shown = currentStyle(map);
    for (let t = 0; t < ms; t += 500) {
      if (currentStyle(map) !== shown) {
        shown = currentStyle(map);
        act(() => { map.emit('styledata'); });
      }
      if (shown === online) act(() => { map.emit('error', { ...tile, error: new Error(answer) }); });
      await wait(500);
      await settle();
    }
  }

  test.each(BASEMAPS)('$name: one return, the server asked again, then the offline basemap until the connection changes', async ({ key, style, tile, check }) => {
    vi.useFakeTimers();
    net.reachable = true;   // the check gets an answer: a block page counts
    const map = mountOn(key);
    expect(map.record.styles[0]).toBe(style);
    act(() => { map.emit('load'); });

    await drive(map, style, tile, 60_000);
    expect(screen.getByText(/Basemap tiles stopped arriving — offline grid in use\./)).toBeTruthy();
    expect(screen.getByText(/does not load, so the map keeps this one until the connection changes/)).toBeTruthy();
    // The first load and one return; the check before the return, and once more after it.
    expect(map.record.styles.filter((s: unknown) => s === style)).toHaveLength(2);
    expect(net.requests.map(r => r.url)).toEqual([check, check]);

    // And so it stays for the rest of the twenty minutes.
    const styles = map.record.styles.length;
    await wait(19 * 60_000);
    await settle();
    expect(map.record.styles).toHaveLength(styles);
    expect(net.requests).toHaveLength(2);
    expect(screen.queryByText(/Connection back/)).toBeNull();
  });

  test('a dead spot just after a return is not taken for a filter: nothing answers the second check, and the returns go on', async () => {
    /*
      The error a tile gets cannot tell the two apart: a block page with no
      CORS header fails as a network error does. What can is asking the server
      again. A phone hotspot whose data comes and goes is how this tool is used.
    */
    vi.useFakeTimers();
    const map = mountOn('SATELLITE');
    act(() => { map.emit('load'); });
    act(() => { tileLoads(map, 'raster'); });   // it drew
    const failFor = async (ms: number) => {
      for (let t = 0; t <= ms; t += 500) {
        act(() => { map.emit('error', { ...SATELLITE_TILE, error: new Error('Failed to fetch') }); });
        if (t < ms) await wait(500);
      }
      await settle();
    };

    // The hotspot's data goes.
    await failFor(T.lostAfterMs);
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);
    act(() => { map.emit('styledata'); });

    // It comes back long enough for the check, and goes again at once.
    net.reachable = true;
    await wait(T.settleMs);
    await settle();
    expect(currentStyle(map)).toBe(MAP_STYLES.SATELLITE);
    act(() => { map.emit('styledata'); });
    net.reachable = false;
    await failFor(T.lostAfterMs);
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);
    expect(net.requests).toHaveLength(2);   // the check that let it return, and the one after
    expect(screen.getByText(/Basemap tiles stopped arriving — offline grid in use\./)).toBeTruthy();
    expect(screen.queryByText(/until the connection changes/)).toBeNull();
    act(() => { map.emit('styledata'); });

    // Back for good: the next return, after twice the wait, and it stays.
    net.reachable = true;
    await wait(T.settleMs * 2);
    await settle();
    expect(currentStyle(map)).toBe(MAP_STYLES.SATELLITE);
    act(() => { map.emit('styledata'); });
    act(() => { tileLoads(map, 'raster'); });
    await wait(T.maxWaitMs);
    expect(currentStyle(map)).toBe(MAP_STYLES.SATELLITE);
    expect(screen.queryByText(/BASEMAP DEGRADED/)).toBeNull();
  });

  test('a return whose tiles draw is a return that worked, whatever fails later', async () => {
    vi.useFakeTimers();
    net.reachable = true;
    const map = mountOn('SATELLITE');
    act(() => { map.emit('load'); });
    act(() => { tileLoads(map, 'raster'); });
    goesOffline();
    await wait(T.offlineGraceMs);
    act(() => { map.emit('styledata'); });
    comesBack();
    await wait(T.settleMs);
    await settle();
    expect(currentStyle(map)).toBe(MAP_STYLES.SATELLITE);
    act(() => { map.emit('styledata'); });
    act(() => { tileLoads(map, 'raster'); });

    // Then the tiles stop: a connection lost, not a refusal.
    await drive(map, MAP_STYLES.SATELLITE, SATELLITE_TILE, T.lostAfterMs + 1000, 'Failed to fetch');
    expect(currentStyle(map)).toBe(MAP_STYLES.OFFLINE);
    expect(screen.queryByText(/until the connection changes/)).toBeNull();
    expect(net.requests).toHaveLength(1);   // no second check: the return had drawn
  });

  test('a refused return is tried again on the next connection, and the banner says so at once', async () => {
    vi.useFakeTimers();
    net.reachable = true;
    const map = mountOn('SATELLITE');
    act(() => { map.emit('load'); });
    await drive(map, MAP_STYLES.SATELLITE, SATELLITE_TILE, 30_000);
    expect(screen.getByText(/until the connection changes/)).toBeTruthy();

    goesOffline();
    comesBack();
    expect(screen.queryByText(/until the connection changes/)).toBeNull();
    expect(screen.getByText(/Basemap tiles stopped arriving — offline grid in use\./)).toBeTruthy();
    await drive(map, MAP_STYLES.SATELLITE, SATELLITE_TILE, 60_000);
    // One more return on the new connection, refused again after one more second check.
    expect(map.record.styles.filter((s: unknown) => s === MAP_STYLES.SATELLITE)).toHaveLength(3);
    expect(net.requests).toHaveLength(4);
    expect(screen.getByText(/until the connection changes/)).toBeTruthy();
  });
});

/*
  The report figure, which renders its own map off screen. With no connection
  it asked for the online basemap anyway and waited up to twelve seconds for an
  answer that could not come before it looked for the archive; its note then
  said the online map "could not be fetched". A survey at Port Kestrel, a
  fictional place, inside an archive that covers it.
*/
describe('the report figure', () => {
  const KESTREL_APS = [{
    bssid: '00:00:5E:00:53:01', ssid: 'KESTREL-NET', encryption: 'WPA2', rssi: -60,
    latitude: 19.8421, longitude: -141.2367,
  }];

  async function withKestrelArchive() {
    const { resetOfflineStyle } = await import('../../src/lib/basemap');
    resetOfflineStyle();
    const b64 = tinyArchiveBase64([-141.4, 19.7, -141.0, 20.0], 14);
    whenInvoke('basemap_status', () => ({ installed: true, path: 'x', size_bytes: 128 }));
    whenInvoke('read_basemap_range', () => b64);
    return resetOfflineStyle;
  }

  test('with no network it is drawn on the installed archive from the start, and says why', async () => {
    const reset = await withKestrelArchive();
    setOnline(false);
    try {
      const pending = captureSurveyMap(KESTREL_APS, [], { timeoutMs: 50 });
      await vi.waitFor(() => expect(instances).toHaveLength(1));
      const map = instances[0];
      // The first style it was given is the archive's: the online basemap was never asked for.
      expect(Object.keys(map.record.styles[0]?.sources ?? {})).toContain('protomaps');
      map.emit('load');
      const result = await pending;

      expect(map.record.styles).not.toContain(REPORT_MAP_STYLE);
      expect(result.basemap).toBe('offline-archive');
      expect(result.basemapNoNetwork).toBe(true);
      expect(result.basemapCover).toEqual({ covered: 1, total: 1 });
      expect(basemapNote(result.basemap, result.basemapCover, result.basemapNoNetwork)?.body)
        .toMatch(/^There was no network connection when this document was generated/);
    } finally {
      reset();
    }
  });

  test('a connection lost while the online basemap loads ends the wait for it', async () => {
    const reset = await withKestrelArchive();
    try {
      const pending = captureSurveyMap(KESTREL_APS, [], { timeoutMs: 10_000 });
      await vi.waitFor(() => expect(instances).toHaveLength(1));
      const map = instances[0];
      expect(map.record.styles[0]).toBe(REPORT_MAP_STYLE);

      act(() => { setOnline(false); window.dispatchEvent(new Event('offline')); });
      // At once, not after the ten seconds it would otherwise have waited.
      await vi.waitFor(() => expect(map.record.styles).toHaveLength(2));
      expect(Object.keys(map.record.styles[1]?.sources ?? {})).toContain('protomaps');
      map.emit('load');
      await vi.waitFor(() => expect(map.record.layers.length).toBeGreaterThan(0));
      map.emit('idle');
      const result = await pending;

      expect(result.basemap).toBe('offline-archive');
      expect(result.basemapNoNetwork).toBe(true);
    } finally {
      reset();
    }
  });

  test('online, nothing changes: the online basemap, and no note', async () => {
    const pending = captureSurveyMap(KESTREL_APS, [], { timeoutMs: 10_000 });
    await vi.waitFor(() => expect(instances).toHaveLength(1));
    const map = instances[0];
    map.emit('load');
    // The framed view's tiles arrive, and the view settles well inside the wait.
    await vi.waitFor(() => expect(map.record.fitted).toHaveLength(1));
    map.emit('sourcedata', { sourceId: 'carto', source: { type: 'vector' }, tile: {}, dataType: 'source' });
    map.emit('idle');
    const result = await pending;

    expect(map.record.styles).toEqual([REPORT_MAP_STYLE]);
    expect(result.basemap).toBe('cartography');
    expect(result.basemapNoNetwork).toBeUndefined();
    expect(result.basemapArchiveFailed).toBeUndefined();
    expect(basemapNote(result.basemap, result.basemapCover, result.basemapNoNetwork)).toBeNull();
  });

  /*
    Online, the style loads, and the tiles for the survey do not (review of
    v2.1.2, host-ui-diff finding 4): a phone hotspot with no data behind it and
    the light style from the WebView2 cache, or a connection that drops just
    after the style loads. Only the style's own failure was watched, until it
    loaded at zoom 2, so the figure was the online map with the survey's area
    blank, and no BASEMAP note under it.
  */
  const basemapTile = { sourceId: 'carto', source: { type: 'vector' }, tile: {} };

  /** A figure whose style loads and whose framed view gets these tile outcomes. */
  async function framedWith(failed: number, loaded: number) {
    const pending = captureSurveyMap(KESTREL_APS, [], { timeoutMs: 10_000 });
    await vi.waitFor(() => expect(instances).toHaveLength(1));
    const map = instances[0];
    map.emit('load');
    await vi.waitFor(() => expect(map.record.fitted).toHaveLength(1));
    for (let i = 0; i < failed; i++) map.emit('error', { ...basemapTile, error: new Error('Failed to fetch') });
    for (let i = 0; i < loaded; i++) map.emit('sourcedata', { ...basemapTile, dataType: 'source' });
    // The survey's own GeoJSON says nothing about the basemap's server.
    map.emit('error', { sourceId: 'survey-aps', source: { type: 'geojson' }, error: new Error('x') });
    map.emit('idle');
    return { map, pending };
  }

  /** The style it swapped to has loaded: the survey goes back on it, and the view settles. */
  async function swappedAndSettled(map: any) {
    map.emit('style.load');
    await vi.waitFor(() => expect(map.record.sources.has('survey-aps')).toBe(true));
    map.emit('idle');
  }

  test('online, with most of the framed view\'s basemap tiles failing: the archive and its note, not a blank online map', async () => {
    const reset = await withKestrelArchive();
    try {
      const { map, pending } = await framedWith(5, 1);
      await vi.waitFor(() => expect(map.record.styles).toHaveLength(2));
      expect(Object.keys(map.record.styles[1]?.sources ?? {})).toContain('protomaps');
      await swappedAndSettled(map);
      const result = await pending;

      expect(result.basemap).toBe('offline-archive');
      expect(result.basemapCover).toEqual({ covered: 1, total: 1 });
      expect(result.basemapNoNetwork).toBeUndefined();
      expect(basemapNote(result.basemap, result.basemapCover, result.basemapNoNetwork)?.body)
        .toMatch(/^The online basemap could not be fetched when this document was generated, so the backdrop is drawn from the offline basemap archive/);
    } finally {
      reset();
    }
  });

  test('with no archive installed it is the grid, stated as one', async () => {
    const { resetOfflineStyle } = await import('../../src/lib/basemap');
    resetOfflineStyle();
    const { map, pending } = await framedWith(4, 0);
    await vi.waitFor(() => expect(map.record.styles).toHaveLength(2));
    expect(map.record.styles[1]).toBe(REPORT_MAP_OFFLINE_STYLE);
    await swappedAndSettled(map);
    const result = await pending;

    expect(result.basemap).toBe('offline-grid');
    expect(basemapNote(result.basemap, result.basemapCover, result.basemapNoNetwork)?.title)
      .toBe('BASEMAP UNAVAILABLE - THIS IS A GRID, NOT CARTOGRAPHY');
  });

  test('a few failed tiles among more that loaded change nothing', async () => {
    const { map, pending } = await framedWith(3, 4);
    const result = await pending;

    expect(map.record.styles).toEqual([REPORT_MAP_STYLE]);
    expect(result.basemap).toBe('cartography');
    expect(basemapNote(result.basemap, result.basemapCover, result.basemapNoNetwork)).toBeNull();
  });

  /*
    Tiles that neither load nor fail before the wait runs out (review of
    v2.1.3, retest-report LOW 1). A tile request with no answer fails on
    Windows after about 21 s, past the 20 s wait, and only failures inside
    the wait were counted: the online map was kept with the survey's area
    blank, and no note. The wait is cut to 100 ms here.
  */
  async function framedAndLeftHanging(loaded: number) {
    const pending = captureSurveyMap(KESTREL_APS, [], { timeoutMs: 100 });
    await vi.waitFor(() => expect(instances).toHaveLength(1));
    const map = instances[0];
    map.emit('load');
    await vi.waitFor(() => expect(map.record.fitted).toHaveLength(1));
    for (let i = 0; i < loaded; i++) map.emit('sourcedata', { ...basemapTile, dataType: 'source' });
    // No `idle`: the rest of the view's requests are still open when the wait ends.
    return { map, pending };
  }

  test.each([
    ['every tile still hanging', 0],
    ['one tile loaded and the rest still pending', 1],
  ])('%s when the wait runs out: the archive and its note, not a blank online map', async (_, loaded) => {
    const reset = await withKestrelArchive();
    try {
      const { map, pending } = await framedAndLeftHanging(loaded as number);
      await vi.waitFor(() => expect(map.record.styles).toHaveLength(2));
      expect(Object.keys(map.record.styles[1]?.sources ?? {})).toContain('protomaps');
      await swappedAndSettled(map);
      const result = await pending;

      expect(result.basemap).toBe('offline-archive');
      expect(basemapNote(result.basemap, result.basemapCover, result.basemapNoNetwork)?.title)
        .toBe('BASEMAP FROM THE OFFLINE ARCHIVE ON THIS MACHINE');
    } finally {
      reset();
    }
  });

  test('with no archive installed, a wait that runs out gives the grid, stated as one', async () => {
    const { resetOfflineStyle } = await import('../../src/lib/basemap');
    resetOfflineStyle();
    const { map, pending } = await framedAndLeftHanging(0);
    await vi.waitFor(() => expect(map.record.styles).toHaveLength(2));
    expect(map.record.styles[1]).toBe(REPORT_MAP_OFFLINE_STYLE);
    await swappedAndSettled(map);
    const result = await pending;

    expect(result.basemap).toBe('offline-grid');
    expect(result.basemapArchiveFailed).toBeUndefined();
    expect(basemapNote(result.basemap, result.basemapCover, result.basemapNoNetwork, result.basemapArchiveFailed)?.body)
      .toMatch(/and no offline basemap archive could be read on this machine, so the backdrop is the offline grid/);
  });

  /*
    A slow connection (review of v2.1.4, retest-report LOW 2). Eleven tiles had
    loaded and one was on its way when the wait ran out. With an archive the
    swap stands; without one the nearly complete street map was replaced by the
    grid, under a note that it "could not be fetched".
  */
  async function framedAndSlow({ loaded = 0, failed = 0, pending: left = 0, dropped = 0 }) {
    const pending = captureSurveyMap(KESTREL_APS, [], { timeoutMs: 100 });
    await vi.waitFor(() => expect(instances).toHaveLength(1));
    const map = instances[0];
    map.emit('load');
    await vi.waitFor(() => expect(map.record.fitted).toHaveLength(1));
    const asked = Array.from({ length: loaded + failed + left + dropped }, () => ({ ...basemapTile, tile: {} }));
    for (const e of asked) map.emit('sourcedataloading', { ...e, dataType: 'source' });
    const take = (n: number) => asked.splice(0, n);
    for (const e of take(loaded)) map.emit('sourcedata', { ...e, dataType: 'source' });
    for (const e of take(failed)) map.emit('error', { ...e, error: new Error('Failed to fetch') });
    for (const e of take(dropped)) map.emit('sourcedataabort', { ...e, dataType: 'source' });
    return { map, pending };
  }
  const noteOf = (r: Awaited<ReturnType<typeof captureSurveyMap>>) =>
    basemapNote(r.basemap, r.basemapCover, r.basemapNoNetwork, r.basemapArchiveFailed, r.basemapIncomplete);

  test('with no archive, an online map that mostly loaded is kept, and the note says it may be incomplete', async () => {
    const { resetOfflineStyle } = await import('../../src/lib/basemap');
    resetOfflineStyle();
    // A tile the view stopped needing was not missed.
    const { map, pending } = await framedAndSlow({ loaded: 11, pending: 1, dropped: 3 });
    const result = await pending;

    expect(map.record.styles).toEqual([REPORT_MAP_STYLE]);
    expect(result.basemap).toBe('cartography');
    expect(result.basemapIncomplete).toEqual({ missing: 1, total: 12 });
    expect(noteOf(result)?.title).toBe('BASEMAP MAY BE INCOMPLETE');
    expect(noteOf(result)?.body).toMatch(/^The online basemap had not finished loading when this document was generated: 1 of the 12 map tiles asked for here had not arrived\. Part of the backdrop may be blank or less detailed for that reason and not because the area is empty\./);
    expect(noteOf(result)?.warn).toBe(true);
  });

  test.each([
    ['one tile loaded and the rest hang', { loaded: 1, pending: 11 }],
    ['half loaded, and the rest failed or hang', { loaded: 6, failed: 2, pending: 4 }],
  ])('with no archive, %s: the grid still, not a blank online map', async (_, tiles) => {
    const { resetOfflineStyle } = await import('../../src/lib/basemap');
    resetOfflineStyle();
    const { map, pending } = await framedAndSlow(tiles);
    await vi.waitFor(() => expect(map.record.styles).toHaveLength(2));
    expect(map.record.styles[1]).toBe(REPORT_MAP_OFFLINE_STYLE);
    await swappedAndSettled(map);
    const result = await pending;

    expect(result.basemap).toBe('offline-grid');
    expect(result.basemapIncomplete).toBeUndefined();
    expect(noteOf(result)?.title).toBe('BASEMAP UNAVAILABLE - THIS IS A GRID, NOT CARTOGRAPHY');
  });

  test('with an archive installed, a map that mostly loaded is still swapped for the whole one', async () => {
    const reset = await withKestrelArchive();
    try {
      const { map, pending } = await framedAndSlow({ loaded: 11, pending: 1 });
      await vi.waitFor(() => expect(map.record.styles).toHaveLength(2));
      await swappedAndSettled(map);
      const result = await pending;

      expect(result.basemap).toBe('offline-archive');
      expect(result.basemapIncomplete).toBeUndefined();
    } finally {
      reset();
    }
  });

  test('an archive that was read and would not load is not called one that could not be read', async () => {
    const reset = await withKestrelArchive();
    try {
      const { map, pending } = await framedWith(4, 0);
      await vi.waitFor(() => expect(map.record.styles).toHaveLength(2));
      // The archive's style: a glyph or sprite request fails before style.load.
      map.emit('error', { error: new Error('glyphs 404') });
      await vi.waitFor(() => expect(map.record.styles).toHaveLength(3));
      expect(map.record.styles[2]).toBe(REPORT_MAP_OFFLINE_STYLE);
      await swappedAndSettled(map);
      const result = await pending;

      expect(result.basemap).toBe('offline-grid');
      expect(result.basemapArchiveFailed).toBe(true);
      const body = basemapNote(result.basemap, result.basemapCover, result.basemapNoNetwork, result.basemapArchiveFailed)?.body;
      expect(body).toMatch(/^The online basemap could not be fetched when this document was generated and the offline basemap archive installed on this machine was read but would not load, so the backdrop is the offline grid\./);
      expect(body).not.toMatch(/no offline basemap archive could be read/);
    } finally {
      reset();
    }
  });
});
