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
 */
import { describe, expect, test, beforeEach, afterEach, vi } from 'vitest';
import { act, render, screen } from '@testing-library/react';

import { MapView } from '../../src/components/dashboard/MapView';
import { useMissionStore } from '../../src/stores/missionStore';
import { useUIStore } from '../../src/stores/uiStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { instances, markers, resetMapStub } from './stubs/maplibre-gl';
import { whenInvoke } from './stubs/api-core';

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
function tinyArchiveBase64(): string {
  const bytes = new Uint8Array(128);
  const v = new DataView(bytes.buffer);
  'PMTiles'.split('').forEach((c, i) => { bytes[i] = c.charCodeAt(0); });
  bytes[7] = 3;
  const u64 = (at: number, n: number) => v.setBigUint64(at, BigInt(n), true);
  u64(8, 127); u64(16, 1); u64(24, 128); u64(32, 0); u64(40, 128); u64(48, 0);
  u64(56, 128); u64(64, 0); u64(72, 0); u64(80, 0); u64(88, 0);
  bytes[96] = 1; bytes[97] = 1; bytes[98] = 1; bytes[99] = 1; bytes[100] = 0; bytes[101] = 12;
  v.setInt32(102, 100.3e7, true); v.setInt32(106, 13.5e7, true);
  v.setInt32(110, 100.9e7, true); v.setInt32(114, 14.0e7, true);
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
