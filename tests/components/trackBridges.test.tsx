/**
 * The route on both maps: drawn where the receiver was, bridged where it was not.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * The live map and the report map drew the route as one line, so the last fix
 * before a GPS dropout or a PAUSE was joined to the first after it -- 211 m
 * across a 95 s dropout on a real survey, through the buildings in between.
 * Both now draw the route in `gps-path` and the stretch with no position in
 * `gps-bridge`, thin and dashed, from one rule (`src/lib/track.ts`) and one
 * layer definition (`src/lib/map/surveyLayers.ts`). This holds each map to it,
 * and the key and the top bar to saying what they show.
 */
import { describe, expect, test, beforeEach } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

import { MapView } from '../../src/components/dashboard/MapView';
import { ReportMap } from '../../src/components/reports/ReportMap';
import { TopBar } from '../../src/components/layout/TopBar';
import { useMissionStore } from '../../src/stores/missionStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { instances, resetMapStub } from './stubs/maplibre-gl';
import { whenInvoke } from './stubs/api-core';
import { resetSqlStub, whenSql } from './stubs/plugin-sql';
import { drawTrack, trackGeoJson } from '../../src/lib/track';

const T0 = Date.parse('2026-12-13T08:00:00Z');
/** A drive east, a 95 s dropout, and on again: four fixes, one bridge. */
const COORDS: [number, number][] = [[100.5, 13.75], [100.5001, 13.75], [100.502, 13.75], [100.5021, 13.75]];
const TIMES = [0, 1, 96, 97].map(s => T0 + s * 1000);

const layerDef = (map: any, id: string) => map.record.layers.find((l: any) => l.id === id)?.def;
const route = (map: any) => map.record.data.get('gps-path')?.geometry.coordinates;
const bridges = (map: any) => map.record.data.get('gps-bridge')?.geometry.coordinates;
/*
  The live map draws its route in two parts (src/lib/map/trackSplit.ts): the
  older part in `gps-path` / `gps-bridge` and the latest fixes in
  `gps-path-tail` / `gps-bridge-tail`. They share the vertex they meet at, so
  read as one they are the line the map shows.
*/
const lines = (map: any, id: string) => map.record.data.get(id)?.geometry.coordinates ?? [];
const liveRoute = (map: any) => {
  const frozen = lines(map, 'gps-path'), tail = lines(map, 'gps-path-tail');
  if (!frozen.length || !tail.length) return [...frozen, ...tail];
  const seam = frozen[frozen.length - 1];
  expect(seam[seam.length - 1]).toEqual(tail[0][0]);
  return [...frozen.slice(0, -1), [...seam, ...tail[0].slice(1)], ...tail.slice(1)];
};
const liveBridges = (map: any) => [...lines(map, 'gps-bridge'), ...lines(map, 'gps-bridge-tail')];

beforeEach(() => {
  resetMapStub();
  resetSqlStub();
  whenInvoke('basemap_status', () => ({ installed: false, path: 'x', size_bytes: 0 }));
  useMissionStore.setState({
    accessPoints: new Map(), pathCoords: [], pathTimes: [], pathPauses: [],
    viewingMissionId: null, lastMovedAt: null, activeMission: null, gpsSettling: false,
  } as any);
  useEngineStore.setState({ scanning: false, gpsLocked: false } as any);
  Object.defineProperty(window.navigator, 'onLine', { value: true, configurable: true });
});

describe('the live map', () => {
  function mountLive(track: Record<string, unknown>) {
    useMissionStore.setState(track as any);
    render(<MapView />);
    const map = instances[0];
    act(() => { map.emit('load'); });
    return map;
  }

  test('a dropout breaks the line, and the stretch is drawn as a bridge', () => {
    const map = mountLive({ pathCoords: COORDS, pathTimes: TIMES });
    expect(liveRoute(map)).toEqual([COORDS.slice(0, 2), COORDS.slice(2)]);
    expect(liveBridges(map)).toEqual([[COORDS[1], COORDS[2]]]);
  });

  test('a pause breaks it too, however short', () => {
    const times = [0, 1, 8, 9].map(s => T0 + s * 1000);
    const map = mountLive({ pathCoords: COORDS, pathTimes: times, pathPauses: [T0 + 2000, T0 + 7000] });
    expect(liveBridges(map)).toHaveLength(1);
    expect(liveRoute(map)).toHaveLength(2);
  });

  test('a path with no times is drawn whole, as before', () => {
    const map = mountLive({ pathCoords: COORDS, pathTimes: [] });
    expect(liveRoute(map)).toEqual([COORDS]);
    expect(liveBridges(map)).toEqual([]);
  });

  test('the bridge is thin, dashed and muted, and under the route', () => {
    const map = mountLive({ pathCoords: COORDS, pathTimes: TIMES });
    const def = layerDef(map, 'gps-bridge-line');
    expect(def.paint['line-dasharray']).toEqual([2, 2]);
    expect(def.paint['line-width']).toBeLessThan(layerDef(map, 'gps-path-line').paint['line-width']);
    expect(def.paint['line-color']).not.toBe(layerDef(map, 'gps-path-line').paint['line-color']);
    const ids = map.record.layers.map((l: any) => l.id);
    expect(ids.indexOf('gps-bridge-line')).toBeLessThan(ids.indexOf('gps-path-line'));
  });

  test('the KEY says what the dashed line means', () => {
    mountLive({ pathCoords: COORDS, pathTimes: TIMES });
    act(() => { fireEvent.click(screen.getByRole('button', { name: 'KEY' })); });
    expect(screen.getByText('No position recorded')).toBeTruthy();
    expect(screen.getByText(/a GPS dropout or a pause; joins the two ends, not counted as distance/)).toBeTruthy();
  });

  test('every fix is drawn at once, and only the latest fixes are sent again', () => {
    /*
      Every fix redrew the whole route, at a cost that grew with the survey: 14 ms
      a fix at four hours, 31 ms at eight, and the whole GeoJSON to the map's
      worker each time. v2.0.13 drew it at most once a second instead. The route
      is now two parts, and a fix redraws only the tail: here a 1,200-fix route
      takes 530 more fixes, each drawn straight away, the tail never past a few
      hundred points, the older part sent again once.
    */
    const drive: [number, number][] = Array.from({ length: 1730 }, (_, i) => [100.5 + i * 0.0001, 13.75 + (i % 3) * 0.00002]);
    const times = drive.map((_, i) => T0 + i * 1000 + (i >= 1500 ? 60_000 : 0));   // and a dropout late on
    const map = mountLive({ pathCoords: drive.slice(0, 1200), pathTimes: times.slice(0, 1200) });
    const whole = (n: number) => (trackGeoJson(drawTrack({ coords: drive.slice(0, n), times: times.slice(0, n), pauses: [] })).route.geometry as any).coordinates;
    expect(liveRoute(map)).toEqual(whole(1200));

    const sent: Record<string, number> = {};
    let longestTail = 0;
    const data = map.record.data;
    const set = data.set.bind(data);
    data.set = (id: string, d: any) => {
      sent[id] = (sent[id] ?? 0) + 1;
      if (id === 'gps-path-tail') longestTail = Math.max(longestTail, d.geometry.coordinates.flat().length);
      return set(id, d);
    };
    for (let n = 1201; n <= drive.length; n++) {
      act(() => { useMissionStore.setState({ pathCoords: drive.slice(0, n), pathTimes: times.slice(0, n) } as any); });
      if (n % 53 === 0 || n === drive.length) expect(liveRoute(map)).toEqual(whole(n));
    }
    expect(sent['gps-path-tail']).toBe(530);
    expect(sent['gps-path']).toBe(1);
    expect(longestTail).toBeLessThanOrEqual(510);
    const expected = trackGeoJson(drawTrack({ coords: drive, times, pauses: [] }));
    expect(liveBridges(map)).toEqual((expected.bridges.geometry as any).coordinates);
    expect(liveBridges(map)).toHaveLength(1);
    /*
      530 renders of the live map, on purpose. About 1.2 s alone, but 6-7 s on a
      busy machine with the other 38 files running beside it, which failed the
      default 5 s three times on 2026-12-16 and passed alone each time.
    */
  }, 30_000);

  test('a map rebuilt under the route is given both parts again', () => {
    const drive: [number, number][] = Array.from({ length: 900 }, (_, i) => [100.5 + i * 0.0001, 13.75 + (i % 3) * 0.00002]);
    const times = drive.map((_, i) => T0 + i * 1000);
    const map = mountLive({ pathCoords: drive, pathTimes: times });
    const before = liveRoute(map);
    expect(lines(map, 'gps-path').length).toBeGreaterThan(0);
    // A style swap drops the sources and what they held; the map re-registers them.
    act(() => { map.setStyle({ version: 8, sources: {}, layers: [] }); map.record.data.clear(); map.emit('styledata'); });
    expect(lines(map, 'gps-path').length).toBeGreaterThan(0);
    expect(liveRoute(map)).toEqual(before);
  });

  test('a route replaced rather than extended is drawn at once', () => {
    const map = mountLive({ pathCoords: COORDS.slice(0, 2), pathTimes: TIMES.slice(0, 2) });
    act(() => { useMissionStore.setState({ pathCoords: COORDS, pathTimes: TIMES } as any); });
    // Extended: may wait. Then a replay puts a different route in its place.
    const other: [number, number][] = [[101, 14], [101.0001, 14], [101.0002, 14]];
    act(() => { useMissionStore.setState({ pathCoords: other, pathTimes: [T0, T0 + 1000, T0 + 2000] } as any); });
    expect(liveRoute(map)).toEqual([other]);
  });
});

describe('the report map', () => {
  const report = (rawData: Record<string, unknown>) => ({
    id: 'WIFI-T', targetName: 'Track', type: 'WIFI_WARDRIVE', timestamp: T0, simulated: false,
    rawData: { accessPoints: [], ...rawData },
  }) as any;

  function mountReport(r: any) {
    render(<ReportMap report={r} focusBssid={null} />);
    const map = instances[0];
    act(() => { map.emit('load'); });
    return map;
  }

  test('an archive that carries its times draws the bridge, and no arrow on it', () => {
    const map = mountReport(report({ pathCoords: COORDS, pathTimes: TIMES }));
    expect(route(map)).toEqual([COORDS.slice(0, 2), COORDS.slice(2)]);
    expect(bridges(map)).toEqual([[COORDS[1], COORDS[2]]]);
    for (const f of map.record.data.get('gps-path-arrows').features) {
      const lon = f.geometry.coordinates[1][0];
      expect(lon <= 100.5001 + 1e-9 || lon >= 100.502 - 1e-9).toBe(true);
    }
  });

  test('an archive written before the route carried times is drawn whole', () => {
    const map = mountReport(report({ pathCoords: COORDS }));
    expect(route(map)).toEqual([COORDS]);
    expect(bridges(map)).toEqual([]);
  });

  test('the mission\'s own timed track is used when this computer holds it', async () => {
    // The archive has no times; gps_logs and mission_events do.
    const stamp = (s: number) => new Date(T0 + s * 1000).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, '');
    whenSql({ match: 'FROM gps_logs', rows: COORDS.map(([lon, lat], i) => ({ latitude: lat, longitude: lon, timestamp: stamp([0, 1, 5, 6][i]) })) });
    whenSql({ match: 'FROM mission_events', rows: [{ at: stamp(2) }, { at: stamp(4) }] });
    const map = mountReport(report({ missionId: 'M-T', pathCoords: COORDS }));
    await waitFor(() => expect(bridges(map)).toHaveLength(1));
    expect(route(map)).toHaveLength(2);
  });

  test('the key explains the dashed line, and counts the stretches on this route', () => {
    mountReport(report({ pathCoords: COORDS, pathTimes: TIMES }));
    act(() => { fireEvent.click(screen.getByRole('button', { name: /POSITIONS/ })); });
    const note = screen.getByTestId('bridge-note').textContent!;
    expect(note).toMatch(/no position was recorded between its ends: a GPS dropout of over 30 s, or a pause/);
    expect(note).toMatch(/not counted in the route's length/);
    expect(note).toMatch(/This route has 1 such stretch, spanning 2\d\d m\./);
  });

  test('the route\'s length leaves the bridge out', () => {
    // ~11 m of route either side of a ~205 m bridge: too short to place anything,
    // which is what the unlocated note says when it has a mark to say it about.
    mountReport(report({
      pathCoords: COORDS, pathTimes: TIMES,
      accessPoints: [{ bssid: 'AA:BB:CC:DD:EE:01', ssid: 'X', encryption: 'WPA2', rssi: -60,
                       latitude: 13.75, longitude: 100.5, location_resolved: false }],
    }));
    act(() => { fireEvent.click(screen.getByRole('button', { name: /POSITIONS/ })); });
    expect(screen.getByTestId('unresolved-note').textContent).toMatch(/the route is 2\d m, too short/);
  });
});

describe('the top bar while the GPS settles', () => {
  function mountBar(engine: Record<string, unknown>, settling: boolean) {
    useEngineStore.setState({ connected: true, scanning: true, latitude: 13.75, longitude: 100.5, ...engine } as any);
    useMissionStore.setState({ activeMission: { id: 'M', name: 'M' }, elapsedSeconds: 0, totalAPs: 0, gpsSettling: settling } as any);
    return render(<MemoryRouter><TopBar /></MemoryRouter>);
  }

  test('a fix that has not settled says GPS SETTLING, not FIX', () => {
    mountBar({ gpsLocked: true }, true);
    expect(screen.getByTestId('gps-chip').textContent).toBe('GPS SETTLING');
    expect(screen.getByTestId('gps-chip').getAttribute('title')).toMatch(/route is recorded once a few fixes in a row agree/);
  });

  test('settled is FIX, and no fix is NO FIX whatever the gate says', () => {
    const { unmount } = mountBar({ gpsLocked: true }, false);
    expect(screen.getByTestId('gps-chip').textContent).toBe('FIX');
    unmount();
    mountBar({ gpsLocked: false }, true);
    expect(screen.getByTestId('gps-chip').textContent).toBe('NO FIX');
  });
});
