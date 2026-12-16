/**
 * Replaying a survey's route on the report's map.
 *
 *     npm run test:components
 *
 * The route is played from the mission's own times: `gps_logs` for where the
 * receiver was, the first `scan_logs` row of each access point for when it was
 * heard. What is checked is what the map is told to draw at a given moment,
 * through the MapLibre stub; the drawing itself needs WebGL.
 */
import { describe, expect, test, beforeEach } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';

import { ReportMap } from '../../src/components/reports/ReportMap';
import { loadReplay, replayFrame, type Replay } from '../../src/lib/report/replay';
import { instances, markers, resetMapStub } from './stubs/maplibre-gl';
import { whenSql } from './stubs/plugin-sql';

const T0 = Date.parse('2026-12-10T10:00:00Z');
const at = (s: number) => new Date(T0 + s * 1000).toISOString().replace('T', ' ').slice(0, 19);

const AP1 = { bssid: 'aa:bb:cc:00:00:01', ssid: 'FIRST', encryption: 'WPA2', rssi: -60, latitude: 13.751, longitude: 100.5, location_resolved: true };
const AP2 = { bssid: 'AA:BB:CC:00:00:02', ssid: 'LATER', encryption: 'OPEN', rssi: -70, latitude: 13.759, longitude: 100.5, location_resolved: true };

const report = (over: Record<string, unknown> = {}) => ({
  id: 'WIFI-R', type: 'WIFI_WARDRIVE', targetName: 'drive', timestamp: T0, simulated: false,
  rawData: { missionId: 'M-R', accessPoints: [AP1, AP2], pathCoords: [[100.5, 13.75], [100.5, 13.76]], ...over },
}) as any;

/** A drive due north over 40 s, with the mission's rows in the database. Fixes 20 s apart: past 30 s is a dropout. */
function scriptMission({ fixes = true } = {}) {
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'PRAGMA', rows: [] });
  whenSql({
    match: 'FROM gps_logs',
    rows: fixes ? [
      { latitude: 13.75, longitude: 100.5, timestamp: at(0) },
      { latitude: 13.755, longitude: 100.5, timestamp: at(20) },
      { latitude: 13.76, longitude: 100.5, timestamp: at(40) },
    ] : [],
  });
  whenSql({ match: 'FROM scan_logs', rows: [{ bssid: 'AA:BB:CC:00:00:01', first: at(5) }, { bssid: 'AA:BB:CC:00:00:02', first: at(30) }] });
}

async function openReplay(r = report()) {
  render(<ReportMap report={r} focusBssid={null} />);
  const map = instances[0];
  act(() => { map.emit('load'); });
  fireEvent.click(screen.getByRole('button', { name: 'REPLAY' }));
  await screen.findByRole('slider', { name: 'Replay position' });
  // The slider is in the page a moment before the effect that shows the first
  // frame has run. A scrub in that moment is overwritten by the first frame
  // (seen once on CI), so wait until the map has been told about it.
  await waitFor(() => expect(vehicle()).toBeDefined());
  return map;
}

const scrub = (s: number) => fireEvent.change(screen.getByRole('slider', { name: 'Replay position' }), { target: { value: String(s * 1000) } });
function vehicle() { return markers.find(m => m.added && m.element?.dataset.testid === 'replay-vehicle'); }
const lastFilter = (map: any, id: string) => [...map.record.filters].reverse().find((f: any) => f.id === id)?.filter;
/** The marks a replay has hidden as not yet heard, by BSSID. */
function hidden(map: any): string[] {
  const states = map.featureState.get('aps-data') ?? new Map();
  const features = map.record.data.get('aps-data')?.features ?? [];
  return features.filter((f: any) => states.get(f.id)?.unheard === true).map((f: any) => f.properties.bssid);
}

beforeEach(() => {
  resetMapStub();
  Object.defineProperty(window.navigator, 'onLine', { value: true, configurable: true });
});

describe('playing the route back', () => {
  test('at a moment, the receiver is where it was, the route so far is drawn, and only what it had heard is shown', async () => {
    scriptMission();
    const map = await openReplay();
    scrub(10);
    // Half way along the first leg of 20 s.
    expect(vehicle()?.lngLat[1]).toBeCloseTo(13.7525, 6);
    const trail = map.record.data.get('replay-trail').geometry.coordinates;
    expect(trail[0][0]).toEqual([100.5, 13.75]);
    expect(trail[0].at(-1)[1]).toBeCloseTo(13.7525, 6);
    // Heard at 5 s: the first; the second not until 30 s.
    expect(hidden(map)).toEqual(['AA:BB:CC:00:00:02']);
    expect(screen.getByTestId('replay-heard').textContent).toMatch(/^1 \/ 2/);
    /*
      By feature state, never by changing the layers' filters: a filter is
      layout, and each change faded every mark in again, so a parked or slow
      stretch with a new access point every second made the whole map blink.
    */
    const filtersBefore = map.record.filters.filter((f: any) => f.id.startsWith('aps-')).length;

    scrub(35);
    expect(screen.getByTestId('replay-heard').textContent).toMatch(/^2 \/ 2/);
    expect(hidden(map)).toEqual([]);
    expect(map.record.filters.filter((f: any) => f.id.startsWith('aps-')).length).toBe(filtersBefore);
  });

  test('PLAY runs the clock to the end and stops there', async () => {
    scriptMission();
    await openReplay();
    fireEvent.click(screen.getByRole('button', { name: '60×' }));
    fireEvent.click(screen.getByRole('button', { name: 'Play' }));
    // 40 s of route at 60x is under a second.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Play' })).toBeTruthy(), { timeout: 3000 });
    expect((screen.getByRole('slider', { name: 'Replay position' }) as HTMLInputElement).value).toBe('40000');
    expect(screen.getByTestId('replay-heard').textContent).toMatch(/^2 \/ 2/);
  });

  test('closing puts the map back as it was', async () => {
    scriptMission();
    const map = await openReplay();
    scrub(10);
    fireEvent.click(screen.getByRole('button', { name: 'Close replay' }));
    expect(vehicle()).toBeUndefined();
    expect(hidden(map)).toEqual([]);
    expect(map.record.data.get('replay-trail').geometry.coordinates).toEqual([]);
    expect([...map.record.paint].reverse().find((p: any) => p.id === 'gps-path-line')?.value).toBe(0.9);
  });

  test('an archive with no GPS times plays point by point, shows everything, and says so', async () => {
    scriptMission({ fixes: false });
    await openReplay();
    // A mark beside the clock, its text on hover, rather than a paragraph under the bar.
    expect(screen.getByTestId('replay-note').getAttribute('title')).toMatch(/no GPS times/);
    expect(screen.getByTestId('replay-panel').textContent).not.toMatch(/no GPS times/);
    expect(screen.getByTestId('replay-heard').textContent).toMatch(/^2 \/ 2/);
    expect(screen.getByTestId('replay-clock').textContent).toBe('point 1 of 2');
  });

  test('the bar is one row: the caveats are marks with their text on hover', async () => {
    scriptMission();
    await openReplay();
    scrub(10);
    const panel = screen.getByTestId('replay-panel');
    expect(screen.getByTestId('replay-info').getAttribute('title')).toBe('Positions are the final estimates, not what was known at each moment.');
    expect(panel.textContent).not.toMatch(/Positions are the final estimates/);
    // Every access point has a time here: no ⚠, and no NO FIX on a stretch with fixes.
    expect(screen.queryByTestId('replay-note')).toBeNull();
    expect(screen.queryByTestId('replay-dropout')).toBeNull();
  });
});

describe('the replay model', () => {
  const timed = (fixes: [number, number][], firstHeard: Record<string, number> = {}): Replay => ({
    fixes: fixes.map(([lat, s]) => ({ lon: 100.5, lat, t: s * 1000 })),
    timed: true, firstHeard: new Map(Object.entries(firstHeard).map(([b, s]) => [b, s * 1000])),
    bssids: Object.keys(firstHeard), untimedAps: 0, start: fixes[0][1] * 1000, end: fixes.at(-1)![1] * 1000,
  });

  test('across a GPS dropout the receiver holds at the last fix, and the trail is not joined', () => {
    // 10 minutes with no fix between the second and third.
    const r = timed([[13.75, 0], [13.751, 10], [13.76, 610], [13.761, 620]]);
    const mid = replayFrame(r, 300_000);
    expect(mid.inDropout).toBe(true);
    expect(mid.at).toEqual([100.5, 13.751]);
    const after = replayFrame(r, 615_000);
    expect(after.trail).toHaveLength(2);
    expect(after.inDropout).toBe(false);
  });

  test('the heading is the way it was going, and survives a stop', () => {
    const r = timed([[13.75, 0], [13.751, 10], [13.751, 20]]);
    expect(replayFrame(r, 5000).bearing).toBeCloseTo(0, 5);
    expect(replayFrame(r, 15000).bearing).toBeCloseTo(0, 5);
  });

  test('an access point with no first-heard time is counted, not hidden', async () => {
    const r = await loadReplay(report(), async () => [
      { lon: 100.5, lat: 13.75, t: 0 }, { lon: 100.5, lat: 13.76, t: 1000 },
    ], async () => new Map([['AA:BB:CC:00:00:01', 500]]));
    expect(r?.untimedAps).toBe(1);
    expect([...replayFrame(r!, 0).heard!]).toEqual(['AA:BB:CC:00:00:02']);
  });

  test("an imported archive replays its own path, not this computer's track for its mission id", async () => {
    // The file's mission id names a mission on another computer; one here
    // that shares the id is a different survey.
    const localTrack = async () => [{ lon: 120, lat: 15, t: 0 }, { lon: 120.1, lat: 15.1, t: 1000 }];
    const r = await loadReplay({ ...report(), origin: 'IMPORTED' }, localTrack, async () => new Map());
    expect(r?.timed).toBe(false);
    expect(r?.fixes.map(f => [f.lon, f.lat])).toEqual([[100.5, 13.75], [100.5, 13.76]]);
  });

  test('a route of one point has nothing to replay', async () => {
    expect(await loadReplay(report({ pathCoords: [[100.5, 13.75]], missionId: undefined }))).toBeNull();
  });
});
