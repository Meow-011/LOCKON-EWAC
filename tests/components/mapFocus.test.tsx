/**
 * Focus on one access point, on both maps.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * A real 510-AP survey was hard to read: five kinds of circle on one map (dots,
 * 74 hollow mirror candidates with dashed links, counted circles for unlocated
 * radios, uncertainty rings, the route's ends), and selecting an access point did
 * nothing to pick it out. Focus fades everything else, draws the selected one's
 * own ring and second candidate, and shows where it was heard from.
 *
 * What the stub can say is what each map was *told*: which paint, filter and
 * layout calls name the focused BSSID, that leaving focus sets the unfocused
 * values back, and that the replay's own narrowing is not touched. Whether the
 * fade reads well on a dark basemap is a question for a screen.
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';

import { ReportMap } from '../../src/components/reports/ReportMap';
import { MapView } from '../../src/components/dashboard/MapView';
import { apDotPaint, FOCUS_FADE, MARK_COLOR } from '../../src/lib/map/surveyLayers';
import { ARROW_MAX_ARM_M } from '../../src/lib/map/trackDecor';
import { useMissionStore } from '../../src/stores/missionStore';
import { useUIStore } from '../../src/stores/uiStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { instances, markers, resetMapStub } from './stubs/maplibre-gl';
import { sqlCalls, whenSql } from './stubs/plugin-sql';
import { whenInvoke } from './stubs/api-core';

const A = 'AA:BB:CC:DD:EE:01';
const B = 'AA:BB:CC:DD:EE:02';

/** Two ambiguous access points, each with a second candidate and a ring. */
const ambiguous = (bssid: string, ssid: string, lat: number) => ({
  bssid, ssid, encryption: 'WPA2', vendor: 'Acme', rssi: -62,
  latitude: lat, longitude: 100.5018, location_resolved: true,
  location_error_m: 40, geometry_ambiguous: 1,
  location_mirror_lat: lat + 0.0008, location_mirror_lon: 100.5018, location_mirror_distance_m: 89,
});
const unlocated = (bssid: string, lat: number) => ({
  bssid, ssid: `U-${bssid.slice(-2)}`, encryption: 'WPA2', rssi: -70,
  latitude: lat, longitude: 100.5018, location_resolved: false,
});

const last = (list: any[], id: string, prop?: string) =>
  [...list].reverse().find((r: any) => r.id === id && (prop === undefined || r.prop === prop));
const paintOf = (map: any, id: string, prop: string) => last(map.record.paint, id, prop)?.value;
const layoutOf = (map: any, id: string, prop: string) => last(map.record.layout, id, prop)?.value;
const filterOf = (map: any, id: string) => last(map.record.filters, id)?.filter;
const layerDef = (map: any, id: string) => map.record.layers.find((l: any) => l.id === id)?.def;
const readingsDrawn = (map: any) => map.record.data.get('ap-focus-readings')?.features ?? [];
const chip = () => screen.queryByTestId('map-focus-chip');
/** The unfocused paint, which leaving focus must put back exactly. */
const UNFOCUSED = apDotPaint('aps-low-risk', false);
/** Layout calls on the mark layers: focus must make none (a re-layout of every symbol). */
const dotLayoutCalls = (map: any) => map.record.layout.filter((l: any) => l.id.startsWith('aps-'));

/** A click on a dot, as MapLibre delivers it: the layer handler, then the map-wide one, one event. */
function clickDot(map: any, layer: string, feature: any) {
  const originalEvent = {};
  act(() => {
    map.emit(`click:${layer}`, { features: [feature], originalEvent });
    map.emit('click', { originalEvent });
  });
}
const clickEmpty = (map: any) => act(() => { map.emit('click', { originalEvent: {} }); });
const featureOf = (map: any, bssid: string) =>
  map.record.data.get('aps-data').features.find((f: any) => f.properties.bssid === bssid);

beforeEach(() => {
  resetMapStub();
  Object.defineProperty(window.navigator, 'onLine', { value: true, configurable: true });
  whenInvoke('basemap_status', () => ({ installed: false, path: 'x', size_bytes: 0 }));
  useUIStore.setState({ selectedBssid: null } as any);
  useEngineStore.setState(s => ({ config: { ...s.config, enableHeatmap: false } }) as any);
});

// ── The report's map ────────────────────────────────────────────────────────

const report = (aps: Record<string, unknown>[], over: Record<string, unknown> = {}) => ({
  id: 'WIFI-F', type: 'WIFI_WARDRIVE', targetName: 'drive', timestamp: '2026-12-10T10:00:00Z', simulated: false,
  rawData: { missionId: 'M-F', accessPoints: aps, pathCoords: [[100.5, 13.75], [100.51, 13.76]], ...over },
}) as any;

function scriptDb({ missionHere = true, readings = [{ lat: 13.7561, lon: 100.5012, rssi: -58 }, { lat: 13.7565, lon: 100.5020, rssi: -81 }] } = {}) {
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'PRAGMA', rows: [] });
  whenSql({ match: 'FROM missions WHERE id', rows: missionHere ? [{ id: 'M-F' }] : [] });
  whenSql({ match: 'bssid = $2', rows: readings });
}

function mountReport(r = report([ambiguous(A, 'NET-A', 13.7563), ambiguous(B, 'NET-B', 13.7583)]), props: Record<string, unknown> = {}) {
  render(<ReportMap report={r} focusBssid={null} {...props} />);
  const map = instances[0];
  act(() => { map.emit('load'); });
  return map;
}

describe('the report map: focus on one access point', () => {
  test('clicking a dot fades every other one by paint, outlines the one clicked, and leaves the source and the layout alone', () => {
    scriptDb();
    const map = mountReport();
    const source = map.record.data.get('aps-data');
    clickDot(map, 'aps-low-risk', featureOf(map, A));

    const opacity = JSON.stringify(paintOf(map, 'aps-low-risk', 'icon-opacity'));
    expect(opacity).toContain(A);
    expect(opacity).toContain(String(FOCUS_FADE));
    const halo = JSON.stringify(paintOf(map, 'aps-low-risk', 'icon-halo-color'));
    expect(halo).toContain('#f8fafc');
    expect(halo).toContain(A);
    expect(JSON.stringify(paintOf(map, 'aps-low-risk', 'icon-halo-width'))).toContain(A);
    // The colour is the severity, focused or not.
    expect(paintOf(map, 'aps-low-risk', 'icon-color')).toEqual(MARK_COLOR);
    // No size change: `icon-size` is layout, and a layout change re-lays out every mark.
    expect(dotLayoutCalls(map)).toHaveLength(0);
    // No rebuild of the access points for a change of focus.
    expect(map.record.data.get('aps-data')).toBe(source);
    expect(chip()?.textContent).toMatch(/NET-A/);
    expect(chip()?.textContent).toContain(A);
  });

  test('second candidates are not drawn until focus, and then only the focused one\'s', () => {
    scriptDb();
    const map = mountReport();
    for (const id of ['ap-mirror-link', 'ap-mirror-point']) {
      expect(layerDef(map, id).layout?.visibility).toBe('none');
      expect(layoutOf(map, id, 'visibility') ?? 'none').toBe('none');
    }
    // Both candidates are in the source; it is the filter that picks one.
    expect(map.record.data.get('ap-mirror').features.filter((f: any) => f.properties.kind === 'mirror')).toHaveLength(2);

    clickDot(map, 'aps-low-risk', featureOf(map, A));
    for (const id of ['ap-mirror-link', 'ap-mirror-point']) {
      expect(layoutOf(map, id, 'visibility')).toBe('visible');
      const f = JSON.stringify(filterOf(map, id));
      expect(f).toContain(A);
      expect(f).not.toContain(B);
    }
    // And only its own ring.
    const ring = JSON.stringify(filterOf(map, 'ap-uncertainty-fill'));
    expect(ring).toContain(A);
    expect(ring).not.toContain(B);
  });

  test('the text says that selecting one shows its alternative, not that a hollow circle is on the map', () => {
    scriptDb();
    mountReport();
    fireEvent.click(screen.getByRole('button', { name: /POSITIONS/ }));
    const note = screen.getByTestId('position-note').textContent!;
    expect(note).toMatch(/2 access points have TWO equally good positions: select one to see its alternative/);
    expect(note).not.toMatch(/the hollow amber circle on a dashed line is the alternative/);
  });

  /** Focus, wait for the readings, leave by `leave`, and check that nothing of focus is left. */
  async function leaveAndCheck(leave: () => void) {
    scriptDb();
    const onClearFocus = vi.fn();
    const map = mountReport(undefined, { onClearFocus });
    const before = {
      opacity: paintOf(map, 'aps-low-risk', 'icon-opacity'),
      halo: paintOf(map, 'aps-high-risk', 'icon-halo-color'),
      ring: filterOf(map, 'ap-uncertainty-fill'),
    };
    expect(before.opacity).toEqual(UNFOCUSED['icon-opacity']);

    clickDot(map, 'aps-low-risk', featureOf(map, A));
    await waitFor(() => expect(readingsDrawn(map)).toHaveLength(2));
    act(() => { leave(); });

    expect(chip()).toBeNull();
    expect(paintOf(map, 'aps-low-risk', 'icon-opacity')).toEqual(UNFOCUSED['icon-opacity']);
    expect(paintOf(map, 'aps-low-risk', 'icon-halo-width')).toBe(UNFOCUSED['icon-halo-width']);
    expect(paintOf(map, 'aps-high-risk', 'icon-halo-color')).toEqual(before.halo);
    expect(layoutOf(map, 'ap-mirror-point', 'visibility')).toBe('none');
    expect(filterOf(map, 'ap-mirror-point')).toEqual(['==', ['get', 'kind'], 'mirror']);
    expect(filterOf(map, 'ap-uncertainty-fill')).toEqual(before.ring);
    expect(readingsDrawn(map)).toHaveLength(0);
    expect(onClearFocus).toHaveBeenCalledTimes(1);
  }

  test('Esc puts everything back exactly as it was', async () => {
    await leaveAndCheck(() => { fireEvent.keyDown(document, { key: 'Escape' }); });
  });

  test('the X puts everything back exactly as it was', async () => {
    await leaveAndCheck(() => { fireEvent.click(screen.getByRole('button', { name: 'Leave focus' })); });
  });

  test('a click on empty map puts everything back exactly as it was', async () => {
    await leaveAndCheck(() => { instances[0].emit('click', { originalEvent: {} }); });
  });

  test('a click on a marker (a group circle, the route ends) is not a click on empty map', () => {
    scriptDb();
    const map = mountReport();
    clickDot(map, 'aps-low-risk', featureOf(map, A));
    const marker = document.createElement('div');
    marker.className = 'maplibregl-marker';
    const inner = document.createElement('span');
    marker.appendChild(inner);
    act(() => { map.emit('click', { originalEvent: { target: inner } }); });
    expect(chip()).toBeTruthy();
  });

  test('a click on the focused dot does not leave focus', () => {
    scriptDb();
    const map = mountReport();
    clickDot(map, 'aps-low-risk', featureOf(map, A));
    clickDot(map, 'aps-low-risk', featureOf(map, A));
    expect(chip()).toBeTruthy();
  });

  test('the readings are asked for the focused access point of this mission and drawn as points', async () => {
    scriptDb();
    const map = mountReport();
    clickDot(map, 'aps-low-risk', featureOf(map, A));
    await waitFor(() => expect(readingsDrawn(map)).toHaveLength(2));
    const asked = sqlCalls.find(c => c.sql.includes('bssid = $2'));
    expect(asked?.args).toEqual(['M-F', A]);
    expect(readingsDrawn(map)[0].properties.rssi).toBe(-58);
    expect(screen.getByTestId('map-focus-readings').textContent).toBe('heard from 2 places');
  });

  test('an archive whose mission is not on this computer draws no readings, and says so', async () => {
    scriptDb({ missionHere: false });
    const map = mountReport();
    clickDot(map, 'aps-low-risk', featureOf(map, A));
    await waitFor(() => expect(screen.getByTestId('map-focus-readings').textContent).toBe('readings not stored in this archive'));
    expect(sqlCalls.some(c => c.sql.includes('bssid = $2'))).toBe(false);
    expect(readingsDrawn(map)).toHaveLength(0);
  });

  test('an archive that names no mission does not ask the database at all', () => {
    const map = mountReport(report([ambiguous(A, 'NET-A', 13.7563)], { missionId: undefined }));
    clickDot(map, 'aps-low-risk', featureOf(map, A));
    expect(screen.getByTestId('map-focus-readings').textContent).toBe('readings not stored in this archive');
    expect(sqlCalls).toHaveLength(0);
  });

  test('a row from the table focuses its access point; an unlocated one keeps its circle and the rest fade', () => {
    scriptDb();
    const C = 'AA:BB:CC:DD:EE:03';
    const D = 'AA:BB:CC:DD:EE:04';
    mountReport(report([ambiguous(A, 'NET-A', 13.7563), unlocated(C, 13.7563), unlocated(D, 13.7593)]), { focusBssid: C });
    const groups = markers.filter(m => m.added && m.element?.dataset.testid === 'unresolved-group');
    expect(groups).toHaveLength(2);
    const mine = groups.find(g => g.lngLat[1] < 13.758)!;
    const other = groups.find(g => g.lngLat[1] > 13.758)!;
    expect(mine.element!.style.outline).toContain('solid');
    expect(mine.element!.style.opacity).toBe('');
    expect(other.element!.style.opacity).toBe(String(FOCUS_FADE));

    act(() => { fireEvent.keyDown(document, { key: 'Escape' }); });
    for (const g of groups) {
      expect(g.element!.style.opacity).toBe('');
      expect(g.element!.style.outline).toBe('');
    }
  });

  test('the route arrows recede: thin, faint and short', () => {
    // About 15 km, long enough that the arm is at its cap.
    const map = mountReport(report([ambiguous(A, 'NET-A', 13.7563)], { pathCoords: [[100.5, 13.75], [100.6, 13.85]] }));
    expect(layerDef(map, 'gps-path-arrows').paint).toMatchObject({ 'line-width': 1.5, 'line-opacity': 0.5 });
    const [arm, tip] = map.record.data.get('gps-path-arrows').features[0].geometry.coordinates;
    const metres = Math.hypot((tip[0] - arm[0]) * 111320 * Math.cos(tip[1] * Math.PI / 180), (tip[1] - arm[1]) * 110574);
    expect(metres).toBeLessThanOrEqual(ARROW_MAX_ARM_M * 1.01);
    expect(metres).toBeGreaterThan(ARROW_MAX_ARM_M * 0.9);
  });
});

// ── Focus during a replay ───────────────────────────────────────────────────

describe('focus and the replay', () => {
  const T0 = Date.parse('2026-12-10T10:00:00Z');
  const at = (s: number) => new Date(T0 + s * 1000).toISOString().replace('T', ' ').slice(0, 19);
  const AP1 = { ...ambiguous('aa:bb:cc:00:00:01', 'FIRST', 13.751), longitude: 100.5 };
  const AP2 = { ...ambiguous('AA:BB:CC:00:00:02', 'LATER', 13.759), longitude: 100.5 };

  test('entering and leaving focus mid-replay leaves the replay\'s narrowing exactly as it was', async () => {
    whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
    whenSql({ match: 'PRAGMA', rows: [] });
    whenSql({ match: 'FROM gps_logs', rows: [
      { latitude: 13.75, longitude: 100.5, timestamp: at(0) },
      { latitude: 13.755, longitude: 100.5, timestamp: at(20) },
      { latitude: 13.76, longitude: 100.5, timestamp: at(40) },
    ] });
    whenSql({ match: 'MIN(timestamp)', rows: [{ bssid: 'AA:BB:CC:00:00:01', first: at(5) }, { bssid: 'AA:BB:CC:00:00:02', first: at(30) }] });
    whenSql({ match: 'FROM missions WHERE id', rows: [{ id: 'M-F' }] });
    whenSql({ match: 'bssid = $2', rows: [] });

    const map = mountReport(report([AP1, AP2]));
    fireEvent.click(screen.getByRole('button', { name: 'REPLAY' }));
    await screen.findByRole('slider', { name: 'Replay position' });
    await waitFor(() => expect(markers.some(m => m.added && m.element?.dataset.testid === 'replay-vehicle')).toBe(true));
    fireEvent.change(screen.getByRole('slider', { name: 'Replay position' }), { target: { value: '10000' } });

    // The second not heard yet: hidden by feature state (see UNHEARD_STATE).
    const hidden = () => {
      const states = map.featureState.get('aps-data') ?? new Map();
      return (map.record.data.get('aps-data')?.features ?? [])
        .filter((f: any) => states.get(f.id)?.unheard === true).map((f: any) => f.properties.bssid);
    };
    expect(hidden()).toEqual(['AA:BB:CC:00:00:02']);
    const dotFilters = map.record.filters.filter((f: any) => f.id.startsWith('aps-')).length;

    clickDot(map, 'aps-low-risk', featureOf(map, 'aa:bb:cc:00:00:01'));
    expect(map.record.filters.filter((f: any) => f.id.startsWith('aps-')).length).toBe(dotFilters);
    // The second candidate is the focused one's, and still only if it had been heard.
    const mirror = JSON.stringify(filterOf(map, 'ap-mirror-point'));
    expect(mirror).toContain('AA:BB:CC:00:00:01');
    expect(mirror).toContain('literal');

    act(() => { fireEvent.keyDown(document, { key: 'Escape' }); });
    expect(map.record.filters.filter((f: any) => f.id.startsWith('aps-')).length).toBe(dotFilters);
    expect(hidden()).toEqual(['AA:BB:CC:00:00:02']);
    expect(filterOf(map, 'ap-mirror-point')).toEqual(['all', ['==', ['get', 'kind'], 'mirror'], ['in', ['upcase', ['get', 'bssid']], ['literal', ['AA:BB:CC:00:00:01']]]]);
    expect(layoutOf(map, 'ap-mirror-point', 'visibility')).toBe('none');
  });
});

// ── The live map ────────────────────────────────────────────────────────────

/** Three sightings of A, as the store keeps them for its estimate. */
const HISTORY = [
  { lat: 13.7560, lon: 100.5010, rssi: -75 },
  { lat: 13.7562, lon: 100.5014, rssi: -60 },
  { lat: 13.7566, lon: 100.5022, rssi: -82 },
];

function mountLive(aps: Record<string, unknown>[]) {
  useMissionStore.setState({ accessPoints: new Map(aps.map(a => [String(a.bssid), a as any])), pathCoords: [] } as any);
  render(<MapView />);
  const map = instances[instances.length - 1];
  act(() => { map.emit('load'); });
  return map;
}
const select = (bssid: string | null) => act(() => { useUIStore.getState().setSelectedBssid(bssid); });
/** The live ring filter in HOVER with nothing hovered or focused. */
const NO_RING = ['all', ['==', ['get', 'kind'], 'ring'], ['==', ['get', 'bssid'], '__none__']];

describe('the live map: focus on the selected access point', () => {
  const survey = () => [
    { ...ambiguous(A, 'NET-A', 13.7563), _history: HISTORY },
    ambiguous(B, 'NET-B', 13.7583),
  ];

  test('selecting an access point fades the rest, draws only its ring and second candidate, and where it was heard', () => {
    const map = mountLive(survey());
    for (const id of ['ap-uncertainty-link', 'ap-uncertainty-mirror']) {
      expect(layerDef(map, id).layout?.visibility).toBe('none');
    }
    select(A);

    expect(JSON.stringify(paintOf(map, 'aps-low-risk', 'icon-opacity'))).toContain(A);
    const ring = JSON.stringify(filterOf(map, 'ap-uncertainty-ring'));
    expect(ring).toContain(A);
    expect(ring).not.toContain(B);
    for (const id of ['ap-uncertainty-link', 'ap-uncertainty-mirror']) {
      expect(layoutOf(map, id, 'visibility')).toBe('visible');
      expect(JSON.stringify(filterOf(map, id))).toContain(A);
    }
    expect(readingsDrawn(map).map((f: any) => f.properties.rssi)).toEqual([-75, -60, -82]);
    expect(screen.getByTestId('map-focus-readings').textContent).toBe('heard from 3 places');
  });

  test('clicking a dot selects it, and a click on empty map, the X or a cleared selection put everything back', () => {
    const map = mountLive(survey());
    clickDot(map, 'aps-low-risk', featureOf(map, A));
    expect(useUIStore.getState().selectedBssid).toBe(A);

    const restored = () => {
      expect(chip()).toBeNull();
      expect(paintOf(map, 'aps-low-risk', 'icon-opacity')).toEqual(UNFOCUSED['icon-opacity']);
      // Back to HOVER with nothing under the cursor: no ring at all.
      expect(filterOf(map, 'ap-uncertainty-ring')).toEqual(NO_RING);
      expect(layoutOf(map, 'ap-uncertainty-mirror', 'visibility')).toBe('none');
      expect(readingsDrawn(map)).toHaveLength(0);
    };
    clickEmpty(map);
    expect(useUIStore.getState().selectedBssid).toBeNull();
    restored();

    select(A);
    fireEvent.click(screen.getByRole('button', { name: 'Leave focus' }));
    restored();

    // Esc and the drawer's Close both clear the selection in the store.
    select(A);
    select(null);
    restored();
  });

  test('an unlocated group fades unless it holds the selection, which is outlined', () => {
    const C = 'AA:BB:CC:DD:EE:03';
    const D = 'AA:BB:CC:DD:EE:04';
    mountLive([ambiguous(A, 'NET-A', 13.7563), unlocated(C, 13.7563), unlocated(D, 13.7593)]);
    select(C);
    const groups = markers.filter(m => m.added && m.element?.dataset.testid === 'unresolved-group');
    const mine = groups.find(g => g.lngLat[1] < 13.758)!;
    const other = groups.find(g => g.lngLat[1] > 13.758)!;
    expect(mine.element!.style.outline).toContain('solid');
    expect(other.element!.style.opacity).toBe(String(FOCUS_FADE));
    select(null);
    expect(other.element!.style.opacity).toBe('');
    expect(mine.element!.style.outline).toBe('');
  });

  test('switching the heatmap on rebuilds the map and the focus comes back with it', () => {
    mountLive(survey());
    select(A);
    act(() => { useEngineStore.setState(s => ({ config: { ...s.config, enableHeatmap: true } }) as any); });
    const rebuilt = instances[instances.length - 1];
    expect(rebuilt).not.toBe(instances[0]);
    act(() => { rebuilt.emit('load'); });
    // The heatmap's small marks with no edge, the selected one outlined and the rest faded.
    expect(layerDef(rebuilt, 'aps-low-risk').layout['icon-size']).toBe(0.2);
    expect(paintOf(rebuilt, 'aps-low-risk', 'icon-halo-width')).toEqual(['case', ['==', ['upcase', ['to-string', ['get', 'bssid']]], A], 2.5, 0]);
    expect(JSON.stringify(paintOf(rebuilt, 'aps-low-risk', 'icon-opacity'))).toContain(String(FOCUS_FADE));
    expect(readingsDrawn(rebuilt)).toHaveLength(3);
    select(null);
    expect(paintOf(rebuilt, 'aps-low-risk', 'icon-opacity')).toEqual(['case', ['boolean', ['feature-state', 'unheard'], false], 0, 0.2]);
    expect(paintOf(rebuilt, 'aps-low-risk', 'icon-halo-width')).toBe(0);
  });
});

/*
  UNCERTAINTY RING on the live map, from the component the report's map uses.

  The live map drew every ring, always: a parked survey of forty-six access
  points was forty-six dashed circles, and a line along the bottom counted the
  ones it had left out. It now draws the hovered or focused one's by default,
  and what a ring cannot show is said where that ring is being read.
*/
describe('the live map: UNCERTAINTY RING', () => {
  const C = 'AA:BB:CC:DD:EE:03';
  const D = 'AA:BB:CC:DD:EE:04';
  const plain = (bssid: string, lat: number, over: Record<string, unknown> = {}) => ({
    bssid, ssid: `NET-${bssid.slice(-2)}`, encryption: 'WPA2', vendor: 'Acme', rssi: -62,
    latitude: lat, longitude: 100.5018, location_resolved: true, location_error_m: 40, ...over,
  });
  /** One ring under the limit, one over it, one with no radius. */
  const survey = () => [plain(A, 13.7563), plain(C, 13.7573, { location_error_m: 150 }), plain(D, 13.7583, { location_error_m: null })];
  const hover = (map: any, bssid: string) => act(() => {
    map.emit('mouseenter:aps-low-risk', { features: [featureOf(map, bssid)], lngLat: { lng: 100.5018, lat: 13.7563 } });
  });
  const unhover = (map: any) => act(() => { map.emit('mouseleave:aps-low-risk'); });
  const ringVisibility = (map: any) => layoutOf(map, 'ap-uncertainty-ring', 'visibility');

  test('by default only the hovered or focused access point\'s ring is drawn', () => {
    const map = mountLive(survey());
    expect(screen.getByTestId('ring-mode-HOVER').getAttribute('aria-pressed')).toBe('true');
    expect(filterOf(map, 'ap-uncertainty-ring')).toEqual(NO_RING);
    expect(ringVisibility(map)).toBe('visible');

    hover(map, A);
    const one = JSON.stringify(filterOf(map, 'ap-uncertainty-ring'));
    expect(one).toContain(A);
    expect(one).not.toContain(C);
    unhover(map);
    expect(filterOf(map, 'ap-uncertainty-ring')).toEqual(NO_RING);

    select(C);
    expect(JSON.stringify(filterOf(map, 'ap-uncertainty-ring'))).toContain(C);
  });

  test('ALL draws every ring, focus still narrows to one, and OFF draws none even under focus', () => {
    const map = mountLive(survey());
    fireEvent.click(screen.getByTestId('ring-mode-ALL'));
    expect(filterOf(map, 'ap-uncertainty-ring')).toEqual(['==', ['get', 'kind'], 'ring']);
    expect(ringVisibility(map)).toBe('visible');
    select(A);
    expect(JSON.stringify(filterOf(map, 'ap-uncertainty-ring'))).toContain(A);
    select(null);
    expect(filterOf(map, 'ap-uncertainty-ring')).toEqual(['==', ['get', 'kind'], 'ring']);

    fireEvent.click(screen.getByTestId('ring-mode-OFF'));
    expect(ringVisibility(map)).toBe('none');
    select(A);
    expect(ringVisibility(map)).toBe('none');
    // The source still holds the rings under the limit: OFF is a filter, not a loss.
    const rings = map.record.data.get('ap-uncertainty').features.filter((f: any) => f.properties.kind === 'ring');
    expect(rings.map((f: any) => f.properties.bssid)).toEqual([A]);
  });

  test('what a ring cannot show is said in the focus chip, and in ALL under the control, never as a banner', () => {
    mountLive(survey());
    const page = () => document.body.textContent!;
    expect(page()).not.toMatch(/Uncertainty not fully drawn/);
    // HOVER: no aggregate line anywhere.
    expect(screen.queryByTestId('ring-caveat')).toBeNull();

    select(C);
    expect(screen.getByTestId('map-focus-ring').textContent).toBe('+/- 150 m, too wide to draw');
    select(D);
    expect(screen.getByTestId('map-focus-ring').textContent).toBe('no stated radius');
    select(A);
    expect(screen.queryByTestId('map-focus-ring')).toBeNull();
    select(null);

    fireEvent.click(screen.getByTestId('ring-mode-ALL'));
    const caveat = screen.getByTestId('ring-caveat');
    expect(caveat.textContent).toBe('Not drawn: 1 radius over 120 m not drawn · 1 with no stated radius');
    expect(screen.getByTestId('ring-control').contains(caveat)).toBe(true);
    expect(page()).not.toMatch(/Uncertainty not fully drawn/);

    fireEvent.click(screen.getByTestId('ring-mode-OFF'));
    expect(screen.queryByTestId('ring-caveat')).toBeNull();
  });

  test('an ambiguous access point with no second candidate stored says so in the chip', () => {
    mountLive([plain(A, 13.7563, { geometry_ambiguous: 1 })]);
    select(A);
    expect(screen.getByTestId('map-focus-ring').textContent).toBe('second candidate not recorded');
    select(null);
    fireEvent.click(screen.getByTestId('ring-mode-ALL'));
    expect(screen.getByTestId('ring-caveat').textContent).toMatch(/1 ambiguous with no second candidate recorded/);
  });
});
