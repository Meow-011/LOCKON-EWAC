/**
 * Shape for the problem, colour for the severity, on both maps.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * Every access point was a circle in one of two colours, red for a worst finding
 * of HIGH or above and green otherwise, while the report beside the map grades
 * in four levels -- and red against green is the pair a red-green colour-blind
 * reader cannot tell apart. Each mark now carries the severity of its worst
 * finding as its colour and the kind of that finding as its shape, from the rule
 * set, on the live map, the report's map and the PDF figure alike.
 *
 * What the stub can say is what each map was told: which properties reached the
 * source, which images were registered, what the layers paint with. Whether a
 * triangle reads as a triangle on a dark basemap is a question for a screen.
 */
import { describe, expect, test, beforeEach } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';

import { ReportMap } from '../../src/components/reports/ReportMap';
import { MapView } from '../../src/components/dashboard/MapView';
import { MARK_COLOR } from '../../src/lib/map/surveyLayers';
import { AP_MARK_COLOURS, AP_SHAPES, apMark } from '../../src/lib/apMarks';
import { GROUP_SEVERITY_CLASSES } from '../../src/lib/map/unresolvedGroups';
import { useMissionStore } from '../../src/stores/missionStore';
import { useUIStore } from '../../src/stores/uiStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { instances, markers, resetMapStub } from './stubs/maplibre-gl';
import { whenInvoke } from './stubs/api-core';

const AP = (bssid: string, over: Record<string, unknown> = {}) => ({
  bssid, ssid: `NET-${bssid.slice(-2)}`, encryption: 'WPA2', vendor: 'Acme', rssi: -62,
  latitude: 13.7563, longitude: 100.5018, location_resolved: true, ...over,
});

/** One radio of each kind, and the mark the rule set gives it. */
const SURVEY = [
  AP('AA:BB:CC:DD:EE:01', { encryption: 'OPEN' }),
  AP('AA:BB:CC:DD:EE:02', { rogue_verdict: 'LIKELY' }),
  AP('AA:BB:CC:DD:EE:03', { wps_scanned_at: '2026-12-01 10:00:00', wps_enabled: 1, wps_locked: 1 }),
  AP('AA:BB:CC:DD:EE:04', { encryption: 'WPA' }),
  AP('AA:BB:CC:DD:EE:05'),
];
const EXPECTED_SHAPES = ['triangle', 'diamond', 'square', 'circle', 'circle'];

const layerDef = (map: any, id: string) => map.record.layers.find((l: any) => l.id === id)?.def;
const marksOf = (map: any) => map.record.data.get('aps-data').features
  .map((f: any) => [f.properties.bssid, f.properties.shape, f.properties.severity, f.properties.isHighRisk]);

function mountLive(aps: Record<string, unknown>[]) {
  useMissionStore.setState({ accessPoints: new Map(aps.map(a => [String(a.bssid), a as any])), pathCoords: [] } as any);
  render(<MapView />);
  const map = instances[instances.length - 1];
  act(() => { map.emit('load'); });
  return map;
}

const report = (aps: Record<string, unknown>[]) => ({
  id: 'WIFI-M', type: 'WIFI_WARDRIVE', targetName: 'drive', timestamp: '2026-12-10T10:00:00Z', simulated: false,
  rawData: { accessPoints: aps, pathCoords: [[100.5, 13.75], [100.51, 13.76]] },
}) as any;

function mountReport(aps: Record<string, unknown>[]) {
  render(<ReportMap report={report(aps)} focusBssid={null} />);
  const map = instances[0];
  act(() => { map.emit('load'); });
  return map;
}

beforeEach(() => {
  resetMapStub();
  Object.defineProperty(window.navigator, 'onLine', { value: true, configurable: true });
  whenInvoke('basemap_status', () => ({ installed: false, path: 'x', size_bytes: 0 }));
  useUIStore.setState({ selectedBssid: null } as any);
  useEngineStore.setState(s => ({ config: { ...s.config, enableHeatmap: false, enable3DBuildings: false } }) as any);
});

type Mount = (aps: Record<string, unknown>[]) => any;

/*
  The same three checks on both maps, written out per map rather than with
  `describe.each`, so the count `check:docs` reads from this file is the count
  vitest runs.
*/
function carriesTheMark(mount: Mount) {
  const map = mount(SURVEY);
  const marks = marksOf(map);
  expect(marks.map((m: any[]) => m[1])).toEqual(EXPECTED_SHAPES);
  // The colour and the RISK split are one answer: HIGH or above is the high layer.
  for (const [, , severity, high] of marks) {
    expect(high).toBe(severity === 'CRITICAL' || severity === 'HIGH');
  }
  expect(marks[0][2]).toBe('CRITICAL');
  expect(marks[4][2]).toBe('INFO');
}

function drawsSymbols(mount: Mount) {
  const map = mount(SURVEY);
  for (const id of ['aps-low-risk', 'aps-high-risk']) {
    const def = layerDef(map, id);
    expect(def.type).toBe('symbol');
    expect(JSON.stringify(def.layout['icon-image'])).toContain('shape');
    expect(def.layout['icon-allow-overlap']).toBe(true);
    expect(def.layout['icon-ignore-placement']).toBe(true);
    // Follows the zoom, and the high layer is the larger at every stop.
    expect(def.layout['icon-size'][0]).toBe('interpolate');
    expect(def.paint['icon-color']).toEqual(MARK_COLOR);
  }
  const low = layerDef(map, 'aps-low-risk').layout['icon-size'];
  const high = layerDef(map, 'aps-high-risk').layout['icon-size'];
  for (let i = 4; i < low.length; i += 2) expect(high[i]).toBeGreaterThan(low[i]);
  // Four shapes, filled and hollow, each a distance field MapLibre can colour.
  expect([...map.record.images.keys()].sort()).toEqual(
    AP_SHAPES.flatMap(r => [`ap-mark-${r.shape}`, `ap-mark-${r.shape}-hollow`]).sort());
  for (const { options } of map.record.images.values()) expect(options.sdf).toBe(true);
}

function survivesAStyleSwap(mount: Mount) {
  const map = mount(SURVEY);
  act(() => {
    map.setStyle({ version: 8, name: 'another basemap', sources: {}, layers: [] });
    map.emit('styledata');
  });
  expect(map.record.images.size).toBe(8);
  expect(layerDef(map, 'aps-low-risk').type).toBe('symbol');
}

describe('the live map', () => {
  test('each access point carries its worst finding\'s severity and kind, from the rule set', () => carriesTheMark(mountLive));
  test('the marks are symbols tinted from one image per shape, with every mark drawn', () => drawsSymbols(mountLive));
  test('a style swap drops the images with the layers, and both come back', () => survivesAStyleSwap(mountLive));
});

describe('the report map', () => {
  test('each access point carries its worst finding\'s severity and kind, from the rule set', () => carriesTheMark(mountReport));
  test('the marks are symbols tinted from one image per shape, with every mark drawn', () => drawsSymbols(mountReport));
  test('a style swap drops the images with the layers, and both come back', () => survivesAStyleSwap(mountReport));
});

describe('the second candidate', () => {
  const twin = AP('AA:BB:CC:DD:EE:09', {
    encryption: 'OPEN', location_error_m: 40, geometry_ambiguous: 1,
    location_mirror_lat: 13.7571, location_mirror_lon: 100.5018, location_mirror_distance_m: 89,
  });

  test('on the report map it is its access point\'s own mark, hollow', () => {
    const map = mountReport([twin]);
    const def = layerDef(map, 'ap-mirror-point');
    expect(def.type).toBe('symbol');
    expect(JSON.stringify(def.layout['icon-image'])).toContain('-hollow');
    expect(def.paint['icon-color']).toEqual(MARK_COLOR);
    const mirror = map.record.data.get('ap-mirror').features.find((f: any) => f.properties.kind === 'mirror');
    expect([mirror.properties.shape, mirror.properties.severity]).toEqual(['triangle', 'CRITICAL']);
    // The dashed line that says the two are one radio stays.
    expect(layerDef(map, 'ap-mirror-link').paint['line-dasharray']).toBeTruthy();
  });

  test('on the live map too', () => {
    const map = mountLive([twin]);
    const def = layerDef(map, 'ap-uncertainty-mirror');
    expect(def.type).toBe('symbol');
    expect(JSON.stringify(def.layout['icon-image'])).toContain('-hollow');
    const mirror = map.record.data.get('ap-uncertainty').features.find((f: any) => f.properties.kind === 'mirror');
    expect([mirror.properties.shape, mirror.properties.severity]).toEqual(['triangle', 'CRITICAL']);
    expect(layerDef(map, 'ap-uncertainty-link').paint['line-dasharray']).toBeTruthy();
  });
});

describe('unlocated access points', () => {
  const here = (bssid: string, over: Record<string, unknown> = {}) =>
    AP(bssid, { location_resolved: false, ...over });

  test('a group is still a dashed circle, coloured by its worst member', () => {
    mountReport([here('AA:BB:CC:DD:EE:11'), here('AA:BB:CC:DD:EE:12', { rogue_verdict: 'SUSPECTED' })]);
    const [group] = markers.filter(m => m.added && m.element?.dataset.testid === 'unresolved-group');
    expect(group.element!.className).toContain('border-dashed');
    expect(group.element!.className).toContain('rounded-full');
    // The worst member decides, at the severity the rule set gives it -- MEDIUM
    // for a suspected rogue today -- not the old "any high risk" red.
    const worst = apMark({ rogue_verdict: 'SUSPECTED' }).severity;
    expect(worst).not.toBe('INFO');
    expect(group.element!.className).toContain(GROUP_SEVERITY_CLASSES[worst]);
    expect(group.element!.title).toContain(`worst finding: ${worst}`);
  });

  test('a group with nothing raised stays grey', () => {
    mountLive([here('AA:BB:CC:DD:EE:13')]);
    const [group] = markers.filter(m => m.added && m.element?.dataset.testid === 'unresolved-group');
    expect(group.element!.className).toContain('border-gray-400');
    expect(group.element!.className).not.toContain('risk-');
  });
});

describe('the keys', () => {
  test('the live map\'s KEY shows the four shapes and the five colours, each with what it means', () => {
    mountLive(SURVEY);
    fireEvent.click(screen.getByRole('button', { name: 'KEY' }));
    const key = screen.getByTestId('mark-key');
    for (const row of AP_SHAPES) {
      expect(key.textContent).toContain(row.label);
      expect(key.textContent).toContain(row.meaning);
      expect(key.querySelector(`svg[data-shape="${row.shape}"]`)).toBeTruthy();
    }
    for (const c of AP_MARK_COLOURS) expect(key.textContent).toContain(c.label);
    expect(screen.getByText(/hollow, same shape and colour/)).toBeTruthy();
  });

  test('the report map\'s note opens onto the same key, and no longer promises an amber circle', () => {
    const map = mountReport([AP('AA:BB:CC:DD:EE:21', {
      geometry_ambiguous: 1, location_mirror_lat: 13.7571, location_mirror_lon: 100.5018,
    })]);
    expect(map).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /POSITIONS/ }));
    const note = screen.getByTestId('position-note').textContent!;
    expect(note).toMatch(/hollow copy of its mark, the same shape and colour/);
    expect(note).not.toMatch(/amber circle/);
    expect(screen.getByTestId('mark-key').textContent).toContain('Possible rogue');
  });
});

describe('3D terrain', () => {
  test('hides the basemap\'s labels and never the marks', () => {
    useEngineStore.setState(s => ({ config: { ...s.config, enable3DBuildings: true } }) as any);
    useMissionStore.setState({ accessPoints: new Map(SURVEY.map(a => [String(a.bssid), a as any])), pathCoords: [] } as any);
    render(<MapView />);
    const map = instances[instances.length - 1];
    // A label layer the basemap brought with it.
    map.addLayer({ id: 'place-labels', type: 'symbol', source: 'openmaptiles' });
    act(() => { map.emit('load'); });
    const hidden = map.record.layout
      .filter((l: any) => l.prop === 'visibility' && l.value === 'none')
      .map((l: any) => l.id);
    expect(hidden).toContain('place-labels');
    expect(hidden).not.toContain('aps-low-risk');
    expect(hidden).not.toContain('aps-high-risk');
  });
});
