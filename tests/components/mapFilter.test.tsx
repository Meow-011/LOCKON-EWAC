/**
 * MAP FILTER counts, the empty map, and the crosshair.
 *
 *     npm run test:components
 *
 * The filter buttons print how many access points each would show. A count
 * that disagrees with the dots beside it is worse than none, so the test that
 * matters most here clicks every button and compares its number with what the
 * component actually pushed into the map source.
 */
import { describe, expect, test, beforeEach } from 'vitest';
import { act, render, screen, fireEvent } from '@testing-library/react';

import { MapView } from '../../src/components/dashboard/MapView';
import { useUIStore } from '../../src/stores/uiStore';
import { mapFilterCounts } from '../../src/lib/map/mapFilter';
import { useMissionStore } from '../../src/stores/missionStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { instances, resetMapStub } from './stubs/maplibre-gl';
import { whenInvoke } from './stubs/api-core';

const AP = (bssid: string, over: Record<string, unknown> = {}) => ({
  bssid, ssid: `NET-${bssid.slice(-2)}`, encryption: 'WPA2', vendor: 'Acme', rssi: -62,
  latitude: 13.7563, longitude: 100.5018, location_resolved: true, ...over,
});

const SURVEY = [
  AP('AA:BB:CC:DD:EE:01'),
  AP('AA:BB:CC:DD:EE:02', { encryption: 'OPEN' }),
  AP('AA:BB:CC:DD:EE:03', { encryption: 'WEP' }),
  AP('AA:BB:CC:DD:EE:04', { is_evil_twin: true }),
  // Heard before the first fix: in the feed, but no mark on the map.
  AP('AA:BB:CC:DD:EE:05', { encryption: 'OPEN', latitude: null, longitude: null }),
];

function mount(aps: Record<string, unknown>[]) {
  useMissionStore.setState({
    accessPoints: new Map(aps.map(a => [String(a.bssid), a as any])),
  } as any);
  render(<MapView />);
  const map = instances[0];
  act(() => { map.emit('load'); });
  return map;
}

const count = (filter: string) =>
  Number(screen.getByTestId(`map-filter-${filter}`).textContent!.replace(/\D+/g, ''));

beforeEach(() => {
  resetMapStub();
  whenInvoke('basemap_status', () => ({ installed: false, path: 'x', size_bytes: 0 }));
  useMissionStore.setState({ accessPoints: new Map(), pathCoords: [], viewingMissionId: null, lastMovedAt: null } as any);
  useEngineStore.setState({ scanning: false, gpsLocked: false } as any);
});

describe('MAP FILTER', () => {
  test('each button counts exactly the dots it leaves on the map', () => {
    const map = mount(SURVEY);
    for (const filter of ['ALL', 'HIGH_RISK', 'OPEN', 'EVIL_TWIN']) {
      act(() => { fireEvent.click(screen.getByTestId(`map-filter-${filter}`)); });
      const plotted = map.record.data.get('aps-data').features.length;
      expect(count(filter), filter).toBe(plotted);
    }
  });

  test('a radio with no position is not counted', () => {
    mount(SURVEY);
    expect(count('ALL')).toBe(4);
    expect(count('OPEN')).toBe(1);
    expect(count('EVIL_TWIN')).toBe(1);
  });

  test('the pressed button says so to assistive technology', () => {
    mount(SURVEY);
    expect(screen.getByTestId('map-filter-ALL').getAttribute('aria-pressed')).toBe('true');
    act(() => { fireEvent.click(screen.getByTestId('map-filter-OPEN')); });
    expect(screen.getByTestId('map-filter-OPEN').getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('map-filter-ALL').getAttribute('aria-pressed')).toBe('false');
  });

  test('counting reads the same rule set the dots are coloured by', () => {
    const counts = mapFilterCounts(SURVEY);
    // WEP and OPEN are HIGH in the rule set; a WPA2 network with nothing else is not.
    expect(counts.HIGH_RISK).toBeGreaterThanOrEqual(2);
    expect(counts.HIGH_RISK).toBeLessThan(counts.ALL);
  });
});

describe('the empty map and the crosshair', () => {
  test('an empty map says what puts something on it', () => {
    mount([]);
    expect(screen.getByTestId('map-empty').textContent).toMatch(/Start Scan.*Mission Archive/);
  });

  test('the hint goes as soon as there is a survey, or a scan is running', () => {
    mount(SURVEY);
    expect(screen.queryByTestId('map-empty')).toBeNull();
  });

  test('the hint is not shown while a scan runs, even before the first radio', () => {
    useEngineStore.setState({ scanning: true } as any);
    mount([]);
    expect(screen.queryByTestId('map-empty')).toBeNull();
  });

  test('the crosshair appears only while the map follows a vehicle with a fix', () => {
    mount(SURVEY);
    expect(screen.queryByTestId('map-crosshair')).toBeNull();
    act(() => { useEngineStore.setState({ gpsLocked: true } as any); });
    expect(screen.getByTestId('map-crosshair')).toBeTruthy();
  });
});

/*
  The route advice, as a chip under the map's title.

  It was a sentence across the top of the map -- "Stationary: positions will not
  improve until the vehicle moves." -- for as long as the vehicle was parked,
  which is when the operator reads the map most closely. The word and its colour
  stay on the map; the sentence is in the tooltip and behind a click.
*/
describe('the route advice chip', () => {
  const SENTENCE = 'Stationary: positions will not improve until the vehicle moves.';
  const parked = () => {
    useEngineStore.setState({ scanning: true, gpsLocked: true } as any);
    useMissionStore.setState({ pathCoords: [[100.5018, 13.7563]], lastMovedAt: Date.now() - 60_000 } as any);
  };

  test('is collapsed to its word, with the whole sentence in the tooltip', () => {
    mount(SURVEY);
    parked();
    act(() => { useMissionStore.setState({ accessPoints: new Map(SURVEY.map(a => [String(a.bssid), a as any])) } as any); });
    const toggle = screen.getByRole('button', { name: /STATIONARY/ });
    expect(toggle.tagName).toBe('BUTTON');
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(toggle.getAttribute('title')).toContain(SENTENCE);
    // Not printed on the map until asked for.
    expect(screen.queryByTestId('route-advice-body')).toBeNull();
    expect(screen.getByTestId('route-advice').textContent).not.toContain(SENTENCE);
  });

  test('a click opens the sentence and a second closes it', () => {
    parked();
    mount(SURVEY);
    const toggle = screen.getByRole('button', { name: /STATIONARY/ });
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const body = screen.getByTestId('route-advice-body');
    expect(body.textContent).toContain(SENTENCE);
    expect(toggle.getAttribute('aria-controls')).toBe(body.id);
    fireEvent.click(toggle);
    expect(screen.queryByTestId('route-advice-body')).toBeNull();
  });

  test('a straight road uses the same chip, and the chip goes when the advice does', () => {
    useEngineStore.setState({ scanning: true, gpsLocked: true } as any);
    const line = Array.from({ length: 10 }, (_, i) => [100.5 + i * 0.0005, 13.75] as [number, number]);
    useMissionStore.setState({ pathCoords: line, lastMovedAt: Date.now() } as any);
    mount([AP('AA:BB:CC:DD:EE:01', { geometry_ambiguous: 1 }), AP('AA:BB:CC:DD:EE:02')]);
    const toggle = screen.getByRole('button', { name: /1\/2 EITHER SIDE/ });
    expect(toggle.getAttribute('title')).toMatch(/^Straight road: a turn or a parallel street/);
    act(() => { useEngineStore.setState({ scanning: false } as any); });
    expect(screen.queryByTestId('route-advice')).toBeNull();
  });

  test('a hotspot in the car is counted beside EITHER SIDE, not in it', () => {
    useEngineStore.setState({ scanning: true, gpsLocked: true } as any);
    const line = Array.from({ length: 10 }, (_, i) => [100.5 + i * 0.0005, 13.75] as [number, number]);
    useMissionStore.setState({ pathCoords: line, lastMovedAt: Date.now() } as any);
    mount([
      AP('AA:BB:CC:DD:EE:01', { geometry_ambiguous: 1 }),
      AP('AA:BB:CC:DD:EE:02', { location_resolved: false, location_moving: true }),
      AP('AA:BB:CC:DD:EE:03'),
    ]);
    const toggle = screen.getByRole('button', { name: /1\/3 EITHER SIDE/ });
    expect(toggle.textContent).toContain('1 moves with the rig');
    expect(toggle.getAttribute('title')).toMatch(/1 moves with the rig and cannot be placed from any route/);
    fireEvent.click(toggle);
    expect(screen.getByTestId('route-advice-moving').textContent).toMatch(/1 moves with the rig/);
  });

  test('sits in one column with the focus chip, under the title', () => {
    parked();
    mount(SURVEY);
    act(() => { useUIStore.getState().setSelectedBssid('AA:BB:CC:DD:EE:01'); });
    const advice = screen.getByTestId('route-advice');
    const focus = screen.getByTestId('map-focus-chip');
    expect(advice.parentElement).toBe(focus.parentElement);
    expect(advice.compareDocumentPosition(focus) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    act(() => { useUIStore.getState().setSelectedBssid(null); });
  });
});
