/**
 * The live map holds still: following, zooming, and a stopped vehicle.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * "While I'm standing still, zooming in or out sometimes makes the car move."
 * Three causes behind one sentence. MapLibre zoomed the scroll wheel at the
 * pointer, which moved the car off the centre, and the next fix eased the map
 * back under it. The recentring ran on every heading change too, and a parked
 * receiver's heading is noise (an RMC sentence with no course is read as 0, so
 * the car also turned to face north). And the accepted position still steps
 * past its floor now and then on a parked receiver, so the car hopped.
 *
 * What the stub can say is what the map was told: how each zoom gesture is set,
 * which camera moves were asked for, where the vehicle marker was put and how
 * it was turned. Whether a zoom then looks steady on a screen is for the
 * running app; see the engineering log.
 */
import { describe, expect, test, beforeEach, afterEach, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';

import { MapView } from '../../src/components/dashboard/MapView';
import { useMissionStore } from '../../src/stores/missionStore';
import { useUIStore } from '../../src/stores/uiStore';
import { useEngineStore } from '../../src/stores/engineStore';
import { instances, markers, resetMapStub } from './stubs/maplibre-gl';
import { whenInvoke } from './stubs/api-core';

const LAT = 13.7563;
const LON = 100.5018;
/** Degrees of latitude per metre, as `metresBetween` measures them. */
const M = 1 / 111320;

type Fix = { latitude: number; longitude: number; heading?: number | null; speed?: number | null; hdop?: number | null };
const fix = (f: Fix) => act(() => { useEngineStore.getState().setGpsFix({ hdop: 1, ...f }); });
const at = (s: number) => act(() => { vi.setSystemTime(s * 1000); });

function mount() {
  render(<MapView />);
  const map = instances[instances.length - 1];
  act(() => { map.emit('load'); });
  return map;
}
const vehicle = () => markers.find(m => m.element?.dataset.testid === 'ego-vehicle')!;
const followButton = () => screen.getByTestId('map-follow');

beforeEach(() => {
  resetMapStub();
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(0);
  whenInvoke('basemap_status', () => ({ installed: false, path: 'x', size_bytes: 0 }));
  useMissionStore.setState({ accessPoints: new Map(), pathCoords: [], viewingMissionId: null, lastMovedAt: null } as any);
  useUIStore.setState({ selectedBssid: null } as any);
  useEngineStore.getState().reset();
});
afterEach(() => { vi.useRealTimers(); });

describe('zooming while following', () => {
  test('scroll, pinch and double-click zoom around the vehicle while following, at the pointer once a drag ends it', () => {
    const map = mount();
    // No fix yet: nothing to follow, so MapLibre's own zoom at the pointer.
    expect(map.record.zoom).toEqual({ scroll: 'pointer', touch: 'pointer', dblclick: true });

    fix({ latitude: LAT, longitude: LON, speed: 30 });
    expect(map.record.zoom).toEqual({ scroll: 'center', touch: 'center', dblclick: false });

    // A zoom is not a pan: it does not end following.
    act(() => { map.emit('zoomstart'); map.emit('zoom'); map.emit('zoomend'); });
    expect(map.record.zoom.scroll).toBe('center');

    act(() => { map.emit('dragstart'); });
    expect(map.record.zoom).toEqual({ scroll: 'pointer', touch: 'pointer', dblclick: true });

    fireEvent.click(followButton());
    expect(map.record.zoom).toEqual({ scroll: 'center', touch: 'center', dblclick: false });
  });

  test('a double click while following zooms onto the vehicle, in or out with Shift; otherwise it is MapLibre\'s own', () => {
    const map = mount();
    fix({ latitude: LAT, longitude: LON, speed: 30 });
    const eased = map.record.eased.length;

    act(() => { map.emit('dblclick', { originalEvent: { shiftKey: false } }); });
    expect(map.record.eased).toHaveLength(eased + 1);
    expect(map.record.eased.at(-1)).toEqual({ zoom: 15, center: [LON, LAT] });
    act(() => { map.emit('dblclick', { originalEvent: { shiftKey: true } }); });
    expect(map.record.eased.at(-1)).toEqual({ zoom: 13, center: [LON, LAT] });

    // Not following: the handler is MapLibre's again, and this one does nothing.
    act(() => { map.emit('dragstart'); });
    act(() => { map.emit('dblclick', { originalEvent: { shiftKey: false } }); });
    expect(map.record.eased).toHaveLength(eased + 2);
  });

  test('a rebuilt map starts out zooming around the vehicle if it was following', () => {
    mount();
    fix({ latitude: LAT, longitude: LON, speed: 30 });
    act(() => { useEngineStore.setState(s => ({ config: { ...s.config, enableHeatmap: !s.config.enableHeatmap } }) as any); });
    const rebuilt = instances[instances.length - 1];
    expect(rebuilt).not.toBe(instances[0]);
    expect(rebuilt.record.zoom).toEqual({ scroll: 'center', touch: 'center', dblclick: false });
  });
});

describe('recentring', () => {
  test('the map is recentred when the drawn position moves, and not for a heading alone', () => {
    const map = mount();
    fix({ latitude: LAT, longitude: LON, heading: 90, speed: 30 });
    expect(map.record.eased.at(-1)).toEqual({ center: [LON, LAT] });
    const eased = map.record.eased.length;

    // The same accepted position with another heading (as a store update): the
    // icon turns, the map does not move.
    act(() => { useEngineStore.setState({ acceptedHeading: 140 } as any); });
    expect(vehicle().rotation).toBe(140);
    expect(map.record.eased).toHaveLength(eased);

    // A real move: one recentre.
    fix({ latitude: LAT + 40 * M, longitude: LON, heading: 0, speed: 30 });
    expect(map.record.eased).toHaveLength(eased + 1);
    expect(map.record.eased.at(-1)).toEqual({ center: [LON, LAT + 40 * M] });
  });

  test('a raw fix that the accepted position does not take moves nothing', () => {
    const map = mount();
    fix({ latitude: LAT, longitude: LON, speed: 30 });
    const eased = map.record.eased.length;
    // 2 m, under the 5 m floor at HDOP 1.
    fix({ latitude: LAT + 2 * M, longitude: LON, speed: 30 });
    expect(map.record.eased).toHaveLength(eased);
    expect(vehicle().lngLat).toEqual([LON, LAT]);
  });
});

describe('the vehicle while stopped', () => {
  test('below 5 km/h the icon keeps its last heading; at walking pace and above it turns', () => {
    mount();
    fix({ latitude: LAT, longitude: LON, heading: 90, speed: 30 });
    expect(vehicle().rotation).toBe(90);

    // Parked, a hop past the floor arrives with a course of 0 (an RMC sentence with none).
    fix({ latitude: LAT + 8 * M, longitude: LON, heading: 0, speed: 1 });
    expect(useEngineStore.getState().acceptedHeading).toBe(0);
    expect(vehicle().rotation).toBe(90);

    fix({ latitude: LAT + 30 * M, longitude: LON, heading: 250, speed: 6 });
    expect(vehicle().rotation).toBe(250);
  });

  test('stopped for three seconds, the vehicle is held through a hop past the floor and lets go when it really moves', () => {
    const map = mount();
    // Arriving, then stopped from t = 1 s.
    at(0); fix({ latitude: LAT, longitude: LON, heading: 90, speed: 20 });
    at(1); fix({ latitude: LAT, longitude: LON, speed: 1.5 });
    at(2); fix({ latitude: LAT, longitude: LON, speed: 0.4 });
    at(3); fix({ latitude: LAT, longitude: LON, speed: 0.2 });
    expect(vehicle().lngLat).toEqual([LON, LAT]);
    const eased = map.record.eased.length;

    // 8 m: past the 5 m floor, so the store accepts it -- but under two floors.
    at(4.5); fix({ latitude: LAT + 8 * M, longitude: LON, heading: 0, speed: 0.3 });
    expect(useEngineStore.getState().acceptedLatitude).toBeCloseTo(LAT + 8 * M, 9);
    expect(vehicle().lngLat).toEqual([LON, LAT]);
    expect(vehicle().rotation).toBe(90);
    expect(map.record.eased).toHaveLength(eased);

    // Pulling away: the speed says so before the scatter would.
    at(6); fix({ latitude: LAT + 14 * M, longitude: LON, heading: 0, speed: 9 });
    expect(vehicle().lngLat).toEqual([LON, LAT + 14 * M]);
    expect(vehicle().rotation).toBe(0);
    expect(map.record.eased.at(-1)).toEqual({ center: [LON, LAT + 14 * M] });
  });

  test('a single slow reading does not hold the vehicle: it has to stay slow', () => {
    mount();
    at(0); fix({ latitude: LAT, longitude: LON, speed: 30 });
    at(1); fix({ latitude: LAT + 8 * M, longitude: LON, speed: 1 });
    expect(vehicle().lngLat).toEqual([LON, LAT + 8 * M]);
  });
});

describe('the follow button', () => {
  test('reads FOLLOWING while following and FOLLOW once a drag has ended it; FOLLOW flies to the vehicle and follows again', () => {
    const map = mount();
    fix({ latitude: LAT, longitude: LON, speed: 30 });
    expect(followButton().textContent).toBe('FOLLOWING');
    expect(followButton().getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('map-crosshair')).toBeTruthy();

    act(() => { map.emit('dragstart'); });
    expect(followButton().textContent).toBe('FOLLOW');
    expect(followButton().getAttribute('aria-pressed')).toBe('false');
    expect(followButton().getAttribute('title')).toMatch(/^Follow the vehicle again/);
    expect(screen.queryByTestId('map-crosshair')).toBeNull();

    const eased = map.record.eased.length;
    fireEvent.click(followButton());
    expect(map.record.flown.at(-1)).toEqual({ center: [LON, LAT], zoom: 17, duration: 1000 });
    // The flight is not cut short by a recentre of its own.
    expect(map.record.eased).toHaveLength(eased);
    expect(followButton().textContent).toBe('FOLLOWING');
  });

  test('is not offered without a fix', () => {
    mount();
    expect(screen.queryByTestId('map-follow')).toBeNull();
  });
});
